/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Bounded LRU + pin eviction metadata for resident assets. */
#include "zquadtree/zquadtree.h"

#include <stddef.h>

#define ZQT_NIL UINT32_MAX
/* Transient "already chosen" flag on an unpinned entry's pin_count. Only
 * ever applied while pin_count == 0 and cleared before select returns. */
#define ZQT_CHOSEN 0x80000000U

static bool evict_ok(const struct zqt_evict_tracker *tr)
{
    return tr != NULL && tr->entries != NULL && tr->cap != 0;
}

static uint32_t evict_lookup(const struct zqt_evict_tracker *tr, uint64_t asset_id)
{
    for (uint32_t i = 0; i < tr->count; i++)
        if (tr->entries[i].asset_id == asset_id) return i;
    return ZQT_NIL;
}

/* Removes entries[idx], keeping the order of the residents left behind.
 * The caller advances the generation. */
static void evict_drop(struct zqt_evict_tracker *tr, uint32_t idx)
{
    tr->used_bytes -= tr->entries[idx].byte_size;
    for (uint32_t i = idx + 1; i < tr->count; i++)
        tr->entries[i - 1] = tr->entries[i];
    tr->count--;
}

/* Next clock value. When the 64-bit clock runs out, resident ticks are
 * renormalized so LRU order survives; if that is impossible (a resident still
 * carries tick 0) the clock restarts and order is rebuilt by later touches. */
static uint64_t evict_next_tick(struct zqt_evict_tracker *tr)
{
    uint64_t lowest = tr->tick;
    if (tr->tick != UINT64_MAX) return ++tr->tick;
    for (uint32_t i = 0; i < tr->count; i++)
        if (tr->entries[i].last_used_tick < lowest) lowest = tr->entries[i].last_used_tick;
    for (uint32_t i = 0; i < tr->count; i++)
        tr->entries[i].last_used_tick -= lowest;
    tr->tick -= lowest;
    return ++tr->tick;
}

enum zqt_status zqt_evict_init(struct zqt_evict_tracker *tr,
                               struct zqt_evict_entry *entries, uint32_t cap,
                               uint64_t max_budget_bytes)
{
    if (tr == NULL || entries == NULL || cap == 0) return ZQT_ERR_ARG;
    tr->entries = entries;
    tr->cap = cap;
    tr->count = 0;
    tr->max_budget_bytes = max_budget_bytes;
    tr->used_bytes = 0;
    tr->tick = 0;
    tr->generation = 1; /* a zeroed token never matches */
    return ZQT_OK;
}

enum zqt_status zqt_evict_insert(struct zqt_evict_tracker *tr, uint64_t asset_id,
                                 uint64_t byte_size, uint8_t priority_tier)
{
    if (!evict_ok(tr)) return ZQT_ERR_ARG;
    if (evict_lookup(tr, asset_id) != ZQT_NIL) return ZQT_ERR_STATE;
    if (tr->count >= tr->cap) return ZQT_ERR_CAPACITY;
    if (byte_size > tr->max_budget_bytes - tr->used_bytes) return ZQT_ERR_BUDGET;
    tr->entries[tr->count] = (struct zqt_evict_entry){ asset_id, byte_size,
                                                      evict_next_tick(tr), 0, priority_tier };
    tr->count++;
    tr->used_bytes += byte_size;
    tr->generation++;
    return ZQT_OK;
}

enum zqt_status zqt_evict_find(const struct zqt_evict_tracker *tr, uint64_t asset_id,
                               struct zqt_evict_entry *out)
{
    uint32_t idx;
    if (!evict_ok(tr) || out == NULL) return ZQT_ERR_ARG;
    idx = evict_lookup(tr, asset_id);
    if (idx == ZQT_NIL) return ZQT_ERR_ABSENT;
    *out = tr->entries[idx];
    return ZQT_OK;
}

enum zqt_status zqt_evict_touch(struct zqt_evict_tracker *tr, uint64_t asset_id)
{
    uint32_t idx;
    if (!evict_ok(tr)) return ZQT_ERR_ARG;
    idx = evict_lookup(tr, asset_id);
    if (idx == ZQT_NIL) return ZQT_ERR_ABSENT;
    tr->entries[idx].last_used_tick = evict_next_tick(tr);
    tr->generation++;
    return ZQT_OK;
}

enum zqt_status zqt_evict_pin(struct zqt_evict_tracker *tr, uint64_t asset_id)
{
    uint32_t idx;
    if (!evict_ok(tr)) return ZQT_ERR_ARG;
    idx = evict_lookup(tr, asset_id);
    if (idx == ZQT_NIL) return ZQT_ERR_ABSENT;
    if (tr->entries[idx].pin_count < ZQT_PIN_MAX) tr->entries[idx].pin_count++;
    tr->generation++;
    return ZQT_OK;
}

enum zqt_status zqt_evict_unpin(struct zqt_evict_tracker *tr, uint64_t asset_id)
{
    uint32_t idx;
    if (!evict_ok(tr)) return ZQT_ERR_ARG;
    idx = evict_lookup(tr, asset_id);
    if (idx == ZQT_NIL) return ZQT_ERR_ABSENT;
    if (tr->entries[idx].pin_count == 0) return ZQT_ERR_STATE;
    tr->entries[idx].pin_count--;
    tr->generation++;
    return ZQT_OK;
}

enum zqt_status zqt_evict_remove(struct zqt_evict_tracker *tr, uint64_t asset_id)
{
    uint32_t idx;
    if (!evict_ok(tr)) return ZQT_ERR_ARG;
    idx = evict_lookup(tr, asset_id);
    if (idx == ZQT_NIL) return ZQT_ERR_ABSENT;
    evict_drop(tr, idx);
    tr->generation++;
    return ZQT_OK;
}

/* True when a is evicted before b: lower tier, then older tick, then lower id. */
static bool evict_before(const struct zqt_evict_entry *a, const struct zqt_evict_entry *b)
{
    if (a->priority_tier != b->priority_tier) return a->priority_tier < b->priority_tier;
    if (a->last_used_tick != b->last_used_tick)
        return a->last_used_tick < b->last_used_tick;
    return a->asset_id < b->asset_id;
}

/* Best resident not yet chosen: unpinned, lowest tier, oldest, lowest id.
 * Zero-byte residents are never picked: evicting one frees nothing. */
static uint32_t evict_pick(const struct zqt_evict_tracker *tr)
{
    uint32_t best = ZQT_NIL;
    for (uint32_t i = 0; i < tr->count; i++) {
        const struct zqt_evict_entry *e = &tr->entries[i];
        if (e->pin_count != 0 || e->byte_size == 0) continue;
        if (best == ZQT_NIL || evict_before(e, &tr->entries[best])) best = i;
    }
    return best;
}

static void evict_unmark(struct zqt_evict_tracker *tr)
{
    for (uint32_t i = 0; i < tr->count; i++)
        if (tr->entries[i].pin_count == ZQT_CHOSEN) tr->entries[i].pin_count = 0;
}

/* Chooses victims in eviction order until they free deficit bytes. Chosen
 * entries are flagged while the pass runs and unflagged before it returns.
 * Writes indices to out when out is not NULL. */
static uint32_t evict_choose(struct zqt_evict_tracker *tr, uint64_t deficit,
                             uint32_t *out, bool *enough)
{
    uint32_t chosen = 0;
    while (deficit > 0) {
        uint32_t v = evict_pick(tr);
        uint64_t size;
        if (v == ZQT_NIL) break; /* only pinned residents remain */
        tr->entries[v].pin_count = ZQT_CHOSEN;
        if (out != NULL) out[chosen] = v;
        chosen++;
        size = tr->entries[v].byte_size;
        deficit = size >= deficit ? 0 : deficit - size;
    }
    evict_unmark(tr);
    *enough = deficit == 0;
    return chosen;
}

enum zqt_status zqt_evict_select(struct zqt_evict_tracker *tr, uint64_t needed_bytes,
                                 uint32_t *out, uint32_t out_cap, uint32_t *out_count,
                                 uint64_t *out_generation)
{
    uint64_t headroom, deficit;
    uint32_t chosen;
    bool enough;
    if (!evict_ok(tr) || out_count == NULL || out_generation == NULL)
        return ZQT_ERR_ARG;
    if (out == NULL && out_cap != 0) return ZQT_ERR_ARG;
    if (needed_bytes > tr->max_budget_bytes) return ZQT_ERR_BUDGET;
    headroom = tr->max_budget_bytes - tr->used_bytes;
    deficit = needed_bytes > headroom ? needed_bytes - headroom : 0;
    chosen = evict_choose(tr, deficit, NULL, &enough); /* count pass */
    if (!enough) return ZQT_ERR_BUDGET; /* pinned bytes leave no headroom */
    if (chosen > out_cap) return ZQT_ERR_CAPACITY;
    if (chosen > 0) evict_choose(tr, deficit, out, &enough); /* fill pass */
    *out_count = chosen;
    *out_generation = tr->generation;
    return ZQT_OK;
}

enum zqt_status zqt_evict_commit(struct zqt_evict_tracker *tr, const uint32_t *victims,
                                 uint32_t count, uint64_t generation)
{
    uint32_t w = 0;
    if (!evict_ok(tr) || (victims == NULL && count != 0)) return ZQT_ERR_ARG;
    for (uint32_t k = 0; k < count; k++)
        if (victims[k] >= tr->count) return ZQT_ERR_RANGE;
    /* Indices are only meaningful for the resident set they were chosen from. */
    if (generation != tr->generation) return ZQT_ERR_STATE;
    /* entries[] is caller-owned: check every pin before evicting anything. */
    for (uint32_t k = 0; k < count; k++)
        if (tr->entries[victims[k]].pin_count != 0) return ZQT_ERR_STATE;
    for (uint32_t r = 0; r < tr->count; r++) {
        bool hit = false;
        for (uint32_t k = 0; k < count && !hit; k++) hit = victims[k] == r;
        if (hit) {
            tr->used_bytes -= tr->entries[r].byte_size;
            continue;
        }
        if (w != r) tr->entries[w] = tr->entries[r];
        w++;
    }
    tr->count = w;
    tr->generation++;
    return ZQT_OK;
}
