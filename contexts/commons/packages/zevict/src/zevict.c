/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: lifecycle, lookups, pinning, telemetry, digest and the
 *          invariant check. */
#include "zev_internal.h"

/* True when [a, a + a_bytes) and [b, b + b_bytes) share a byte. */
bool zev_overlaps(const void *a, size_t a_bytes, const void *b,
                  size_t b_bytes)
{
    uintptr_t pa = (uintptr_t)a;
    uintptr_t pb = (uintptr_t)b;
    return pa < pb + b_bytes && pb < pa + a_bytes;
}

zevict_status zevict_init(zevict *cache, zevict_slot *slots,
                          uint32_t slot_count, uint64_t byte_budget)
{
    size_t bytes;
    uint32_t i;
    if (cache == NULL || slots == NULL || slot_count == 0 || byte_budget == 0)
        return ZEVICT_INVALID;
    if (byte_budget > UINT64_MAX / 2)
        return ZEVICT_OVERFLOW;
    bytes = (size_t)slot_count * sizeof *slots;
    if (zev_overlaps(cache, sizeof *cache, slots, bytes))
        return ZEVICT_INVALID;
    cache->slots = slots;
    cache->slot_count = slot_count;
    cache->free_count = 0;
    cache->free_head = ZEVICT_NONE;
    cache->byte_budget = byte_budget;
    cache->target = byte_budget / 2;
    cache->resident_bytes = 0;
    cache->pinned_bytes = 0;
    cache->pinned_count = 0;
    zev_list_init(&cache->t1);
    zev_list_init(&cache->t2);
    zev_list_init(&cache->b1);
    zev_list_init(&cache->b2);
    cache->stats = (zevict_stats){0};
    for (i = slot_count; i > 0; i--)
        zev_slot_release(cache, i - 1);
    return ZEVICT_OK;
}

zevict_status zevict_touch(zevict *cache, uint64_t id)
{
    uint32_t slot;
    if (cache == NULL)
        return ZEVICT_INVALID;
    slot = zev_find(cache, id);
    if (slot == ZEVICT_NONE) {
        cache->stats.misses++;
        return ZEVICT_MISS;
    }
    switch (cache->slots[slot].where) {
    case ZEVICT_T1:
        zev_list_move_mru(cache, &cache->t1, &cache->t2, slot);
        cache->slots[slot].where = ZEVICT_T2;
        cache->stats.hits_t1++;
        return ZEVICT_HIT_T1;
    case ZEVICT_T2:
        zev_list_move_mru(cache, &cache->t2, &cache->t2, slot);
        cache->stats.hits_t2++;
        return ZEVICT_HIT_T2;
    case ZEVICT_B1:
        cache->stats.ghost_hits_b1++;
        return ZEVICT_GHOST_B1;
    default:
        cache->stats.ghost_hits_b2++;
        return ZEVICT_GHOST_B2;
    }
}

zevict_status zevict_pin(zevict *cache, uint64_t id)
{
    zevict_slot *s;
    uint32_t slot;
    if (cache == NULL)
        return ZEVICT_INVALID;
    slot = zev_find(cache, id);
    if (slot == ZEVICT_NONE || !zev_resident(cache, slot))
        return ZEVICT_MISS;
    s = &cache->slots[slot];
    if (s->pins == UINT32_MAX)
        return ZEVICT_OVERFLOW;
    if (s->pins == 0) {
        cache->pinned_count++;
        cache->pinned_bytes += s->bytes;
    }
    s->pins++;
    cache->stats.pins++;
    return ZEVICT_OK;
}

zevict_status zevict_unpin(zevict *cache, uint64_t id)
{
    zevict_slot *s;
    uint32_t slot;
    if (cache == NULL)
        return ZEVICT_INVALID;
    slot = zev_find(cache, id);
    if (slot == ZEVICT_NONE || cache->slots[slot].pins == 0)
        return ZEVICT_NOT_PINNED;
    s = &cache->slots[slot];
    s->pins--;
    if (s->pins == 0) {
        cache->pinned_count--;
        cache->pinned_bytes -= s->bytes;
    }
    cache->stats.unpins++;
    return ZEVICT_OK;
}

zevict_status zevict_evict_for_bytes(zevict *cache, uint64_t bytes,
                                     uint64_t *freed_bytes)
{
    zevict_status status;
    uint64_t evicted = 0;
    if (cache == NULL || freed_bytes == NULL)
        return ZEVICT_INVALID;
    if (zev_overlaps(freed_bytes, sizeof *freed_bytes, cache, sizeof *cache))
        return ZEVICT_INVALID;
    if (zev_overlaps(freed_bytes, sizeof *freed_bytes, cache->slots,
                     (size_t)cache->slot_count * sizeof *cache->slots))
        return ZEVICT_INVALID;
    *freed_bytes = 0;
    if (bytes > cache->byte_budget)
        return ZEVICT_OVERSIZE;
    status = zev_make_room(cache, bytes, false, false, &evicted);
    *freed_bytes = evicted;
    return status;
}

zevict_where zevict_locate(const zevict *cache, uint64_t id)
{
    uint32_t slot;
    if (cache == NULL)
        return ZEVICT_NOWHERE;
    slot = zev_find(cache, id);
    return slot == ZEVICT_NONE ? ZEVICT_NOWHERE
                               : (zevict_where)cache->slots[slot].where;
}

uint32_t zevict_pin_count(const zevict *cache, uint64_t id)
{
    uint32_t slot;
    if (cache == NULL)
        return 0;
    slot = zev_find(cache, id);
    return slot == ZEVICT_NONE ? 0 : cache->slots[slot].pins;
}

uint64_t zevict_free_bytes(const zevict *cache)
{
    if (cache == NULL)
        return 0;
    return cache->byte_budget - cache->resident_bytes;
}

uint64_t zevict_target(const zevict *cache)
{
    return cache == NULL ? 0 : cache->target;
}

void zevict_telemetry(const zevict *cache, zevict_stats *out)
{
    if (cache == NULL || out == NULL)
        return;
    if (zev_overlaps(out, sizeof *out, cache, sizeof *cache))
        return;
    *out = cache->stats;
}

const char *zevict_status_name(zevict_status status)
{
    static const char *const names[] = {
        "ok",          "hit_t1",      "hit_t2",     "ghost_b1",
        "ghost_b2",    "miss",        "duplicate",  "oversize",
        "invalid",     "not_pinned",  "overflow",   "all_pinned",
        "capacity"};
    static_assert(sizeof names / sizeof names[0] == (size_t)ZEVICT_CAPACITY + 1,
                  "one name per status");
    if ((unsigned)status >= sizeof names / sizeof names[0])
        return "unknown";
    return names[status];
}

static void zev_mix(uint64_t *hash, uint64_t value)
{
    unsigned i;
    for (i = 0; i < 8; i++) {
        *hash = (*hash ^ (value & 0xffu)) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void zev_mix_list(const zevict *cache, uint64_t *hash,
                         const zevict_list *list)
{
    uint32_t slot = list->mru;
    zev_mix(hash, list->count);
    zev_mix(hash, list->bytes);
    while (slot != ZEVICT_NONE) {
        const zevict_slot *s = &cache->slots[slot];
        zev_mix(hash, s->id);
        zev_mix(hash, s->bytes);
        zev_mix(hash, s->pins);
        zev_mix(hash, s->tier);
        zev_mix(hash, s->where);
        slot = s->next;
    }
}

uint64_t zevict_digest(const zevict *cache)
{
    const uint64_t *words;
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t i;
    if (cache == NULL)
        return hash;
    zev_mix(&hash, cache->byte_budget);
    zev_mix(&hash, cache->slot_count);
    zev_mix(&hash, cache->target);
    zev_mix(&hash, cache->resident_bytes);
    zev_mix(&hash, cache->pinned_bytes);
    zev_mix(&hash, cache->pinned_count);
    zev_mix(&hash, cache->free_count);
    zev_mix_list(cache, &hash, &cache->t1);
    zev_mix_list(cache, &hash, &cache->t2);
    zev_mix_list(cache, &hash, &cache->b1);
    zev_mix_list(cache, &hash, &cache->b2);
    words = (const uint64_t *)&cache->stats;
    for (i = 0; i < sizeof cache->stats / sizeof *words; i++)
        zev_mix(&hash, words[i]);
    return hash;
}

/* Links run mru -> lru and agree with count and bytes. */
static bool zev_check_list(const zevict *cache, const zevict_list *list,
                           uint8_t where)
{
    uint32_t slot = list->mru;
    uint32_t count = 0;
    uint32_t prev = ZEVICT_NONE;
    uint64_t bytes = 0;
    while (slot != ZEVICT_NONE) {
        const zevict_slot *s;
        if (slot >= cache->slot_count || count >= cache->slot_count)
            return false;
        s = &cache->slots[slot];
        if (s->where != where || s->prev != prev)
            return false;
        count++;
        bytes += s->bytes;
        prev = slot;
        slot = s->next;
    }
    return list->lru == prev && list->count == count && list->bytes == bytes;
}

static bool zev_check_lists(const zevict *cache)
{
    return zev_check_list(cache, &cache->t1, ZEVICT_T1) &&
           zev_check_list(cache, &cache->t2, ZEVICT_T2) &&
           zev_check_list(cache, &cache->b1, ZEVICT_B1) &&
           zev_check_list(cache, &cache->b2, ZEVICT_B2);
}

/* Ids are unique, ghosts carry no pins, and the pinned totals recompute. */
static bool zev_check_slots(const zevict *cache, uint64_t *pinned_bytes,
                            uint32_t *pinned_count, uint32_t *free_slots)
{
    uint32_t i;
    for (i = 0; i < cache->slot_count; i++) {
        const zevict_slot *s = &cache->slots[i];
        if (s->where == ZEVICT_NOWHERE) {
            (*free_slots)++;
        } else if (zev_find(cache, s->id) != i) {
            return false;
        } else if (!zev_resident(cache, i)) {
            if (s->pins != 0)
                return false;
        } else if (s->pins > 0) {
            *pinned_bytes += s->bytes;
            (*pinned_count)++;
        }
    }
    return true;
}

static uint32_t zev_free_walk(const zevict *cache)
{
    uint32_t slot = cache->free_head;
    uint32_t count = 0;
    while (slot != ZEVICT_NONE && count <= cache->slot_count) {
        if (cache->slots[slot].where != ZEVICT_NOWHERE)
            break;
        count++;
        slot = cache->slots[slot].next;
    }
    return count;
}

static bool zev_check_totals(const zevict *cache)
{
    uint64_t pinned_bytes = 0;
    uint32_t pinned_count = 0;
    uint32_t free_slots = 0;
    uint32_t residents = cache->t1.count + cache->t2.count;
    if (!zev_check_slots(cache, &pinned_bytes, &pinned_count, &free_slots))
        return false;
    if (free_slots != cache->free_count || zev_free_walk(cache) != free_slots)
        return false;
    if (residents + cache->b1.count + cache->b2.count + free_slots !=
        cache->slot_count)
        return false;
    if (cache->resident_bytes != cache->t1.bytes + cache->t2.bytes)
        return false;
    if (cache->pinned_bytes != pinned_bytes || cache->pinned_count != pinned_count)
        return false;
    return cache->b1.bytes <= cache->target &&
           cache->b2.bytes <= cache->byte_budget - cache->target;
}

bool zevict_check(const zevict *cache)
{
    if (cache == NULL || cache->slots == NULL)
        return false;
    if (cache->byte_budget == 0 || cache->slot_count == 0)
        return false;
    if (cache->target > cache->byte_budget ||
        cache->resident_bytes > cache->byte_budget)
        return false;
    return zev_check_lists(cache) && zev_check_totals(cache);
}
