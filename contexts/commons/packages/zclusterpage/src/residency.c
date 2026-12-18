/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "cache_internal.h"

static void adjust(struct zcp_slot *slot, bool add, bool planning)
{
    size_t *children = planning ? &slot->planned_children : &slot->active_children;
    if (add) ++*children;
    else --*children;
}

void zcp_child_change(struct zcp_cache *cache, size_t i, bool add, bool planning)
{
    size_t primary = cache->slots[i].primary_parent;
    if (primary != ZCP_NO_SLOT) adjust(&cache->slots[primary], add, planning);
    const struct zcp_page_spec *s = &cache->catalog[i];
    for (size_t j = 0; j < s->extra_parents; ++j)
        adjust(&cache->slots[cache->parents[s->first_extra_parent + j]], add, planning);
}

void zcp_ratio(struct zcp_cache *cache)
{
    struct zcp_telemetry *s = &cache->stats;
    s->compression_ratio = s->compressed_bytes ? (double)s->raw_bytes / s->compressed_bytes : 0;
}

static bool evictable(const struct zcp_slot *s, size_t children)
{
    return s->state == ZGS_PAGE_RESIDENT && s->primary_parent != ZCP_NO_SLOT &&
        !s->pins && !children;
}

void zcp_remove(struct zcp_cache *cache, size_t i)
{
    struct zcp_slot *slot = &cache->slots[i];
    struct zcp_telemetry *s = &cache->stats;
    const struct zgs_page_desc *p = &cache->catalog[i].page;
    zcp_child_change(cache, i, false, false);
    --s->resident_pages;
    s->resident_bytes -= p->uncompressed_vram_bytes;
    s->compressed_bytes -= p->compressed_bytes;
    s->raw_bytes -= slot->raw_bytes;
    ++s->evictions;
    slot->state = ZGS_PAGE_MISSING;
    slot->raw_bytes = 0;
}

enum zgs_status zcp_cache_evict(struct zcp_cache *cache, uint64_t id)
{
    size_t i;
    enum zgs_status status = zcp_lookup(cache, id, &i);
    if (status != ZGS_OK) return status;
    const struct zcp_slot *slot = &cache->slots[i];
    if (!evictable(slot, slot->active_children)) return ZGS_ERR_STATE;
    if (cache->stats.evictions == UINT64_MAX) return ZGS_ERR_OVERFLOW;
    zcp_remove(cache, i);
    zcp_ratio(cache);
    return ZGS_OK;
}

static bool worse(const struct zcp_cache *cache, size_t i, size_t old)
{
    if (old == ZCP_NO_SLOT) return true;
    const struct zcp_slot *a = &cache->slots[i], *b = &cache->slots[old];
    if (a->screen_error_px != b->screen_error_px) return a->screen_error_px < b->screen_error_px;
    if (a->last_use != b->last_use) return a->last_use < b->last_use;
    return cache->catalog[i].page.page_id < cache->catalog[old].page.page_id;
}

static size_t victim(const struct zcp_cache *cache)
{
    size_t choice = ZCP_NO_SLOT;
    for (size_t i = 0; i < cache->count; ++i) {
        const struct zcp_slot *s = &cache->slots[i];
        if (evictable(s, s->planned_children) && worse(cache, i, choice)) choice = i;
    }
    return choice;
}

static size_t plan(struct zcp_cache *cache, size_t i, uint64_t available, uint64_t *ids)
{
    for (size_t k = 0; k < cache->count; ++k)
        cache->slots[k].planned_children = cache->slots[k].active_children;
    zcp_child_change(cache, i, true, true);
    uint64_t need = cache->catalog[i].page.uncompressed_vram_bytes;
    size_t count = 0;
    while (available < need) {
        size_t k = victim(cache);
        if (k == ZCP_NO_SLOT) {
            count = ZCP_NO_SLOT;
            break;
        }
        ids[count++] = k;
        available += cache->catalog[k].page.uncompressed_vram_bytes;
        cache->slots[k].planned_children = ZCP_NO_SLOT;
        zcp_child_change(cache, k, false, true);
    }
    for (size_t k = 0; k < cache->count; ++k) cache->slots[k].planned_children = 0;
    return count;
}

static enum zgs_status check_admit_buffers(const struct zcp_cache *cache,
    const uint8_t *page, size_t bytes, const uint64_t *ids, size_t capacity, const size_t *count)
{
    if (!page || !ids || !count) return ZGS_ERR_INVALID;
    if (capacity > SIZE_MAX / sizeof(*ids)) return ZGS_ERR_OVERFLOW;
    if (capacity < cache->count) return ZGS_ERR_CAPACITY;
    size_t n = capacity * sizeof(*ids);
    if (zcp_cache_overlap(cache, page, bytes) || zcp_cache_overlap(cache, ids, n) ||
        zcp_cache_overlap(cache, count, sizeof(*count)) ||
        zcp_overlap(page, bytes, ids, n) || zcp_overlap(page, bytes, count, sizeof(*count)) ||
        zcp_overlap(ids, n, count, sizeof(*count))) return ZGS_ERR_ALIAS;
    return ZGS_OK;
}

enum zgs_status zcp_cache_admit(struct zcp_cache *cache, uint64_t id,
    const uint8_t *page, size_t bytes, uint64_t *evicted_ids, size_t capacity, size_t *evicted_count)
{
    size_t i;
    enum zgs_status status = zcp_lookup(cache, id, &i);
    if (status != ZGS_OK) return status;
    status = check_admit_buffers(cache, page, bytes, evicted_ids, capacity, evicted_count);
    if (status != ZGS_OK) return status;
    if (cache->slots[i].state != ZGS_PAGE_READING) return ZGS_ERR_STATE;
    if (!zcp_ready(cache, i)) return ZGS_ERR_DEFERRED;
    const struct zgs_page_desc *p = &cache->catalog[i].page;
    struct zcp_page_info info;
    if (bytes != p->compressed_bytes || zcp_page_inspect(page, bytes, &info) != ZCONTRACT_OK ||
        info.checksum != cache->catalog[i].checksum)
        return ZGS_ERR_INVALID;
    uint64_t available = cache->page_budget_bytes - cache->stats.resident_bytes -
        cache->stats.uploading_bytes;
    size_t n = available < p->uncompressed_vram_bytes ?
        plan(cache, i, available, evicted_ids) : 0;
    if (n == ZCP_NO_SLOT) return ZGS_ERR_BUDGET;
    if (n > UINT64_MAX - cache->stats.evictions) return ZGS_ERR_OVERFLOW;
    for (size_t j = 0; j < n; ++j) {
        size_t k = (size_t)evicted_ids[j];
        zcp_remove(cache, k);
        evicted_ids[j] = cache->catalog[k].page.page_id;
    }
    zcp_ratio(cache);
    zcp_child_change(cache, i, true, false);
    cache->slots[i].state = ZGS_PAGE_UPLOADING;
    cache->slots[i].raw_bytes = info.raw_bytes;
    cache->stats.uploading_bytes += p->uncompressed_vram_bytes;
    *evicted_count = n;
    return ZGS_OK;
}

enum zgs_status zcp_cache_complete(struct zcp_cache *cache, uint64_t id, bool uploaded)
{
    size_t i;
    enum zgs_status status = zcp_lookup(cache, id, &i);
    if (status != ZGS_OK) return status;
    struct zcp_slot *slot = &cache->slots[i];
    if (slot->state != ZGS_PAGE_UPLOADING) return ZGS_ERR_STATE;
    const struct zgs_page_desc *p = &cache->catalog[i].page;
    struct zcp_telemetry *s = &cache->stats;
    if (uploaded && cache->tick == UINT64_MAX) return ZGS_ERR_OVERFLOW;
    s->uploading_bytes -= p->uncompressed_vram_bytes;
    if (!uploaded) {
        zcp_child_change(cache, i, false, false);
        slot->state = ZGS_PAGE_MISSING;
        slot->raw_bytes = 0;
        return ZGS_OK;
    }
    slot->state = ZGS_PAGE_RESIDENT;
    slot->last_use = ++cache->tick;
    if (slot->primary_parent == ZCP_NO_SLOT) --cache->roots_loading;
    ++s->resident_pages;
    s->resident_bytes += p->uncompressed_vram_bytes;
    s->raw_bytes += slot->raw_bytes;
    s->compressed_bytes += p->compressed_bytes;
    zcp_ratio(cache);
    return ZGS_OK;
}
