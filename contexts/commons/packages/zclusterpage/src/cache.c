/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "cache_internal.h"

size_t zcp_find(const struct zcp_cache *cache, uint64_t id, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (cache->catalog[i].page.page_id == id) return i;
    }
    return ZCP_NO_SLOT;
}

enum zgs_status zcp_lookup(const struct zcp_cache *cache, uint64_t id, size_t *i)
{
    if (!cache || !cache->catalog || !cache->slots || !id) return ZGS_ERR_INVALID;
    *i = zcp_find(cache, id, cache->count);
    return *i == ZCP_NO_SLOT ? ZGS_ERR_NOT_FOUND : ZGS_OK;
}

bool zcp_cache_overlap(const struct zcp_cache *cache, const void *p, size_t bytes)
{
    return zcp_overlap(cache, sizeof(*cache), p, bytes) ||
        zcp_overlap(cache->slots, cache->count * sizeof(*cache->slots), p, bytes) ||
        zcp_overlap(cache->catalog, cache->count * sizeof(*cache->catalog), p, bytes) ||
        zcp_overlap(cache->parents, cache->edge_count * sizeof(*cache->parents), p, bytes);
}

static enum zgs_status check_storage(const struct zcp_cache *cache, const struct zcp_slot *slots,
    const struct zcp_page_spec *catalog, size_t n, const size_t *parents, size_t edges)
{
    if (!cache || !slots || !catalog || !n || (!parents && edges)) return ZGS_ERR_INVALID;
    if (n > SIZE_MAX / sizeof(*slots) || n > SIZE_MAX / sizeof(*catalog) ||
        edges > SIZE_MAX / sizeof(*parents) || n > UINT64_MAX / (4u * ZCP_PAGE_MAX_BYTES))
        return ZGS_ERR_OVERFLOW;
    const void *ptr[] = { cache, slots, catalog, parents };
    const size_t bytes[] = { sizeof(*cache), n * sizeof(*slots),
        n * sizeof(*catalog), edges * sizeof(*parents) };
    for (size_t i = 0; i < 4; ++i) {
        for (size_t j = 0; j < i; ++j) {
            if (zcp_overlap(ptr[i], bytes[i], ptr[j], bytes[j])) return ZGS_ERR_ALIAS;
        }
    }
    return ZGS_OK;
}

static bool valid_spec(const struct zcp_page_spec *s)
{
    const struct zgs_page_desc *p = &s->page;
    return p->page_id && p->compressed_bytes && p->compressed_bytes <= ZCP_PAGE_MAX_BYTES &&
        p->uncompressed_vram_bytes && isfinite(p->screen_error_metric) &&
        p->screen_error_metric >= 0 && isfinite(p->radius) && p->radius >= 0 &&
        isfinite(p->center[0]) && isfinite(p->center[1]) && isfinite(p->center[2]);
}

static bool valid_edges(const struct zcp_cache *cache, size_t i, size_t primary)
{
    const struct zcp_page_spec *s = &cache->catalog[i];
    if (!s->extra_parents) return true;
    if (primary == ZCP_NO_SLOT || s->first_extra_parent > cache->edge_count ||
        s->extra_parents > cache->edge_count - s->first_extra_parent) return false;
    const size_t *extra = cache->parents + s->first_extra_parent;
    for (size_t j = 0; j < s->extra_parents; ++j) {
        if (extra[j] >= i || extra[j] == primary || (j && extra[j - 1] >= extra[j]))
            return false;
    }
    return true;
}

static enum zgs_status check_catalog(struct zcp_cache *cache)
{
    uint64_t roots_bytes = 0;
    for (size_t i = 0; i < cache->count; ++i) {
        const struct zcp_page_spec *s = &cache->catalog[i];
        const struct zgs_page_desc *p = &s->page;
        if (!valid_spec(s)) return ZGS_ERR_INVALID;
        if (zcp_find(cache, p->page_id, i) != ZCP_NO_SLOT) return ZGS_ERR_DUPLICATE;
        if (p->uncompressed_vram_bytes > cache->page_budget_bytes) return ZGS_ERR_BUDGET;
        size_t primary = zcp_find(cache, p->parent_page_id, i);
        if (!valid_edges(cache, i, primary)) return ZGS_ERR_INVALID;
        if (primary != ZCP_NO_SLOT) continue;
        if (p->parent_page_id != ZGS_NO_PARENT) return ZGS_ERR_INVALID;
        if (p->uncompressed_vram_bytes > cache->page_budget_bytes - roots_bytes)
            return ZGS_ERR_BUDGET;
        roots_bytes += p->uncompressed_vram_bytes;
        ++cache->roots_loading;
    }
    return ZGS_OK;
}

enum zgs_status zcp_cache_init(struct zcp_cache *cache, struct zcp_slot *slots,
    const struct zcp_page_spec *catalog, size_t count,
    const size_t *parents, size_t edge_count, uint64_t page_budget_bytes)
{
    if (!page_budget_bytes) return ZGS_ERR_BUDGET;
    enum zgs_status status = check_storage(cache, slots, catalog, count, parents, edge_count);
    if (status != ZGS_OK) return status;
    struct zcp_cache next = {
        .catalog = catalog, .parents = parents, .slots = slots, .count = count,
        .edge_count = edge_count, .page_budget_bytes = page_budget_bytes
    };
    status = check_catalog(&next);
    if (status != ZGS_OK) return status;
    for (size_t i = 0; i < count; ++i) {
        slots[i] = (struct zcp_slot){
            .primary_parent = zcp_find(&next, catalog[i].page.parent_page_id, i),
            .pins = catalog[i].page.pinned
        };
    }
    *cache = next;
    return ZGS_OK;
}

static bool resident(const struct zcp_cache *cache, size_t i)
{
    return cache->slots[i].state == ZGS_PAGE_RESIDENT;
}

bool zcp_ready(const struct zcp_cache *cache, size_t i)
{
    const struct zcp_slot *slot = &cache->slots[i];
    if (slot->primary_parent == ZCP_NO_SLOT) return true;
    if (cache->roots_loading || !resident(cache, slot->primary_parent)) return false;
    const struct zcp_page_spec *s = &cache->catalog[i];
    for (size_t j = 0; j < s->extra_parents; ++j) {
        if (!resident(cache, cache->parents[s->first_extra_parent + j])) return false;
    }
    return true;
}

enum zgs_status zcp_cache_request(struct zcp_cache *cache, uint64_t id, double screen_error_px)
{
    size_t i;
    enum zgs_status status = zcp_lookup(cache, id, &i);
    if (status != ZGS_OK) return status;
    if (!isfinite(screen_error_px) || screen_error_px < 0) return ZGS_ERR_INVALID;
    struct zcp_slot *slot = &cache->slots[i];
    uint64_t *counter = resident(cache, i) ? &cache->stats.cache_hits : &cache->stats.cache_misses;
    if (cache->tick == UINT64_MAX || *counter == UINT64_MAX) return ZGS_ERR_OVERFLOW;
    ++*counter;
    slot->last_use = ++cache->tick;
    slot->screen_error_px = screen_error_px;
    if (slot->state == ZGS_PAGE_MISSING) slot->requested = true;
    return ZGS_OK;
}

enum zgs_status zcp_cache_next(struct zcp_cache *cache, uint64_t *id)
{
    if (!cache || !cache->catalog || !cache->slots || !id) return ZGS_ERR_INVALID;
    if (zcp_cache_overlap(cache, id, sizeof(*id))) return ZGS_ERR_ALIAS;
    size_t best = ZCP_NO_SLOT;
    double top = -1;
    for (size_t i = 0; i < cache->count; ++i) {
        if (!cache->slots[i].requested || !zcp_ready(cache, i)) continue;
        const struct zgs_page_desc *page = &cache->catalog[i].page;
        double priority = cache->slots[i].screen_error_px / (double)page->uncompressed_vram_bytes;
        if (priority > top || (priority == top &&
            page->page_id < cache->catalog[best].page.page_id)) {
            top = priority;
            best = i;
        }
    }
    if (best == ZCP_NO_SLOT) return ZGS_ERR_DEFERRED;
    cache->slots[best].requested = false;
    cache->slots[best].state = ZGS_PAGE_READING;
    *id = cache->catalog[best].page.page_id;
    return ZGS_OK;
}

enum zgs_status zcp_cache_cancel(struct zcp_cache *cache, uint64_t id)
{
    size_t i;
    enum zgs_status status = zcp_lookup(cache, id, &i);
    if (status != ZGS_OK) return status;
    if (cache->slots[i].state != ZGS_PAGE_READING && !cache->slots[i].requested)
        return ZGS_ERR_STATE;
    cache->slots[i].requested = false;
    cache->slots[i].state = ZGS_PAGE_MISSING;
    return ZGS_OK;
}

enum zgs_status zcp_cache_pin(struct zcp_cache *cache, uint64_t id)
{
    size_t i;
    enum zgs_status status = zcp_lookup(cache, id, &i);
    if (status != ZGS_OK) return status;
    if (cache->slots[i].pins == UINT32_MAX) return ZGS_ERR_OVERFLOW;
    ++cache->slots[i].pins;
    return ZGS_OK;
}

enum zgs_status zcp_cache_unpin(struct zcp_cache *cache, uint64_t id)
{
    size_t i;
    enum zgs_status status = zcp_lookup(cache, id, &i);
    if (status != ZGS_OK) return status;
    if (!cache->slots[i].pins) return ZGS_ERR_STATE;
    --cache->slots[i].pins;
    return ZGS_OK;
}
