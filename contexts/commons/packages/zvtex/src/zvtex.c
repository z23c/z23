// SPDX-License-Identifier: Apache-2.0
#include "zvtx_internal.h"
#include <string.h>

static bool separate(const zvtx_span *spans, size_t n)
{
    uintptr_t ends[6];
    for (size_t i = 0; i < n; ++i) {
        zvtx_span s = spans[i];
        uintptr_t start = (uintptr_t)s.data;
        if (!s.count)
            continue;
        if (!start || s.count > SIZE_MAX / s.width ||
            s.count > (UINTPTR_MAX - start) / s.width)
            return false;
        ends[i] = start + s.count * s.width;
        for (size_t j = 0; j < i; ++j)
            if (spans[j].count && start < ends[j] && (uintptr_t)spans[j].data < ends[i])
                return false;
    }
    return true;
}

bool zvtx_disjoint(const zvtx_cache *cache, zvtx_span a, zvtx_span b, zvtx_span c)
{
    zvtx_span spans[] = {
        {cache, 1, sizeof *cache},
        {cache->pages, cache->page_count, sizeof *cache->pages},
        {cache->slots, cache->slot_count, sizeof *cache->slots}, a, b, c
    };
    return separate(spans, 6);
}

bool zvtx_init(zvtx_cache *cache, zvtx_config c, size_t *pages,
               size_t page_capacity, zvtx_slot *slots, size_t slot_capacity)
{
    size_t count = zvtx_page_count(c);
    if (!count || count > page_capacity)
        return false;
    size_t total = (size_t)c.phys_slots_x * c.phys_slots_y;
    zvtx_span spans[] = {
        {cache, 1, sizeof *cache}, {pages, page_capacity, sizeof *pages},
        {slots, slot_capacity, sizeof *slots}
    };
    if (total > slot_capacity || !separate(spans, 3))
        return false;
    *cache = (zvtx_cache){c, pages, slots, count, total};
    memset(pages, 0, count * sizeof *pages);
    memset(slots, 0, total * sizeof *slots);
    for (uint32_t i = 0; i < c.textures; ++i) {
        zvtx_tile root = {i, c.max_mip, 0, 0};
        slots[i] = (zvtx_slot){root, 0, 0, true};
        pages[zvtx_index(cache, root)] = (size_t)i + 1;
    }
    return true;
}

// Numeric regression checksum. Never hash pointers, byte order or padding.
static uint64_t mix(uint64_t h, uint64_t value)
{
    return (h ^ value) * UINT64_C(1099511628211);
}

uint64_t zvtx_digest(const zvtx_cache *cache)
{
    if (!cache || !cache->page_count)
        return 0;
    zvtx_config c = cache->config;
    uint64_t h = mix(UINT64_C(14695981039346656037), c.textures);
    h = mix(mix(h, c.max_mip), c.phys_slots_x);
    h = mix(mix(h, c.phys_slots_y), c.max_uploads_per_frame);
    for (size_t i = 0; i < cache->page_count; ++i)
        h = mix(h, cache->pages[i]);
    for (size_t i = 0; i < cache->slot_count; ++i) {
        zvtx_slot s = cache->slots[i];
        h = mix(h, s.valid);
        h = mix(mix(h, s.tile.tex_id), s.tile.mip);
        h = mix(mix(h, s.tile.tx), s.tile.ty);
        h = mix(h, s.last_used_frame);
        h = mix(h, s.uploaded_frame);
    }
    return h;
}
