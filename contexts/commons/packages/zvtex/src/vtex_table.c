// SPDX-License-Identifier: Apache-2.0
#include "zvtx_internal.h"

// Each texture is a breadth-first quadtree. Level d has 4^d entries.
static size_t level_start(unsigned depth)
{
    return (size_t)(((UINT64_C(1) << (2 * depth)) - 1) / 3);
}

size_t zvtx_page_count(zvtx_config c)
{
    if (!c.textures || c.max_mip > 15 || !c.phys_slots_x || !c.phys_slots_y)
        return 0;
    uint64_t slots = (uint64_t)c.phys_slots_x * c.phys_slots_y;
    if (slots < c.textures || slots > SIZE_MAX / sizeof(zvtx_slot))
        return 0;
    size_t stride = level_start(c.max_mip + 1);
    if (stride > SIZE_MAX / sizeof(size_t) / c.textures)
        return 0;
    return stride * c.textures;
}

bool zvtx_valid(const zvtx_cache *cache, zvtx_tile t)
{
    if (!cache || !cache->pages || !cache->slots || !cache->page_count)
        return false;
    if (t.tex_id >= cache->config.textures || t.mip > cache->config.max_mip)
        return false;
    uint32_t side = UINT32_C(1) << (cache->config.max_mip - t.mip);
    return t.tx < side && t.ty < side;
}

size_t zvtx_index(const zvtx_cache *cache, zvtx_tile t)
{
    unsigned depth = cache->config.max_mip - t.mip;
    return level_start(cache->config.max_mip + 1) * t.tex_id +
           level_start(depth) + ((size_t)t.ty << depth) + t.tx;
}

zvtx_mapping zvtx_location(const zvtx_cache *cache, size_t index, uint32_t mip)
{
    uint32_t width = cache->config.phys_slots_x;
    return (zvtx_mapping){index % width, index / width, mip, true};
}

zvtx_mapping zvtx_resolve_indirection(zvtx_cache *cache, zvtx_tile t, uint64_t frame)
{
    if (!zvtx_valid(cache, t))
        return (zvtx_mapping){0};
    for (; t.mip <= cache->config.max_mip; ++t.mip) {
        size_t entry = cache->pages[zvtx_index(cache, t)];
        if (entry) {
            zvtx_slot *slot = &cache->slots[entry - 1];
            if (frame > slot->last_used_frame)
                slot->last_used_frame = frame;
            return zvtx_location(cache, entry - 1, t.mip);
        }
        t.tx >>= 1;
        t.ty >>= 1;
    }
    return (zvtx_mapping){0};
}
