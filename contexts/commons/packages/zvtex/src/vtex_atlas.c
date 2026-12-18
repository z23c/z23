// SPDX-License-Identifier: Apache-2.0
#include "zvtx_internal.h"

static bool older(zvtx_slot a, zvtx_slot b)
{
    if (a.last_used_frame != b.last_used_frame)
        return a.last_used_frame < b.last_used_frame;
    return a.uploaded_frame < b.uploaded_frame;
}

static size_t select_slot(const zvtx_cache *cache, zvtx_tile t)
{
    size_t entry = cache->pages[zvtx_index(cache, t)];
    if (entry)
        return entry - 1;
    size_t oldest = SIZE_MAX;
    // The fixed prefix belongs exclusively to roots.
    for (size_t i = cache->config.textures; i < cache->slot_count; ++i) {
        if (!cache->slots[i].valid)
            return i;
        if (oldest == SIZE_MAX ||
            older(cache->slots[i], cache->slots[oldest]))
            oldest = i;
    }
    return oldest;
}

zvtx_mapping zvtx_target(const zvtx_cache *cache, zvtx_tile t)
{
    if (!zvtx_valid(cache, t))
        return (zvtx_mapping){0};
    size_t i = select_slot(cache, t);
    if (i == SIZE_MAX)
        return (zvtx_mapping){0};
    return zvtx_location(cache, i, t.mip);
}

bool zvtx_publish(zvtx_cache *cache, zvtx_tile t, uint64_t frame)
{
    if (!zvtx_valid(cache, t))
        return false;
    size_t i = select_slot(cache, t);
    if (i == SIZE_MAX)
        return false;
    zvtx_slot *slot = &cache->slots[i];
    size_t index = zvtx_index(cache, t);
    if (slot->valid) {
        size_t previous = zvtx_index(cache, slot->tile);
        if (previous == index && frame < slot->last_used_frame)
            return true;
        cache->pages[previous] = 0;
    }
    *slot = (zvtx_slot){t, frame, frame, true};
    cache->pages[index] = i + 1;
    return true;
}
