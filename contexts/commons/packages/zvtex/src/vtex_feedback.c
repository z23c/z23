// SPDX-License-Identifier: Apache-2.0
#include "zvtx_internal.h"
#include <string.h>

static bool record(const zvtx_cache *cache, zvtx_request *table, size_t capacity,
                   zvtx_tile tile)
{
    size_t key = zvtx_index(cache, tile);
    uint64_t hash = key * UINT64_C(11400714819323198485);
    size_t i = (hash ^ (hash >> 32)) % capacity;
    for (size_t probe = 0; probe < capacity; ++probe) {
        if (!table[i].count) {
            table[i] = (zvtx_request){tile, 1};
            return true;
        }
        if (zvtx_index(cache, table[i].tile) == key) {
            ++table[i].count;
            return true;
        }
        if (++i == capacity)
            i = 0;
    }
    return false;
}

static bool ahead(const zvtx_cache *cache, zvtx_request a, zvtx_request b)
{
    if (a.tile.mip != b.tile.mip)
        return a.tile.mip > b.tile.mip;
    if (a.count != b.count)
        return a.count > b.count;
    return zvtx_index(cache, a.tile) < zvtx_index(cache, b.tile);
}

// Max heap over the compacted requests. Extract only the affordable prefix.
static void sift(const zvtx_cache *cache, zvtx_request *heap, size_t n, size_t i)
{
    zvtx_request item = heap[i];
    while (i < n / 2) {
        size_t child = i * 2 + 1;
        if (child + 1 < n && ahead(cache, heap[child + 1], heap[child]))
            ++child;
        if (!ahead(cache, heap[child], item))
            break;
        heap[i] = heap[child];
        i = child;
    }
    heap[i] = item;
}

static size_t collect(zvtx_cache *cache, uint64_t frame, zvtx_request *table, size_t n)
{
    size_t missing = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!table[i].count)
            continue;
        zvtx_tile t = table[i].tile;
        zvtx_mapping used = zvtx_resolve_indirection(cache, t, frame);
        if (used.resident_mip != t.mip)
            table[missing++] = table[i];
    }
    return missing;
}

size_t zvtx_plan(zvtx_cache *cache, uint64_t frame, const zvtx_tile *feedback,
                 size_t length, zvtx_request *scratch, size_t capacity,
                 zvtx_request *uploads, size_t limit)
{
    if (!cache || !cache->page_count || !capacity)
        return SIZE_MAX;
    if (!zvtx_disjoint(cache, (zvtx_span){feedback, length, sizeof *feedback},
                       (zvtx_span){scratch, capacity, sizeof *scratch},
                       (zvtx_span){uploads, limit, sizeof *uploads}))
        return SIZE_MAX;
    memset(scratch, 0, capacity * sizeof *scratch);
    for (size_t i = 0; i < length; ++i) {
        if (!zvtx_valid(cache, feedback[i]) ||
            !record(cache, scratch, capacity, feedback[i]))
            return SIZE_MAX;
    }

    size_t n = collect(cache, frame, scratch, capacity);
    size_t budget = cache->config.max_uploads_per_frame;
    size_t available = cache->slot_count - cache->config.textures;
    if (limit > budget)
        limit = budget;
    if (limit > available)
        limit = available;
    if (limit > n)
        limit = n;
    for (size_t i = n / 2; i; --i)
        sift(cache, scratch, n, i - 1);
    for (size_t i = 0; i < limit; ++i) {
        uploads[i] = scratch[0];
        scratch[0] = scratch[--n];
        if (n)
            sift(cache, scratch, n, 0);
    }
    return limit;
}
