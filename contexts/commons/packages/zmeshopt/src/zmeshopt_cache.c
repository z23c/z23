/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshopt/zmeshopt.h"
#include "zmeshopt_internal.h"

#include <string.h>

/* Newest vertex sits at the high index. FIFO ignores hits.
 * LRU slides a hit to the newest slot. */
static void touch(uint32_t *q, uint32_t *n, uint32_t cache_size, uint32_t v,
                  int lru, uint32_t *misses)
{
    uint32_t i = 0;
    while (i < *n && q[i] != v)
        ++i;
    if (i < *n) {
        if (lru && i + 1u < *n) {
            memmove(&q[i], &q[i + 1u], (*n - i - 1u) * sizeof q[0]);
            q[*n - 1u] = v;
        }
        return;
    }
    *misses += 1u;
    if (*n < cache_size) {
        q[(*n)++] = v;
        return;
    }
    memmove(q, q + 1, (cache_size - 1u) * sizeof q[0]);
    q[cache_size - 1u] = v;
}

static int analyze_args(const uint32_t *indices, uint32_t index_count,
                        uint32_t vertex_count, uint32_t cache_size,
                        uint32_t policy, uint8_t *seen,
                        struct zmeshopt_cache_stats *out)
{
    size_t ibytes = 0;
    int st = zmeshopt_check_indices(indices, index_count, vertex_count);
    if (st != ZMESHOPT_OK)
        return st;
    if (out == 0)
        return ZMESHOPT_ERR_NULL;
    if (cache_size == 0u || cache_size > ZMESHOPT_CACHE_MAX)
        return ZMESHOPT_ERR_CACHE;
    if (policy != ZMESHOPT_CACHE_FIFO && policy != ZMESHOPT_CACHE_LRU)
        return ZMESHOPT_ERR_CACHE;
    if (vertex_count != 0u && seen == 0)
        return ZMESHOPT_ERR_NULL;
    if (zmeshopt_span(index_count, sizeof *indices, &ibytes) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_overlap(seen, vertex_count, indices, ibytes))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(seen, vertex_count, out, sizeof *out))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(indices, ibytes, out, sizeof *out))
        return ZMESHOPT_ERR_ALIAS;
    return ZMESHOPT_OK;
}

static uint32_t ratio_milli(uint32_t num, uint32_t den)
{
    if (den == 0u)
        return 0u;
    return (uint32_t)(((uint64_t)num * 1000ull) / den);
}

int zmeshopt_cache_analyze(const uint32_t *indices, uint32_t index_count,
                           uint32_t vertex_count, uint32_t cache_size,
                           uint32_t policy, uint8_t *seen,
                           struct zmeshopt_cache_stats *out)
{
    uint32_t q[ZMESHOPT_CACHE_MAX];
    uint32_t n = 0;
    uint32_t misses = 0;
    uint32_t unique = 0;
    uint32_t i;
    uint32_t tris;
    int lru;
    int st = analyze_args(indices, index_count, vertex_count, cache_size,
                          policy, seen, out);
    if (st != ZMESHOPT_OK)
        return st;
    if (vertex_count != 0u)
        memset(seen, 0, vertex_count);
    lru = policy == ZMESHOPT_CACHE_LRU;
    for (i = 0; i < index_count; ++i) {
        uint32_t v = indices[i];
        if (seen[v] == 0) {
            seen[v] = 1;
            ++unique;
        }
        touch(q, &n, cache_size, v, lru, &misses);
    }
    tris = index_count / 3u;
    *out = (struct zmeshopt_cache_stats){
        .cache_size = cache_size,
        .policy = policy,
        .triangles = tris,
        .references = index_count,
        .misses = misses,
        .unique_vertices = unique,
        .acmr_milli = ratio_milli(misses, tris),
        .atvr_milli = ratio_milli(misses, unique),
    };
    return ZMESHOPT_OK;
}
