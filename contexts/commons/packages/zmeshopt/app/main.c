/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshopt/zmeshopt.h"

#include <inttypes.h>
#include <stdio.h>

/* Two-by-two grid, eight triangles, reversed so the cache starts cold. */
static void fill_grid(uint32_t *idx)
{
    uint32_t x;
    uint32_t y;
    uint32_t w = 0;
    for (y = 0; y < 2u; ++y) {
        for (x = 0; x < 2u; ++x) {
            uint32_t i0 = y * 3u + x;
            idx[w++] = i0;
            idx[w++] = i0 + 1u;
            idx[w++] = i0 + 3u;
            idx[w++] = i0 + 1u;
            idx[w++] = i0 + 4u;
            idx[w++] = i0 + 3u;
        }
    }
}

static void reverse_tris(uint32_t *dst, const uint32_t *src, uint32_t tris)
{
    uint32_t t;
    for (t = 0; t < tris; ++t) {
        uint32_t s = (tris - 1u - t) * 3u;
        uint32_t d = t * 3u;
        dst[d] = src[s];
        dst[d + 1u] = src[s + 1u];
        dst[d + 2u] = src[s + 2u];
    }
}

int main(void)
{
    uint32_t seq[24];
    uint32_t bad[24];
    uint32_t out[24];
    uint32_t offset[10];
    uint32_t adj[24];
    uint32_t live[9];
    int32_t score[8];
    uint8_t emitted[8];
    uint8_t seen[9];
    int16_t cpos[9];
    struct zmeshopt_reorder_scratch scratch;
    struct zmeshopt_cache_stats before;
    struct zmeshopt_cache_stats after;
    int st;
    fill_grid(seq);
    reverse_tris(bad, seq, 8u);
    st = zmeshopt_cache_analyze(bad, 24u, 9u, 16u, ZMESHOPT_CACHE_FIFO, seen,
                               &before);
    if (st != ZMESHOPT_OK)
        return st;
    scratch.offset = offset;
    scratch.adj = adj;
    scratch.live = live;
    scratch.score = score;
    scratch.emitted = emitted;
    scratch.cpos = cpos;
    st = zmeshopt_reorder(bad, 24u, 9u, &scratch, out);
    if (st != ZMESHOPT_OK)
        return st;
    st = zmeshopt_cache_analyze(out, 24u, 9u, 16u, ZMESHOPT_CACHE_FIFO, seen,
                               &after);
    if (st != ZMESHOPT_OK)
        return st;
    printf("%" PRIu32 " %" PRIu32 "\n", before.misses, after.misses);
    return 0;
}
