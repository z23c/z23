/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnowterrain/zsnowterrain.h"
#include <string.h>

size_t zst_bytes(zst_grid g)
{
    size_t n = (size_t)g.width * g.height;
    return g.cells && n && n <= (SIZE_MAX - 8) / 6 ? 8 + n * 6 : 0;
}

static void header(zst_grid g, uint8_t *p)
{
    memcpy(p, "ZST1", 4);
    p[4] = g.width;
    p[5] = g.width >> 8;
    p[6] = g.height;
    p[7] = g.height >> 8;
}

bool zst_save(zst_grid g, uint8_t *dst, size_t size)
{
    if (!dst || !size || size != zst_bytes(g))
        return false;
    header(g, dst);
    for (size_t i = 8; i < size; i += 6) {
        zst_cell c = *g.cells++;
        for (unsigned j = 0; j < 4; ++j)
            dst[i+j] = c.loose_um >> (8*j);
        dst[i+4] = c.compaction;
        dst[i+5] = c.wetness;
    }
    return true;
}

bool zst_load(zst_grid g, const uint8_t *src, size_t size)
{
    uint8_t expected[8];
    header(g, expected);
    if (!src || !size || size != zst_bytes(g) || memcmp(src, expected, 8))
        return false;
    for (size_t i = 8; i < size; i += 6) {
        uint32_t depth = 0;
        for (unsigned j = 0; j < 4; ++j)
            depth |= (uint32_t)src[i+j] << (8*j);
        *g.cells++ = (zst_cell){depth, src[i+4], src[i+5]};
    }
    return true;
}
