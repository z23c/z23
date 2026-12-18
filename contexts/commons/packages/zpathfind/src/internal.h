/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZP_INTERNAL_H
#define ZP_INTERNAL_H
#include "zpathfind/zpathfind.h"
#include <math.h>
#include <stdint.h>

typedef struct { const void *data; size_t count, width; } zp_span;

static inline bool separate(zp_span a, zp_span b)
{
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    if (!x || !y || a.count > (UINTPTR_MAX-x)/a.width ||
        b.count > (UINTPTR_MAX-y)/b.width) return false;
    return x+a.count*a.width <= y || y+b.count*b.width <= x;
}

static inline size_t cells(zp_grid g)
{
    if (!g.walls || !g.width || !g.height || g.width > INT32_MAX/g.height) return 0;
    return g.width*g.height;
}

static inline bool buffers(zp_grid g, zp_span work, zp_span other)
{
    size_t n = cells(g);
    zp_span walls = {g.walls, n, 1};
    return n && work.count >= n && other.count && separate(work, other) &&
           separate(work, walls) && separate(other, walls);
}
#endif
