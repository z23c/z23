/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFF_INTERNAL_H
#define ZFF_INTERNAL_H
#include "zflipfluid/zflipfluid.h"

static inline bool bounded(double x)
{
    return x >= -1e30 && x <= 1e30;
}

static inline bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (n > UINTPTR_MAX - x || m > UINTPTR_MAX - y) return false;
    return x < y ? y - x >= n : x - y >= m;
}

size_t zff_shape(zff_grid g);
bool zff_valid(zff_grid g, const zff_particle *p, size_t count);
void zff_wall(zff_grid g, zff_particle *p);
#endif
