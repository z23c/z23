/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFS_INTERNAL_H
#define ZFS_INTERNAL_H
#include "zfluidsurf/zfluidsurf.h"
#include <math.h>

static inline bool zfs_span(const void *p, size_t n, size_t width)
{
    return n == 0 || (p && n <= PTRDIFF_MAX / width &&
                      (uintptr_t)p <= UINTPTR_MAX - n * width);
}

static inline bool zfs_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    return na && nb && (uintptr_t)a < (uintptr_t)b + nb &&
           (uintptr_t)b < (uintptr_t)a + na;
}

static inline bool zfs_valid(zfs_point p)
{
    for (int i = 0; i < 3; ++i)
        if (!(fabs(p.v[i]) <= 1e20)) return false;
    return true;
}
#endif
