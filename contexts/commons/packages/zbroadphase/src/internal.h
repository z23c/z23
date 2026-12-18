/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZB_INTERNAL_H
#define ZB_INTERNAL_H
#include <zbroadphase/zbroadphase.h>
#include <math.h>

static inline bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (n > UINTPTR_MAX - x || m > UINTPTR_MAX - y) return false;
    return x + n <= y || y + m <= x;
}

static inline bool outside(const zb_tree *t, const void *p, size_t n)
{
    return separate(t, sizeof *t, p, n) &&
           separate(t->nodes, t->capacity * sizeof(zb_node), p, n);
}

static inline bool bounded(double x)
{
    return x >= -1e140 && x <= 1e140;
}

static inline double area(zb_box b)
{
    double x = b.hi[0] - b.lo[0], y = b.hi[1] - b.lo[1], z = b.hi[2] - b.lo[2];
    return 2 * (x*y + y*z + z*x);
}

static const zb_id missing = {ZB_NONE, 0};
#endif
