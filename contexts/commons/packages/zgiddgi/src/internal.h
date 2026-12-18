/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGI_INTERNAL_H
#define ZGI_INTERNAL_H
#include "zgiddgi/zgiddgi.h"
#include <math.h>
#include <stdint.h>

#define ZGI_PI 3.14159265358979323846

static inline zgi_vec add(zgi_vec a, zgi_vec b)
{
    return (zgi_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline zgi_vec scale(zgi_vec a, double s)
{
    return (zgi_vec){a.x*s, a.y*s, a.z*s};
}

static inline double dot(zgi_vec a, zgi_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline bool bounded(zgi_vec a)
{
    return fabs(a.x) <= 1e30 && fabs(a.y) <= 1e30 && fabs(a.z) <= 1e30;
}

static inline bool color(zgi_vec a)
{
    return bounded(a) && a.x >= 0 && a.y >= 0 && a.z >= 0;
}

static inline bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x < n : x-y < m;
}

#endif
