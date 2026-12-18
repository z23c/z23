/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZG_INTERNAL_H
#define ZG_INTERNAL_H
#include <stdint.h>
#include <math.h>

typedef struct { const void *ptr; size_t size; } span;
#define SPAN(p,n) ((span){(p),(n)*sizeof *(p)})

static inline bool overlap(span a, span b)
{
    uintptr_t x = (uintptr_t)a.ptr, y = (uintptr_t)b.ptr;
    return x <= y ? y-x < a.size : x-y < b.size;
}

static inline double dot(zg_point a, zg_point b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline double norm(zg_point a)
{
    return hypot(hypot(a.x,a.y),a.z);
}

static inline zg_point scale(zg_point a, double c)
{
    return (zg_point){a.x*c,a.y*c,a.z*c};
}
#endif
