/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZM_INTERNAL_H
#define ZM_INTERNAL_H
#include "zmetaball/zmetaball.h"
#include <math.h>
#include <float.h>

typedef zm_vec V;
static inline V add(V a, V b) { return (V){a.x+b.x, a.y+b.y, a.z+b.z}; }
static inline V sub(V a, V b) { return (V){a.x-b.x, a.y-b.y, a.z-b.z}; }
static inline V mul(V a, double k) { return (V){a.x*k, a.y*k, a.z*k}; }
static inline double dot(V a, V b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static inline V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static inline bool valid(V a) { return isfinite(a.x) && isfinite(a.y) && isfinite(a.z); }
static inline V unit(V a)
{
    double d = hypot(hypot(a.x, a.y), a.z);
    if (!isfinite(d) || d == 0) return (V){NAN, NAN, NAN};
    return (V){a.x/d, a.y/d, a.z/d};
}

typedef struct { const void *p; size_t count, width; } region;
#define REGION(p,n) ((region){(p),(n),sizeof *(p)})
static inline bool separate(const region *r, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t a = (uintptr_t)r[i].p;
        if (!a || !r[i].count || r[i].count > (UINTPTR_MAX-a)/r[i].width) return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)r[j].p;
            if (a < b+r[j].width*r[j].count && b < a+r[i].width*r[i].count)
                return false;
        }
    }
    return true;
}
#endif
