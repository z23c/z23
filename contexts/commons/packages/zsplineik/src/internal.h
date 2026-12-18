/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSI_INTERNAL_H
#define ZSI_INTERNAL_H

#include "zsplineik/zsplineik.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef zsi_vec vec;
static inline vec add(vec a, vec b) { return (vec){a.x+b.x, a.y+b.y, a.z+b.z}; }
static inline vec sub(vec a, vec b) { return (vec){a.x-b.x, a.y-b.y, a.z-b.z}; }
static inline vec mul(vec a, double s) { return (vec){a.x*s, a.y*s, a.z*s}; }
static inline double dot(vec a, vec b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static inline double norm(vec a) { return hypot(hypot(a.x,a.y),a.z); }
static inline bool valid(vec a) { return isfinite(a.x) && isfinite(a.y) && isfinite(a.z); }

static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline bool unit(vec a, vec *out)
{
    double d = norm(a);
    if (!(d > 0) || !isfinite(d)) return false;
    *out = (vec){a.x/d, a.y/d, a.z/d};
    return true;
}

static inline bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!a || !b || na > UINTPTR_MAX-x || nb > UINTPTR_MAX-y) return false;
    return x+na <= y || y+nb <= x;
}

static inline bool table_ok(const zsi_span *t, size_t n, const void *out, size_t bytes)
{
    return n && n <= PTRDIFF_MAX/sizeof(*t) && n < 0x1p52 &&
           separate(t, n*sizeof(*t), out, bytes);
}
#endif
