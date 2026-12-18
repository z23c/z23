/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZH_INTERNAL_H
#define ZH_INTERNAL_H
#include "zhairphys/zhairphys.h"
#include <math.h>

typedef zh_vec V;
static inline V add(V a, V b) { return (V){a.x+b.x, a.y+b.y, a.z+b.z}; }
static inline V sub(V a, V b) { return (V){a.x-b.x, a.y-b.y, a.z-b.z}; }
static inline V mul(V a, double k) { return (V){a.x*k, a.y*k, a.z*k}; }
static inline double dot(V a, V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static inline V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static inline double norm(V a) { return hypot(hypot(a.x,a.y),a.z); }
static inline V normal(V v, V t) { return sub(v,mul(t,dot(v,t))); }
static inline bool scalar(double x) { return fabs(x) <= 1e30; }
static inline bool valid(V v) { return scalar(v.x) && scalar(v.y) && scalar(v.z); }
static inline bool positive(double x) { return x >= 1e-15 && scalar(x); }
static inline bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x >= n : x-y >= m;
}
#endif
