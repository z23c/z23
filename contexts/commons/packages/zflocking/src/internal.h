/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZF_INTERNAL_H
#define ZF_INTERNAL_H
#include "zflocking/zflocking.h"
#include <math.h>

static inline zf_vec add(zf_vec a, zf_vec b)
{
    return (zf_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline zf_vec sub(zf_vec a, zf_vec b)
{
    return (zf_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static inline zf_vec mul(zf_vec a, double k)
{
    return (zf_vec){a.x*k, a.y*k, a.z*k};
}

static inline double dot(zf_vec a, zf_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline double length(zf_vec a)
{
    return sqrt(dot(a,a));
}

static inline zf_vec unit(zf_vec a, zf_vec fallback)
{
    double d = length(a);
    return d > 1e-30 ? mul(a,1/d) : fallback;
}

static inline zf_vec limit(zf_vec a, double cap)
{
    double d = length(a);
    return d > cap ? mul(a,cap/d) : a;
}

static inline zf_vec cross(zf_vec a, zf_vec b)
{
    return (zf_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

bool zf_valid(zf_vec a);
bool zf_disjoint(const void *a, size_t n, const void *b, size_t m);
bool zf_ready(zf_workspace *w, zf_agent *a, size_t n, zf_motion m);
bool zf_apply(zf_workspace *w, zf_agent *a, size_t n, double dt);
zf_vec zf_solve(zf_workspace *w, size_t count, size_t fixed, double speed, zf_vec goal);
#endif
