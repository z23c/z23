/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZC_INTERNAL_H
#define ZC_INTERNAL_H
#include "zclothsim/zclothsim.h"
#include <math.h>

typedef zc_vec vec;

static inline vec add(vec a, vec b)
{
    return (vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline vec sub(vec a, vec b)
{
    return (vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static inline vec mul(vec a, double k)
{
    return (vec){a.x*k, a.y*k, a.z*k};
}

static inline double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline double length(vec a)
{
    return sqrt(dot(a,a));
}

static inline bool bounded(vec a)
{
    return fabs(a.x)<=1e12 && fabs(a.y)<=1e12 && fabs(a.z)<=1e12;
}

bool zc_contacts(zc_cloth *s, const vec *old);
#endif
