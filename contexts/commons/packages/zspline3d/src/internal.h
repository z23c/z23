/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZS_INTERNAL_H
#define ZS_INTERNAL_H
#include "zspline3d/zspline3d.h"
#include <math.h>
#include <stdint.h>

static inline zs_vec add(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}
static inline zs_vec mul(zs_vec a, double k)
{
    return (zs_vec){a.x*k, a.y*k, a.z*k};
}
static inline zs_vec sub(zs_vec a, zs_vec b)
{
    return add(a, mul(b,-1));
}
static inline double dot(zs_vec a, zs_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}
static inline zs_vec cross(zs_vec a, zs_vec b)
{
    return (zs_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static inline double norm(zs_vec a)
{
    return hypot(hypot(a.x,a.y),a.z);
}
static inline bool valid(zs_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}
zs_sample zs_local(zs_curve c, size_t span, double t);
#endif
