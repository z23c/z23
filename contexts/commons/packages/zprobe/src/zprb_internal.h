// SPDX-License-Identifier: Apache-2.0
#ifndef ZPRB_INTERNAL_H
#define ZPRB_INTERNAL_H

#include "zprobe/zprobe.h"
#include <math.h>

static inline bool finite3(zprb_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static inline zprb_vec add(zprb_vec a, zprb_vec b)
{
    return (zprb_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zprb_vec scale(zprb_vec a, double k)
{
    return (zprb_vec){a.x * k, a.y * k, a.z * k};
}

static inline double dot(zprb_vec a, zprb_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline double length3(zprb_vec a)
{
    return hypot(hypot(a.x, a.y), a.z);
}

static inline bool unit(zprb_vec a, zprb_vec *out)
{
    double len = length3(a);
    if (!isfinite(len) || len == 0)
        return false;
    *out = (zprb_vec){a.x/len, a.y/len, a.z/len};
    return true;
}

bool zprb_rays_valid(const zprb_ray *rays, size_t count);
bool zprb_grid_valid(const zprb_grid *grid);

#endif
