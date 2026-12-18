/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZS_MASKS_H
#define ZS_MASKS_H
#include "zsubdiv/zsubdiv.h"
#include <math.h>

static inline zs_vec add(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline zs_vec scale(zs_vec a, double t)
{
    return (zs_vec){a.x*t, a.y*t, a.z*t};
}

static inline zs_vec mix(zs_vec a, zs_vec b, double t)
{
    return add(scale(a, 1-t), scale(b, t));
}

zs_vec zs_edge(zs_scheme, zs_vec, zs_vec, zs_vec, zs_vec, double);
zs_vec zs_vertex(const zs_star *, zs_scheme);
bool zs_evaluate(zs_star *, zs_scheme, zs_sample *);
#endif
