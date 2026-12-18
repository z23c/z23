/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZS_INTERNAL_H
#define ZS_INTERNAL_H
#include "zsphfluid/zsphfluid.h"
#include <math.h>

static inline zs_vec add(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline zs_vec scale(zs_vec a, double s)
{
    return (zs_vec){a.x*s, a.y*s, a.z*s};
}

static inline zs_vec sub(zs_vec a, zs_vec b)
{
    return add(a, scale(b, -1));
}

static inline double dot(zs_vec a, zs_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

typedef struct { int slot; size_t link; } cursor;

bool zs_next(zs_fluid f, size_t i, cursor *c, size_t *j);
bool zs_bounded(zs_vec a);

#define EACH_NEIGHBOR(f,i,j) \
    for (cursor it = {0, SIZE_MAX}; zs_next(f, i, &it, &j); )
#endif
