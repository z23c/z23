/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRE_INTERNAL_H
#define ZRE_INTERNAL_H

#include "zroadedit/zroadedit.h"
#include <math.h>

typedef struct { zre_vec a, b, c; } zre_velocity;

static inline zre_vec zre_add(zre_vec a, zre_vec b)
{
    return (zre_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zre_vec zre_scale(zre_vec v, double s)
{
    return (zre_vec){v.x * s, v.y * s, v.z * s};
}

static inline zre_vec zre_sub(zre_vec a, zre_vec b)
{
    return zre_add(a, zre_scale(b, -1));
}

static inline zre_vec zre_blend(zre_vec a, zre_vec b, double t)
{
    return zre_add(zre_scale(a, 1 - t), zre_scale(b, t));
}

static inline bool zre_finite(zre_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline double zre_norm(zre_vec v)
{
    return hypot(hypot(v.x, v.z), v.y);
}

static inline double zre_dot(zre_vec a, zre_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline zre_vec zre_cross(zre_vec a, zre_vec b)
{
    return (zre_vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

zre_velocity zre_derivatives(zre_vec start, zre_vec end, const zre_segment *seg);
bool zre_split_sample(const zre_network *net, const zre_segment *seg, double t,
                      zre_vec *position, zre_vec *tangent);
bool zre_ready(const zre_network *net);
bool zre_template_exists(zre_template kind);
uint64_t zre_digest(const zre_network *net);

#endif
