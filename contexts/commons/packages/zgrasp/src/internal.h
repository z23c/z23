/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZG_INTERNAL_H
#define ZG_INTERNAL_H

#include "zgrasp/zgrasp.h"
#include <math.h>

static inline zg_vec3 zg_add(zg_vec3 a, zg_vec3 b)
{
    return (zg_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zg_vec3 zg_scale(zg_vec3 v, double s)
{
    return (zg_vec3){v.x * s, v.y * s, v.z * s};
}

static inline zg_vec3 zg_sub(zg_vec3 a, zg_vec3 b)
{
    return zg_add(a, zg_scale(b, -1));
}

static inline double zg_dot(zg_vec3 a, zg_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline zg_vec3 zg_cross(zg_vec3 a, zg_vec3 b)
{
    return (zg_vec3){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static inline double zg_max_abs(zg_vec3 v)
{
    return fmax(fmax(fabs(v.x), fabs(v.y)), fabs(v.z));
}

bool zg_finite(zg_vec3 v);
bool zg_unit(zg_vec3 v, zg_vec3 *out);
bool zg_valid_pose(const zg_pose *p);
double zg_width(const zg_shape *s);
double zg_bound(const zg_shape *s);
double zg_min_dimension(const zg_shape *s);
zg_vec3 zg_rotate(zg_quat q, zg_vec3 v);
zg_vec3 zg_unrotate(zg_quat q, zg_vec3 v);
zg_quat zg_basis_quat(zg_vec3 x, zg_vec3 y, zg_vec3 z);
bool zg_blocked(const zg_request *r, const zg_hand *h, zg_vec3 travel);

#endif
