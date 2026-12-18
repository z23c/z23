/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAMRIG_INTERNAL_H
#define ZCAMRIG_INTERNAL_H

#include "zcamrig/zcamrig.h"
#include <math.h>

typedef struct zcontract_vec3d cam_vec;

static inline cam_vec cam_widen(struct zcol_vec3 v)
{
    return (cam_vec){v.x, v.y, v.z};
}

static inline cam_vec cam_add(cam_vec a, cam_vec b)
{
    return (cam_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline cam_vec cam_scale(cam_vec v, double s)
{
    return (cam_vec){v.x * s, v.y * s, v.z * s};
}

static inline double cam_dot(cam_vec a, cam_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline double cam_length(cam_vec v)
{
    return sqrt(cam_dot(v, v));
}

static inline bool cam_finite(cam_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline double cam_clamp(double x, double lo, double hi)
{
    return fmin(fmax(x, lo), hi);
}

static inline double cam_ease(double rate, double dt)
{
    return -expm1(-rate * fmin(dt, 64.0 / rate));
}

void cam_track(struct zcamrig_state *state, const struct zcamrig_config *config,
               const struct zcamrig_input *input, double dt, bool snap,
               struct zcamrig_pose *pose, cam_vec *offset);
void cam_orientation(double yaw, double pitch, struct zcamrig_pose *pose);
void cam_view(struct zcamrig_pose *pose);
enum zcontract_err cam_place(const struct zcamrig_config *config,
                             const struct zcol_aabb *boxes, size_t count,
                             cam_vec eye, cam_vec offset, double dt, bool snap,
                             struct zcamrig_state *state, struct zcamrig_pose *pose);

#endif
