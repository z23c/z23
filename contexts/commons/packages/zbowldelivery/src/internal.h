/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBD_INTERNAL_H
#define ZBD_INTERNAL_H

#include "zbowldelivery/zbowldelivery.h"
#include <math.h>

#define ZBD_RAD (0.017453292519943295769)
#define ZBD_G 9.80665
#define ZBD_H ZBD_SUBSTEP_S

static inline zbd_vec3 zbd_add(zbd_vec3 a, zbd_vec3 b)
{
    return (zbd_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zbd_vec3 zbd_scale(zbd_vec3 v, double s)
{
    return (zbd_vec3){v.x * s, v.y * s, v.z * s};
}

static inline double zbd_dot(zbd_vec3 a, zbd_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline double zbd_norm(zbd_vec3 v)
{
    return sqrt(zbd_dot(v, v));
}

static inline double zbd_clamp(double x, double low, double high)
{
    return fmin(high, fmax(low, x));
}

static inline bool zbd_range(double value, double low, double high)
{
    return value >= low && value <= high;
}

bool zbd_overlap(const void *a, size_t an, const void *b, size_t bn);
void zbd_geometry(struct zbd_world *w, bool held, struct zbd_joint roll, bool track_ball);
struct zbd_joint zbd_roll(const struct zbd_world *w);
double zbd_shoulder_load(const struct zbd_world *w, bool held, double *gravity_nm);
void zbd_finger_spin(struct zbd_world *w, const struct zbd_control_input *u,
                     struct zbd_joint roll, zbd_vec3 previous_spin);
void zbd_handoff(struct zbd_world *w);

#endif
