/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPW_INTERNAL_H
#define ZPW_INTERNAL_H

#include "zposewarp/zposewarp.h"
#include <math.h>
#include <float.h>

typedef zfootik_vec pw_vec;

typedef struct {
    zpw_rig rig;
    zanim_trs local[ZSK_MAX_BONES], world[ZSK_MAX_BONES];
} pw_frame;

static inline pw_vec pw_from(zanim_vec3 v)
{
    return (pw_vec){v.x, v.y, v.z};
}

static inline zanim_vec3 pw_to(pw_vec v)
{
    return (zanim_vec3){(float)v.x, (float)v.y, (float)v.z};
}

static inline pw_vec pw_add(pw_vec a, pw_vec b)
{
    return (pw_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline pw_vec pw_scale(pw_vec a, double k)
{
    return (pw_vec){a.x*k, a.y*k, a.z*k};
}

static inline pw_vec pw_sub(pw_vec a, pw_vec b)
{
    return pw_add(a, pw_scale(b, -1));
}

static inline double pw_dot(pw_vec a, pw_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline pw_vec pw_cross(pw_vec a, pw_vec b)
{
    return (pw_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline double pw_len(pw_vec v)
{
    return sqrt(pw_dot(v, v));
}

static inline bool pw_finite(pw_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline bool pw_fits(pw_vec v)
{
    return fabs(v.x) <= FLT_MAX && fabs(v.y) <= FLT_MAX && fabs(v.z) <= FLT_MAX;
}

static inline double pw_wrap(double yaw)
{
    return remainder(yaw, 2*acos(-1.0));
}

bool pw_unit(zanim_quat q);
zanim_quat pw_mul(zanim_quat a, zanim_quat b);
zanim_quat pw_inv(zanim_quat q);
pw_vec pw_rotate(zanim_quat q, pw_vec v);
zanim_quat pw_swing(pw_vec from, pw_vec to);
zanim_quat pw_yaw(double angle);
zanim_quat pw_blend(zanim_quat a, zanim_quat b, double weight);

bool pw_begin(pw_frame *f, zpw_rig rig);
bool pw_eval(pw_frame *f);
zpw_status pw_commit(pw_frame *f, zpw_status status);
bool pw_below(const pw_frame *f, uint32_t child, uint32_t ancestor);
bool pw_leg_valid(const pw_frame *f, zpw_leg leg);
zanim_quat pw_parent(const pw_frame *f, uint32_t joint);
zanim_quat pw_aim(pw_frame *f, uint32_t joint, uint32_t child,
                  zanim_quat new_parent, pw_vec direction);

#endif
