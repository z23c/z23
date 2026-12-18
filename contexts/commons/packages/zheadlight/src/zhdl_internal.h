/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZHDL_INTERNAL_H
#define ZHDL_INTERNAL_H

#include "zheadlight/zheadlight.h"
#include <math.h>
#include <string.h>

static inline float zhdl_clampf(float v, float lo, float hi)
{
    if (!(v >= lo)) return lo;
    if (v > hi) return hi;
    return v;
}

static inline float zhdl_smoothstep(float e0, float e1, float x)
{
    if (e1 <= e0) return x >= e1 ? 1.0f : 0.0f;
    float t = zhdl_clampf((x - e0) / (e1 - e0), 0.0f, 1.0f);
    return t * t * (3.0f - 2.0f * t);
}

static inline struct zhdl_vec3 zhdl_vsub(struct zhdl_vec3 a, struct zhdl_vec3 b)
{
    return (struct zhdl_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline struct zhdl_vec3 zhdl_vadd(struct zhdl_vec3 a, struct zhdl_vec3 b)
{
    return (struct zhdl_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline struct zhdl_vec3 zhdl_vscale(struct zhdl_vec3 a, float s)
{
    return (struct zhdl_vec3){a.x * s, a.y * s, a.z * s};
}

static inline float zhdl_vdot(struct zhdl_vec3 a, struct zhdl_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline struct zhdl_vec3 zhdl_vcross(struct zhdl_vec3 a, struct zhdl_vec3 b)
{
    return (struct zhdl_vec3){
        a.y * b.z - a.z * b.y,
        a.z * b.x - a.x * b.z,
        a.x * b.y - a.y * b.x
    };
}

static inline float zhdl_vlen(struct zhdl_vec3 a)
{
    return sqrtf(zhdl_vdot(a, a));
}

static inline struct zhdl_vec3 zhdl_vnorm(struct zhdl_vec3 a)
{
    float len = zhdl_vlen(a);
    if (len < 1e-6f) return (struct zhdl_vec3){0.0f, 0.0f, -1.0f};
    return zhdl_vscale(a, 1.0f / len);
}

void zhdl_pose_basis(const struct zhdl_pose *pose,
                     struct zhdl_vec3 *out_right,
                     struct zhdl_vec3 *out_up,
                     struct zhdl_vec3 *out_forward);

struct zhdl_vec3 zhdl_pose_point(const struct zhdl_pose *pose,
                                 struct zhdl_vec3 right,
                                 struct zhdl_vec3 up,
                                 struct zhdl_vec3 forward,
                                 struct zhdl_vec3 local);

void zhdl_eval_beacon(const struct zhdl_beacon_cfg *cfg,
                      const struct zhdl_pose *pose,
                      struct zhdl_vec3 right,
                      struct zhdl_vec3 up,
                      struct zhdl_vec3 forward,
                      float time_sec,
                      struct zhdl_beacon_state *out);

#endif
