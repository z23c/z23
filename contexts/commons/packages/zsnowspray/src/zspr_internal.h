/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSPR_INTERNAL_H
#define ZSPR_INTERNAL_H

#include "zsnowspray/zsnowspray.h"
#include <math.h>

static inline float zspr_clampf(float v, float lo, float hi)
{
    if (!(v >= lo)) return lo;
    if (v > hi) return hi;
    return v;
}

static inline uint64_t zspr_rng_u64(uint64_t *state)
{
    uint64_t x = *state + UINT64_C(0x9e3779b97f4a7c15);
    *state = x;
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static inline float zspr_rng_01(uint64_t *state)
{
    return (float)(zspr_rng_u64(state) >> 40) * (1.0f / 16777216.0f);
}

static inline float zspr_rng_sym(uint64_t *state)
{
    return zspr_rng_01(state) * 2.0f - 1.0f;
}

void zspr_vehicle_basis(const struct zhdl_pose *pose,
                        struct zhdl_vec3 *out_right,
                        struct zhdl_vec3 *out_up,
                        struct zhdl_vec3 *out_forward);

struct zhdl_vec3 zspr_to_world(const struct zhdl_pose *pose,
                               struct zhdl_vec3 right,
                               struct zhdl_vec3 up,
                               struct zhdl_vec3 forward,
                               struct zhdl_vec3 local);

struct zspr_particle *zspr_alloc_dynamic(struct zspr_system *sys);

void zspr_emit_all(struct zspr_system *sys,
                   const struct zspr_vehicle_input *vehicle,
                   const struct zspr_env_cfg *env,
                   float dt_s);

void zspr_sim_particles(struct zspr_system *sys,
                        const struct zspr_env_cfg *env,
                        float dt_s);

#endif
