/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zspr_internal.h"
#include <math.h>
#include <string.h>

void zspr_vehicle_basis(const struct zhdl_pose *pose,
                        struct zhdl_vec3 *out_right,
                        struct zhdl_vec3 *out_up,
                        struct zhdl_vec3 *out_forward)
{
    float cy = cosf(pose->yaw_rad);
    float sy = sinf(pose->yaw_rad);
    float cp = cosf(pose->pitch_rad);
    float sp = sinf(pose->pitch_rad);
    float cr = cosf(pose->roll_rad);
    float sr = sinf(pose->roll_rad);

    out_right->x = cy * cr + sy * sp * sr;
    out_right->y = cp * sr;
    out_right->z = -sy * cr + cy * sp * sr;

    out_up->x = -cy * sr + sy * sp * cr;
    out_up->y = cp * cr;
    out_up->z = sy * sr + cy * sp * cr;

    out_forward->x = -sy * cp;
    out_forward->y = sp;
    out_forward->z = -cy * cp;
}

struct zhdl_vec3 zspr_to_world(const struct zhdl_pose *pose,
                               struct zhdl_vec3 right,
                               struct zhdl_vec3 up,
                               struct zhdl_vec3 forward,
                               struct zhdl_vec3 local)
{
    return (struct zhdl_vec3){
        pose->position.x + right.x * local.x + up.x * local.y - forward.x * local.z,
        pose->position.y + right.y * local.x + up.y * local.y - forward.y * local.z,
        pose->position.z + right.z * local.x + up.z * local.y - forward.z * local.z
    };
}

void zspr_default_vehicle(struct zspr_vehicle_input *vehicle)
{
    if (!vehicle) return;
    memset(vehicle, 0, sizeof(*vehicle));
    vehicle->speed_m_s = 11.5f;
    vehicle->velocity = (struct zhdl_vec3){0.0f, 0.0f, -11.5f};
    vehicle->blade_angle_rad = 0.42f;
    vehicle->blade_width_m = 3.4f;
    vehicle->blade_lowered = 1.0f;
    vehicle->snow_depth_m = 0.24f;
    /* 6-wheel tandem axle layout: FL, FR, ML, MR, RL, RR (local RH coords). */
    vehicle->wheel_offsets[0] = (struct zhdl_vec3){-1.15f, 0.48f, -2.55f};
    vehicle->wheel_offsets[1] = (struct zhdl_vec3){ 1.15f, 0.48f, -2.55f};
    vehicle->wheel_offsets[2] = (struct zhdl_vec3){-1.18f, 0.50f,  1.25f};
    vehicle->wheel_offsets[3] = (struct zhdl_vec3){ 1.18f, 0.50f,  1.25f};
    vehicle->wheel_offsets[4] = (struct zhdl_vec3){-1.18f, 0.50f,  2.65f};
    vehicle->wheel_offsets[5] = (struct zhdl_vec3){ 1.18f, 0.50f,  2.65f};
}

void zspr_default_env(struct zspr_env_cfg *env)
{
    if (!env) return;
    memset(env, 0, sizeof(*env));
    env->wind_m_s = (struct zhdl_vec3){3.2f, -0.15f, 1.4f};
    env->camera_pos = (struct zhdl_vec3){0.0f, 3.2f, 8.0f};
    env->ambient_half_extent = (struct zhdl_vec3){24.0f, 14.0f, 24.0f};
    env->ambient_sky_rgb = (struct zhdl_rgb){0.07f, 0.09f, 0.14f};
    env->gravity_m_s2 = 9.81f;
    env->turbulence_strength = 2.4f;
    env->snowfall_intensity = 1.0f;
    env->ground_y = 0.0f;
}

static void zspr_seed_ambient(struct zspr_system *sys, const struct zspr_env_cfg *env)
{
    for (uint32_t i = 0; i < sys->ambient_count; ++i) {
        struct zspr_particle *p = &sys->particles[i];
        p->kind = ZSPR_KIND_AMBIENT_SNOW;
        p->pos.x = env->camera_pos.x + zspr_rng_sym(&sys->rng_state) * env->ambient_half_extent.x;
        p->pos.y = env->camera_pos.y + zspr_rng_sym(&sys->rng_state) * env->ambient_half_extent.y;
        p->pos.z = env->camera_pos.z + zspr_rng_sym(&sys->rng_state) * env->ambient_half_extent.z;
        p->vel.x = env->wind_m_s.x * 0.6f + zspr_rng_sym(&sys->rng_state) * 0.45f;
        p->vel.y = -(1.15f + zspr_rng_01(&sys->rng_state) * 0.95f);
        p->vel.z = env->wind_m_s.z * 0.6f + zspr_rng_sym(&sys->rng_state) * 0.45f;
        p->size = 0.025f + zspr_rng_01(&sys->rng_state) * 0.045f;
        p->age_s = zspr_rng_01(&sys->rng_state) * 10.0f;
        p->life_s = 10.0f;
        p->drag = 1.8f;
        p->base_alpha = 0.65f + zspr_rng_01(&sys->rng_state) * 0.30f;
    }
}

static bool zspr_all_finite(const float *vals, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (!isfinite(vals[i])) return false;
    }
    return true;
}

static bool zspr_valid_env(const struct zspr_env_cfg *env)
{
    if (!env) return false;
    const float vals[] = {
        env->wind_m_s.x, env->wind_m_s.y, env->wind_m_s.z,
        env->camera_pos.x, env->camera_pos.y, env->camera_pos.z,
        env->ambient_half_extent.x, env->ambient_half_extent.y, env->ambient_half_extent.z,
        env->ambient_sky_rgb.r, env->ambient_sky_rgb.g, env->ambient_sky_rgb.b,
        env->gravity_m_s2, env->turbulence_strength, env->snowfall_intensity, env->ground_y
    };
    if (!zspr_all_finite(vals, sizeof(vals) / sizeof(vals[0]))) return false;
    return env->ambient_half_extent.x > 0.5f &&
           env->ambient_half_extent.y > 0.5f &&
           env->ambient_half_extent.z > 0.5f;
}

static bool zspr_valid_vehicle(const struct zspr_vehicle_input *v)
{
    if (!v) return false;
    const float vals[] = {
        v->pose.position.x, v->pose.position.y, v->pose.position.z,
        v->pose.yaw_rad, v->pose.pitch_rad, v->pose.roll_rad,
        v->velocity.x, v->velocity.y, v->velocity.z,
        v->speed_m_s, v->blade_angle_rad, v->blade_width_m,
        v->blade_lowered, v->snow_depth_m
    };
    if (!zspr_all_finite(vals, sizeof(vals) / sizeof(vals[0]))) return false;
    for (int i = 0; i < ZSPR_WHEEL_COUNT; ++i) {
        const float w[3] = {
            v->wheel_offsets[i].x, v->wheel_offsets[i].y, v->wheel_offsets[i].z
        };
        if (!zspr_all_finite(w, 3)) return false;
    }
    return true;
}

enum zcontract_err zspr_init(struct zspr_system *sys,
                             struct zspr_particle *particles,
                             uint32_t capacity,
                             uint32_t ambient_target,
                             uint64_t seed,
                             const struct zspr_env_cfg *env)
{
    if (!sys || !particles || capacity == 0 || ambient_target > capacity ||
        !zspr_valid_env(env)) {
        return ZCONTRACT_INVALID_ARG;
    }
    memset(sys, 0, sizeof(*sys));
    memset(particles, 0, (size_t)capacity * sizeof(*particles));
    sys->particles = particles;
    sys->capacity = capacity;
    sys->ambient_count = ambient_target;
    sys->dynamic_cursor = ambient_target;
    sys->rng_state = seed ^ UINT64_C(0x517cc1b727220a95);
    zspr_seed_ambient(sys, env);
    return ZCONTRACT_OK;
}

struct zspr_particle *zspr_alloc_dynamic(struct zspr_system *sys)
{
    if (sys->ambient_count >= sys->capacity) return NULL;
    uint32_t dyn_span = sys->capacity - sys->ambient_count;
    for (uint32_t probe = 0; probe < dyn_span; ++probe) {
        uint32_t idx = sys->ambient_count +
                       ((sys->dynamic_cursor - sys->ambient_count + probe) % dyn_span);
        if (sys->particles[idx].kind == ZSPR_KIND_NONE) {
            sys->dynamic_cursor = sys->ambient_count +
                                  ((idx - sys->ambient_count + 1) % dyn_span);
            return &sys->particles[idx];
        }
    }
    /* Ring-buffer recycle oldest dynamic slot when full. */
    uint32_t idx = sys->dynamic_cursor;
    sys->dynamic_cursor = sys->ambient_count +
                          ((idx - sys->ambient_count + 1) % dyn_span);
    return &sys->particles[idx];
}

enum zcontract_err zspr_step(struct zspr_system *sys,
                             const struct zspr_vehicle_input *vehicle,
                             const struct zspr_env_cfg *env,
                             float dt_s)
{
    if (!sys || !sys->particles || !zspr_valid_vehicle(vehicle) || !zspr_valid_env(env)) {
        return ZCONTRACT_INVALID_ARG;
    }
    if (!isfinite(dt_s) || dt_s <= 0.0f || dt_s > 0.25f) {
        return ZCONTRACT_INVALID_ARG;
    }
    sys->sim_time_s += dt_s;
    zspr_emit_all(sys, vehicle, env, dt_s);
    zspr_sim_particles(sys, env, dt_s);
    return ZCONTRACT_OK;
}

enum zcontract_err zspr_query_stats(const struct zspr_system *sys,
                                    struct zspr_stats *out)
{
    if (!sys || !sys->particles || !out) return ZCONTRACT_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    for (uint32_t i = 0; i < sys->capacity; ++i) {
        enum zspr_kind k = sys->particles[i].kind;
        if (k == ZSPR_KIND_NONE) continue;
        out->total_active++;
        if (k == ZSPR_KIND_BLADE_PLUME) out->blade_plume_count++;
        else if (k == ZSPR_KIND_WAKE) out->wake_count++;
        else if (k == ZSPR_KIND_WHEEL_SPRAY) out->wheel_spray_count++;
        else if (k == ZSPR_KIND_AMBIENT_SNOW) out->ambient_snow_count++;
    }
    return ZCONTRACT_OK;
}
