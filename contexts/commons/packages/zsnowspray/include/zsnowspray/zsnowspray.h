/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSNOWSPRAY_H
#define ZSNOWSPRAY_H

#include <stddef.h>
#include <stdint.h>
#include "zcontract/zcontract.h"
#include "zheadlight/zheadlight.h"

/* GPU-ready winter particle simulation & instanced vertex/SSBO buffer packer.
 * Simulates blade-tip powder plumes, turbulent wind-advected wakes, 6-wheel
 * slush/snow spray, and camera-wrapped ambient falling snow with per-particle
 * lighting from vehicle headlights, amber beacons, and local streetlights.
 * All buffers are caller-owned; zero heap allocations. */

enum {
    ZSPR_WHEEL_COUNT = 6,
    ZSPR_MAX_STREETLIGHTS = 16,
    ZSPR_TIGHT_INSTANCE_FLOATS = 11
};

enum zspr_kind {
    ZSPR_KIND_NONE = 0,
    ZSPR_KIND_BLADE_PLUME = 1,
    ZSPR_KIND_WAKE = 2,
    ZSPR_KIND_WHEEL_SPRAY = 3,
    ZSPR_KIND_AMBIENT_SNOW = 4
};

struct zspr_particle {
    struct zhdl_vec3 pos;
    struct zhdl_vec3 vel;
    float size;
    float age_s;
    float life_s;
    float drag;
    float base_alpha;
    enum zspr_kind kind;
};

/* Vehicle kinematic & emitter state for one simulation step. */
struct zspr_vehicle_input {
    struct zhdl_pose pose;
    struct zhdl_vec3 velocity;
    float speed_m_s;
    float blade_angle_rad;   /* +yaw casts snow right, -yaw casts left */
    float blade_width_m;
    float blade_lowered;     /* 0 = raised, 1 = plowing contact */
    float snow_depth_m;
    struct zhdl_vec3 wheel_offsets[ZSPR_WHEEL_COUNT];
};

struct zspr_env_cfg {
    struct zhdl_vec3 wind_m_s;
    struct zhdl_vec3 camera_pos;
    struct zhdl_vec3 ambient_half_extent;
    struct zhdl_rgb ambient_sky_rgb;
    float gravity_m_s2;
    float turbulence_strength;
    float snowfall_intensity;
    float ground_y;
};

struct zspr_streetlight {
    struct zhdl_vec3 pos;
    struct zhdl_rgb color;
    float intensity;
    float range_m;
};

struct zspr_light_env {
    const struct zhdl_rig_state *vehicle_rig;
    const struct zspr_streetlight *streetlights;
    uint32_t streetlight_count;
    struct zhdl_rgb ambient_sky;
    struct zhdl_vec3 camera_pos;
    float max_draw_dist_m;
};

struct zspr_stats {
    uint32_t total_active;
    uint32_t blade_plume_count;
    uint32_t wake_count;
    uint32_t wheel_spray_count;
    uint32_t ambient_snow_count;
};

/* 48-byte std430/std140-aligned GPU instance (three vec4s) for Vulkan SSBO or GL VBO.
 * Layout: [pos.xyz, size], [vel.xyz, age_norm], [lit_rgba.xyzw]. */
struct zspr_gpu_instance {
    float pos[3];
    float size;
    float vel[3];
    float age_norm;
    float lit_rgba[4];
};

struct zspr_system {
    struct zspr_particle *particles;
    uint32_t capacity;
    uint32_t ambient_count;
    uint32_t dynamic_cursor;
    uint32_t wheel_cursor;
    uint64_t rng_state;
    float sim_time_s;
    float emit_accum_blade;
    float emit_accum_wake;
    float emit_accum_wheel;
};

/* Populate canonical 6-wheel municipal snowplow emitter offsets and winter environment. */
void zspr_default_vehicle(struct zspr_vehicle_input *vehicle);
void zspr_default_env(struct zspr_env_cfg *env);

/* Initialize caller-owned particle pool and deterministically seed ambient snowflakes. */
enum zcontract_err zspr_init(struct zspr_system *sys,
                             struct zspr_particle *particles,
                             uint32_t capacity,
                             uint32_t ambient_target,
                             uint64_t seed,
                             const struct zspr_env_cfg *env);

/* Advance particle emitters, turbulence, advection, gravity, and toroidal snow wrap. */
enum zcontract_err zspr_step(struct zspr_system *sys,
                             const struct zspr_vehicle_input *vehicle,
                             const struct zspr_env_cfg *env,
                             float dt_s);

/* Compute active counts per particle class. */
enum zcontract_err zspr_query_stats(const struct zspr_system *sys,
                                    struct zspr_stats *out);

/* Evaluate per-particle illumination (headlights + beacons + streetlights + sky). */
struct zhdl_rgb zspr_illuminate_point(const struct zspr_light_env *lights,
                                      struct zhdl_vec3 world_pos,
                                      enum zspr_kind kind);

/* Pack illuminated active particles into 48-byte vec4-aligned GPU instances. */
enum zcontract_err zspr_pack_instances(const struct zspr_system *sys,
                                       const struct zspr_light_env *lights,
                                       struct zspr_gpu_instance *out_instances,
                                       uint32_t out_cap,
                                       uint32_t *out_count);

/* Pack illuminated active particles into tight 11-float interleaved tuples:
 * (pos_x, pos_y, pos_z, size, vel_x, vel_y, vel_z, lit_r, lit_g, lit_b, lit_a). */
enum zcontract_err zspr_pack_tight_floats(const struct zspr_system *sys,
                                          const struct zspr_light_env *lights,
                                          float *out_floats,
                                          size_t float_cap,
                                          uint32_t *out_instance_count);

/* Deterministic quantized digest over packed GPU instances via zcontract_digest. */
uint64_t zspr_instances_digest(const struct zspr_gpu_instance *instances,
                               uint32_t count);

#endif
