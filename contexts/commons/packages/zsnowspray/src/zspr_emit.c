/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zspr_internal.h"
#include <math.h>

static void zspr_spawn_blade_one(struct zspr_system *sys,
                                 const struct zspr_vehicle_input *veh,
                                 struct zhdl_vec3 right,
                                 struct zhdl_vec3 up,
                                 struct zhdl_vec3 forward)
{
    struct zspr_particle *p = zspr_alloc_dynamic(sys);
    if (!p) return;

    float cast_sign = veh->blade_angle_rad >= 0.0f ? 1.0f : -1.0f;
    float half_w = zspr_clampf(veh->blade_width_m * 0.5f, 0.8f, 3.0f);
    float edge_t = 0.55f + 0.45f * zspr_rng_01(&sys->rng_state);
    float sin_a = sinf(veh->blade_angle_rad);
    float cos_a = cosf(veh->blade_angle_rad);

    struct zhdl_vec3 local = {
        cast_sign * half_w * edge_t * cos_a,
        0.22f + zspr_rng_01(&sys->rng_state) * 0.65f,
        -4.35f + cast_sign * half_w * edge_t * sin_a
    };
    p->pos = zspr_to_world(&veh->pose, right, up, forward, local);

    float spd = zspr_clampf(veh->speed_m_s, 0.0f, 35.0f);
    float side_kick = cast_sign * (0.45f + 0.65f * fabsf(sin_a)) * spd;
    float lift = (0.30f + 0.25f * zspr_rng_01(&sys->rng_state)) * spd;
    float fwd_carry = (0.35f + 0.20f * zspr_rng_sym(&sys->rng_state)) * spd;

    p->vel.x = veh->velocity.x * 0.25f + right.x * side_kick + up.x * lift + forward.x * fwd_carry;
    p->vel.y = veh->velocity.y * 0.25f + right.y * side_kick + up.y * lift + forward.y * fwd_carry;
    p->vel.z = veh->velocity.z * 0.25f + right.z * side_kick + up.z * lift + forward.z * fwd_carry;

    p->size = 0.14f + zspr_rng_01(&sys->rng_state) * 0.24f;
    p->age_s = 0.0f;
    p->life_s = 0.9f + zspr_rng_01(&sys->rng_state) * 1.1f;
    p->drag = 1.15f;
    p->base_alpha = 0.78f;
    p->kind = ZSPR_KIND_BLADE_PLUME;
}

static void zspr_spawn_wake_one(struct zspr_system *sys,
                                const struct zspr_vehicle_input *veh,
                                struct zhdl_vec3 right,
                                struct zhdl_vec3 up,
                                struct zhdl_vec3 forward)
{
    struct zspr_particle *p = zspr_alloc_dynamic(sys);
    if (!p) return;

    struct zhdl_vec3 local = {
        zspr_rng_sym(&sys->rng_state) * 1.35f,
        0.55f + zspr_rng_01(&sys->rng_state) * 2.15f,
        3.45f + zspr_rng_01(&sys->rng_state) * 0.55f
    };
    p->pos = zspr_to_world(&veh->pose, right, up, forward, local);

    float spd = zspr_clampf(veh->speed_m_s, 0.0f, 35.0f);
    float swirl_x = zspr_rng_sym(&sys->rng_state) * (1.1f + 0.18f * spd);
    float swirl_y = 0.45f + zspr_rng_01(&sys->rng_state) * (0.9f + 0.12f * spd);
    float trail_z = -0.35f * spd;

    p->vel.x = right.x * swirl_x + up.x * swirl_y + forward.x * trail_z;
    p->vel.y = right.y * swirl_x + up.y * swirl_y + forward.y * trail_z;
    p->vel.z = right.z * swirl_x + up.z * swirl_y + forward.z * trail_z;

    p->size = 0.28f + zspr_rng_01(&sys->rng_state) * 0.42f;
    p->age_s = 0.0f;
    p->life_s = 1.6f + zspr_rng_01(&sys->rng_state) * 1.4f;
    p->drag = 1.65f;
    p->base_alpha = 0.42f;
    p->kind = ZSPR_KIND_WAKE;
}

static void zspr_spawn_wheel_one(struct zspr_system *sys,
                                 const struct zspr_vehicle_input *veh,
                                 uint32_t wheel_idx,
                                 struct zhdl_vec3 right,
                                 struct zhdl_vec3 up,
                                 struct zhdl_vec3 forward)
{
    struct zspr_particle *p = zspr_alloc_dynamic(sys);
    if (!p) return;

    struct zhdl_vec3 w = veh->wheel_offsets[wheel_idx];
    float side = w.x >= 0.0f ? 1.0f : -1.0f;
    struct zhdl_vec3 local = {
        w.x + side * (0.12f + 0.10f * zspr_rng_01(&sys->rng_state)),
        0.15f + 0.28f * zspr_rng_01(&sys->rng_state),
        w.z + 0.35f
    };
    p->pos = zspr_to_world(&veh->pose, right, up, forward, local);

    float spd = zspr_clampf(veh->speed_m_s, 0.0f, 35.0f);
    float eject_back = -(0.40f + 0.35f * zspr_rng_01(&sys->rng_state)) * spd;
    float eject_up = (0.18f + 0.24f * zspr_rng_01(&sys->rng_state)) * spd;
    float eject_out = side * (0.14f + 0.16f * zspr_rng_01(&sys->rng_state)) * spd;

    p->vel.x = veh->velocity.x * 0.4f + forward.x * eject_back + up.x * eject_up + right.x * eject_out;
    p->vel.y = veh->velocity.y * 0.4f + forward.y * eject_back + up.y * eject_up + right.y * eject_out;
    p->vel.z = veh->velocity.z * 0.4f + forward.z * eject_back + up.z * eject_up + right.z * eject_out;

    p->size = 0.07f + zspr_rng_01(&sys->rng_state) * 0.11f;
    p->age_s = 0.0f;
    p->life_s = 0.55f + zspr_rng_01(&sys->rng_state) * 0.55f;
    p->drag = 0.85f;
    p->base_alpha = 0.68f;
    p->kind = ZSPR_KIND_WHEEL_SPRAY;
}

static uint32_t zspr_take_emit_count(float *accum,
                                     float rate,
                                     float dt_s,
                                     uint32_t max_per_step)
{
    if (rate <= 0.0f) {
        *accum = 0.0f;
        return 0;
    }
    float total = *accum + rate * dt_s;
    if (!(total >= 0.0f) || !isfinite(total)) {
        *accum = 0.0f;
        return 0;
    }
    float whole = floorf(total);
    *accum = total - whole;
    if (whole >= (float)max_per_step) {
        return max_per_step;
    }
    return (uint32_t)whole;
}

void zspr_emit_all(struct zspr_system *sys,
                   const struct zspr_vehicle_input *vehicle,
                   const struct zspr_env_cfg *env,
                   float dt_s)
{
    (void)env;
    struct zhdl_vec3 right, up, forward;
    zspr_vehicle_basis(&vehicle->pose, &right, &up, &forward);

    float spd = zspr_clampf(vehicle->speed_m_s, 0.0f, 35.0f);
    float depth = zspr_clampf(vehicle->snow_depth_m, 0.0f, 1.5f);
    float lowered = zspr_clampf(vehicle->blade_lowered, 0.0f, 1.0f);

    /* Blade-tip plume rate scales with speed * snow depth * blade contact. */
    float blade_rate = lowered * spd * (22.0f + 95.0f * depth);
    uint32_t blade_n = zspr_take_emit_count(&sys->emit_accum_blade, blade_rate, dt_s, 64);
    for (uint32_t i = 0; i < blade_n; ++i) {
        zspr_spawn_blade_one(sys, vehicle, right, up, forward);
    }

    /* Turbulent wake rate scales with vehicle speed. */
    float wake_rate = spd * 14.0f;
    uint32_t wake_n = zspr_take_emit_count(&sys->emit_accum_wake, wake_rate, dt_s, 32);
    for (uint32_t i = 0; i < wake_n; ++i) {
        zspr_spawn_wake_one(sys, vehicle, right, up, forward);
    }

    /* 6-wheel slush spray distributed across all 6 tandem-axle wheels. */
    float wheel_rate = spd * (10.0f + 24.0f * depth);
    uint32_t wheel_n = zspr_take_emit_count(&sys->emit_accum_wheel, wheel_rate, dt_s, 48);
    uint32_t wheel_base = sys->wheel_cursor;
    sys->wheel_cursor = (wheel_base + wheel_n) % ZSPR_WHEEL_COUNT;
    for (uint32_t i = 0; i < wheel_n; ++i) {
        uint32_t widx = (wheel_base + i) % ZSPR_WHEEL_COUNT;
        zspr_spawn_wheel_one(sys, vehicle, widx, right, up, forward);
    }
}
