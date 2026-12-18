/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcab_internal.h"

#include <math.h>
#include <string.h>

double zcab_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

double zcab_exp_alpha(double dt_s, double tau_s)
{
    if (tau_s <= 0.0) return 1.0;
    return 1.0 - exp(-dt_s / tau_s);
}

bool zcab_vec3_finite(struct zcontract_vec3d v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool in_range(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

static bool mirror_cfg_ok(const zcab_mirror_config *m)
{
    bool ok = zcab_vec3_finite(m->mount_pos);
    ok = ok && isfinite(m->base_yaw_rad) && isfinite(m->base_pitch_rad);
    ok = ok && isfinite(m->adjust_yaw_rad) && isfinite(m->adjust_pitch_rad);
    ok = ok && in_range(m->fov_x_rad, 0.05, 2.6) && in_range(m->fov_y_rad, 0.05, 2.6);
    return ok && isfinite(m->near_m) && isfinite(m->far_m) &&
           m->near_m > 0.01 && m->far_m > m->near_m;
}

static enum zcontract_err check_gauge_limits(const zcab_config *c)
{
    bool ok = in_range(c->steer_max_wheel_rad, 0.1, 100.0);
    ok = ok && in_range(c->speed_max_mps, 1.0, 200.0);
    ok = ok && in_range(c->tach_max_rpm, 500.0, 12000.0);
    ok = ok && in_range(c->tach_redline_rpm, 100.0, c->tach_max_rpm);
    ok = ok && in_range(c->hydraulic_max_psi, 100.0, 10000.0);
    ok = ok && in_range(c->hydraulic_low_psi, 0.0, c->hydraulic_max_psi);
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

static enum zcontract_err check_mech_limits(const zcab_config *c)
{
    bool ok = in_range(c->blade_max_height_m, 0.1, 5.0);
    ok = ok && in_range(c->blade_max_angle_rad, 0.05, 1.5);
    ok = ok && in_range(c->hopper_capacity_kg, 10.0, 50000.0);
    ok = ok && in_range(c->cab_heave_hz, 0.1, 25.0);
    ok = ok && in_range(c->cab_heave_zeta, 0.05, 3.0);
    ok = ok && in_range(c->seat_heave_hz, 0.1, 25.0);
    ok = ok && in_range(c->seat_heave_zeta, 0.05, 3.0);
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

enum zcontract_err zcab_validate_config(const zcab_config *cfg)
{
    enum zcontract_err err;
    if (!cfg) return ZCONTRACT_INVALID_ARG;
    err = check_gauge_limits(cfg);
    if (err != ZCONTRACT_OK) return err;
    err = check_mech_limits(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (!zcab_vec3_finite(cfg->seat_base_pos) ||
        !zcab_vec3_finite(cfg->eye_offset_from_seat) ||
        !zcab_vec3_finite(cfg->wheel_hub_pos) ||
        !isfinite(cfg->wheel_column_pitch_rad))
        return ZCONTRACT_INVALID_ARG;
    if (!mirror_cfg_ok(&cfg->mirrors[ZCAB_MIRROR_LEFT]) ||
        !mirror_cfg_ok(&cfg->mirrors[ZCAB_MIRROR_RIGHT]))
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static bool input_finite(const zcab_input *in)
{
    const double vals[] = {
        in->steer_norm, in->speed_mps, in->engine_rpm, in->hydraulic_demand,
        in->blade_height_m, in->blade_angle_rad, in->salt_kg, in->road_bump_m,
        in->accel_long_mps2, in->accel_lat_mps2, in->plow_impact,
        in->head_yaw_rad, in->head_pitch_rad
    };
    for (size_t i = 0; i < sizeof vals / sizeof vals[0]; ++i)
        if (!isfinite(vals[i])) return false;
    return true;
}

enum zcontract_err zcab_validate_input(const zcab_input *in)
{
    if (!in || !input_finite(in)) return ZCONTRACT_INVALID_ARG;
    bool ok = in_range(in->steer_norm, -1.0, 1.0);
    ok = ok && in_range(in->speed_mps, 0.0, 80.0);
    ok = ok && in_range(in->engine_rpm, 0.0, 6000.0);
    ok = ok && in_range(in->hydraulic_demand, 0.0, 1.0);
    ok = ok && in_range(in->blade_height_m, 0.0, 2.0);
    ok = ok && in_range(in->blade_angle_rad, -1.0, 1.0);
    ok = ok && in_range(in->salt_kg, 0.0, 30000.0);
    ok = ok && in_range(in->road_bump_m, -1.0, 1.0);
    ok = ok && in_range(in->plow_impact, 0.0, 1.0);
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

static void init_default_mirrors(zcab_config *c)
{
    zcab_mirror_config *left = &c->mirrors[ZCAB_MIRROR_LEFT];
    zcab_mirror_config *right = &c->mirrors[ZCAB_MIRROR_RIGHT];

    left->mount_pos = (struct zcontract_vec3d){-1.32, 1.92, -0.58};
    left->base_yaw_rad = ZCAB_PI - 0.14;
    left->base_pitch_rad = -0.06;
    left->adjust_yaw_rad = 0.0;
    left->adjust_pitch_rad = 0.0;
    left->fov_x_rad = 0.48;
    left->fov_y_rad = 0.72;
    left->near_m = 0.30;
    left->far_m = 160.0;

    right->mount_pos = (struct zcontract_vec3d){1.32, 1.92, -0.58};
    right->base_yaw_rad = ZCAB_PI + 0.16;
    right->base_pitch_rad = -0.07;
    right->adjust_yaw_rad = 0.0;
    right->adjust_pitch_rad = 0.0;
    right->fov_x_rad = 0.52;
    right->fov_y_rad = 0.72;
    right->near_m = 0.30;
    right->far_m = 160.0;
}

enum zcontract_err zcab_default_config(zcab_config *out)
{
    zcab_config c;
    if (!out) return ZCONTRACT_INVALID_ARG;
    memset(&c, 0, sizeof c);
    c.steer_max_wheel_rad = 2.5 * 2.0 * ZCAB_PI;
    c.speed_max_mps = 38.0;
    c.tach_max_rpm = 3000.0;
    c.tach_redline_rpm = 2500.0;
    c.hydraulic_max_psi = 3000.0;
    c.hydraulic_low_psi = 900.0;
    c.blade_max_height_m = 0.95;
    c.blade_max_angle_rad = 0.610865;
    c.hopper_capacity_kg = 4500.0;
    c.cab_heave_hz = 2.1;
    c.cab_heave_zeta = 0.42;
    c.seat_heave_hz = 1.45;
    c.seat_heave_zeta = 0.55;
    c.seat_base_pos = (struct zcontract_vec3d){-0.54, 1.32, 0.18};
    c.eye_offset_from_seat = (struct zcontract_vec3d){0.0, 0.72, -0.04};
    c.wheel_hub_pos = (struct zcontract_vec3d){-0.54, 1.62, -0.34};
    c.wheel_column_pitch_rad = 0.56;
    init_default_mirrors(&c);
    *out = c;
    return ZCONTRACT_OK;
}

enum zcontract_err zcab_init(zcab_state *cab, const zcab_config *cfg)
{
    zcab_config chosen;
    enum zcontract_err err;
    if (!cab) return ZCONTRACT_INVALID_ARG;
    if (cfg) {
        err = zcab_validate_config(cfg);
        if (err != ZCONTRACT_OK) return err;
        chosen = *cfg;
    } else {
        (void)zcab_default_config(&chosen);
    }
    memset(cab, 0, sizeof *cab);
    cab->magic = ZCAB_MAGIC;
    cab->cfg = chosen;
    cab->gauges.salt_kg = chosen.hopper_capacity_kg;
    cab->gauges.salt_frac = 1.0;
    return ZCONTRACT_OK;
}

enum zcontract_err zcab_step(zcab_state *cab, const zcab_input *in, double dt_s)
{
    enum zcontract_err err;
    if (!cab || !in) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (!zcontract_si_finite_dt(dt_s) || dt_s > 0.25) return ZCONTRACT_OUT_OF_RANGE;
    err = zcab_validate_input(in);
    if (err != ZCONTRACT_OK) return err;

    cab->prev_kin = cab->curr_kin;
    zcab_step_gauges(cab, in, dt_s);
    zcab_step_kinematics(cab, in, dt_s);
    cab->step_count++;
    return ZCONTRACT_OK;
}

enum zcontract_err zcab_read_gauges(const zcab_state *cab, zcab_gauges *out)
{
    if (!cab || !out) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    *out = cab->gauges;
    return ZCONTRACT_OK;
}

const char *zcab_node_name(zcab_node_id node)
{
    switch (node) {
    case ZCAB_NODE_STEERING_WHEEL: return "Steering_Wheel";
    case ZCAB_NODE_DRIVER_SEAT: return "Driver_Seat";
    case ZCAB_NODE_CAMERA_CABIN: return "Camera_Cabin";
    default: return "Unknown";
    }
}

static void digest_u64(struct zcontract_digest *d, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    (void)zcontract_digest_update(d, b, sizeof b);
}

static void digest_f64(struct zcontract_digest *d, double v)
{
    uint64_t bits = 0;
    double norm = (v == 0.0) ? 0.0 : v;
    memcpy(&bits, &norm, sizeof bits);
    digest_u64(d, bits);
}

enum zcontract_err zcab_digest(const zcab_state *cab, uint64_t *out)
{
    struct zcontract_digest d;
    if (!cab || !out) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    zcontract_digest_init(&d);
    digest_u64(&d, cab->step_count);
    digest_u64(&d, (uint64_t)cab->gauges.switches);
    digest_u64(&d, (uint64_t)cab->gauges.lamps);
    digest_u64(&d, (uint64_t)cab->gauges.wiper_mode);
    digest_f64(&d, cab->gauges.steering_wheel_rad);
    digest_f64(&d, cab->gauges.speed_mps);
    digest_f64(&d, cab->gauges.tach_rpm);
    digest_f64(&d, cab->gauges.hydraulic_psi);
    digest_f64(&d, cab->gauges.blade_height_m);
    digest_f64(&d, cab->gauges.blade_angle_rad);
    digest_f64(&d, cab->gauges.salt_frac);
    digest_f64(&d, cab->gauges.beacon_intensity);
    digest_f64(&d, cab->gauges.defrost_level);
    digest_f64(&d, cab->curr_kin.cab_heave_m);
    digest_f64(&d, cab->curr_kin.cab_pitch_rad);
    digest_f64(&d, cab->curr_kin.cab_roll_rad);
    digest_f64(&d, cab->curr_kin.seat_heave_m);
    *out = zcontract_digest_finish(&d);
    return ZCONTRACT_OK;
}
