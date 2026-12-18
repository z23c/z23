/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcab_internal.h"

#include <math.h>

struct zcontract_vec3d zcab_v3_add(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return (struct zcontract_vec3d){a.x + b.x, a.y + b.y, a.z + b.z};
}

struct zcontract_vec3d zcab_v3_sub(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return (struct zcontract_vec3d){a.x - b.x, a.y - b.y, a.z - b.z};
}

struct zcontract_vec3d zcab_v3_scale(struct zcontract_vec3d a, double s)
{
    return (struct zcontract_vec3d){a.x * s, a.y * s, a.z * s};
}

double zcab_v3_dot(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

struct zcontract_vec3d zcab_v3_cross(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return (struct zcontract_vec3d){
        a.y * b.z - a.z * b.y,
        a.z * b.x - a.x * b.z,
        a.x * b.y - a.y * b.x
    };
}

struct zcontract_vec3d zcab_v3_norm(struct zcontract_vec3d a)
{
    double len = sqrt(zcab_v3_dot(a, a));
    if (len <= 1e-12) return (struct zcontract_vec3d){0.0, 0.0, -1.0};
    return zcab_v3_scale(a, 1.0 / len);
}

struct zcontract_quatd zcab_quat_mul(struct zcontract_quatd a, struct zcontract_quatd b)
{
    struct zcontract_quatd r = {
        a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z,
        a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y,
        a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x,
        a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w
    };
    double n = sqrt(r.w * r.w + r.x * r.x + r.y * r.y + r.z * r.z);
    if (n > 1e-12) {
        r.w /= n;
        r.x /= n;
        r.y /= n;
        r.z /= n;
    }
    return r;
}

struct zcontract_quatd zcab_quat_from_euler(double pitch, double yaw, double roll)
{
    double hp = pitch * 0.5;
    double hy = yaw * 0.5;
    double hr = roll * 0.5;
    struct zcontract_quatd qy = {cos(hy), 0.0, sin(hy), 0.0};
    struct zcontract_quatd qp = {cos(hp), sin(hp), 0.0, 0.0};
    struct zcontract_quatd qr = {cos(hr), 0.0, 0.0, sin(hr)};
    return zcab_quat_mul(zcab_quat_mul(qy, qp), qr);
}

struct zcontract_vec3d zcab_quat_rotate(struct zcontract_quatd q, struct zcontract_vec3d v)
{
    struct zcontract_vec3d u = {q.x, q.y, q.z};
    struct zcontract_vec3d t = zcab_v3_scale(zcab_v3_cross(u, v), 2.0);
    return zcab_v3_add(v, zcab_v3_add(zcab_v3_scale(t, q.w), zcab_v3_cross(u, t)));
}

static void step_spring(double *pos, double *vel, double target, double hz,
                        double zeta, double impulse, double clamp_abs, double dt_s)
{
    double w = 2.0 * ZCAB_PI * hz;
    double f = 1.0 + 2.0 * zeta * w * dt_s + w * w * dt_s * dt_s;
    double v_next = (*vel + w * w * (target - *pos) * dt_s + impulse) / f;
    double p_next = *pos + v_next * dt_s;
    if (!isfinite(v_next) || !isfinite(p_next)) {
        *pos = 0.0;
        *vel = 0.0;
        return;
    }
    if (p_next > clamp_abs) {
        p_next = clamp_abs;
        v_next = 0.0;
    } else if (p_next < -clamp_abs) {
        p_next = -clamp_abs;
        v_next = 0.0;
    }
    *pos = p_next;
    *vel = v_next;
}

void zcab_step_kinematics(zcab_state *cab, const zcab_input *in, double dt_s)
{
    const zcab_config *c = &cab->cfg;
    zcab_kinematics *k = &cab->curr_kin;
    double a_head = zcab_exp_alpha(dt_s, 0.08);
    double impact_vel = -0.35 * in->plow_impact;
    double pitch_tgt = zcab_clamp(-0.0085 * in->accel_long_mps2, -0.14, 0.14);
    double roll_tgt = zcab_clamp(0.011 * in->accel_lat_mps2, -0.16, 0.16);

    step_spring(&k->cab_heave_m, &k->cab_heave_vel, in->road_bump_m * 0.45,
                c->cab_heave_hz, c->cab_heave_zeta, impact_vel, 0.16, dt_s);
    step_spring(&k->cab_pitch_rad, &k->cab_pitch_vel, pitch_tgt,
                c->cab_heave_hz * 0.9, c->cab_heave_zeta + 0.12,
                -0.18 * in->plow_impact, 0.18, dt_s);
    step_spring(&k->cab_roll_rad, &k->cab_roll_vel, roll_tgt,
                c->cab_heave_hz * 0.85, c->cab_heave_zeta + 0.15, 0.0, 0.20, dt_s);
    step_spring(&k->seat_heave_m, &k->seat_heave_vel, k->cab_heave_m,
                c->seat_heave_hz, c->seat_heave_zeta, 0.0, 0.18, dt_s);

    k->head_yaw_rad += (zcab_clamp(in->head_yaw_rad, -1.4, 1.4) - k->head_yaw_rad) * a_head;
    k->head_pitch_rad += (zcab_clamp(in->head_pitch_rad, -0.8, 0.8) - k->head_pitch_rad) * a_head;
    k->wheel_angle_rad = cab->gauges.steering_wheel_rad;
}

static double lerp_d(double a, double b, double t)
{
    return a + (b - a) * t;
}

void zcab_lerp_kinematics(const zcab_kinematics *a, const zcab_kinematics *b,
                          double alpha, zcab_kinematics *out)
{
    out->cab_heave_m = lerp_d(a->cab_heave_m, b->cab_heave_m, alpha);
    out->cab_heave_vel = lerp_d(a->cab_heave_vel, b->cab_heave_vel, alpha);
    out->cab_pitch_rad = lerp_d(a->cab_pitch_rad, b->cab_pitch_rad, alpha);
    out->cab_pitch_vel = lerp_d(a->cab_pitch_vel, b->cab_pitch_vel, alpha);
    out->cab_roll_rad = lerp_d(a->cab_roll_rad, b->cab_roll_rad, alpha);
    out->cab_roll_vel = lerp_d(a->cab_roll_vel, b->cab_roll_vel, alpha);
    out->seat_heave_m = lerp_d(a->seat_heave_m, b->seat_heave_m, alpha);
    out->seat_heave_vel = lerp_d(a->seat_heave_vel, b->seat_heave_vel, alpha);
    out->head_yaw_rad = lerp_d(a->head_yaw_rad, b->head_yaw_rad, alpha);
    out->head_pitch_rad = lerp_d(a->head_pitch_rad, b->head_pitch_rad, alpha);
    out->wheel_angle_rad = lerp_d(a->wheel_angle_rad, b->wheel_angle_rad, alpha);
}

static zcab_pose seat_pose(const zcab_config *c, const zcab_kinematics *k)
{
    zcab_pose p;
    struct zcontract_quatd cab_q = zcab_quat_from_euler(k->cab_pitch_rad, 0.0, k->cab_roll_rad);
    p.pos = c->seat_base_pos;
    p.pos.y += k->seat_heave_m;
    p.rot = cab_q;
    return p;
}

static zcab_pose wheel_pose(const zcab_config *c, const zcab_kinematics *k)
{
    zcab_pose p;
    struct zcontract_quatd cab_q = zcab_quat_from_euler(k->cab_pitch_rad, 0.0, k->cab_roll_rad);
    struct zcontract_quatd col_q = zcab_quat_from_euler(-c->wheel_column_pitch_rad, 0.0,
                                                        -k->wheel_angle_rad);
    p.pos = c->wheel_hub_pos;
    p.pos.y += k->cab_heave_m;
    p.rot = zcab_quat_mul(cab_q, col_q);
    return p;
}

static zcab_pose camera_pose(const zcab_config *c, const zcab_kinematics *k)
{
    zcab_pose sp = seat_pose(c, k);
    struct zcontract_vec3d eye_off = zcab_quat_rotate(sp.rot, c->eye_offset_from_seat);
    struct zcontract_quatd look_q = zcab_quat_from_euler(k->head_pitch_rad, k->head_yaw_rad, 0.0);
    zcab_pose p;
    p.pos = zcab_v3_add(sp.pos, eye_off);
    p.rot = zcab_quat_mul(sp.rot, look_q);
    return p;
}

enum zcontract_err zcab_sample_node_pose(const zcab_state *cab, zcab_node_id node,
                                         double alpha, zcab_pose *out)
{
    zcab_kinematics k;
    if (!cab || !out || !isfinite(alpha)) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (alpha < 0.0 || alpha > 1.0) return ZCONTRACT_OUT_OF_RANGE;
    zcab_lerp_kinematics(&cab->prev_kin, &cab->curr_kin, alpha, &k);
    switch (node) {
    case ZCAB_NODE_STEERING_WHEEL: *out = wheel_pose(&cab->cfg, &k); return ZCONTRACT_OK;
    case ZCAB_NODE_DRIVER_SEAT: *out = seat_pose(&cab->cfg, &k); return ZCONTRACT_OK;
    case ZCAB_NODE_CAMERA_CABIN: *out = camera_pose(&cab->cfg, &k); return ZCONTRACT_OK;
    default: return ZCONTRACT_OUT_OF_RANGE;
    }
}
