/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zbd_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    const uintptr_t left = (uintptr_t)a, right = (uintptr_t)b;
    return left <= right ? right - left < an : left - right < bn;
}

enum zcontract_err zbd_default_spec(double mass, struct zbd_bowler_spec *out)
{
    if (!out || !isfinite(mass)) return ZCONTRACT_INVALID_ARG;
    if (!zbd_range(mass, 2.7, 7.26)) return ZCONTRACT_OUT_OF_RANGE;
    *out = (struct zbd_bowler_spec){
        .shoulder_height_m = 1.42, .shoulder_offset_m = 0.22,
        .upper_arm = {0.31, 2.0, 0.018}, .forearm = {0.27, 1.2, 0.008},
        .hand = {0.14, 0.45, 0.001}, .ball_mass_kg = mass,
        .ball_radius_m = ZBD_BALL_RADIUS_M,
        .ball_inertia_kg_m2 = 0.4 * mass * ZBD_BALL_RADIUS_M * ZBD_BALL_RADIUS_M,
        .release_angle_deg = 4, .grip_friction = 1.7
    };
    return ZCONTRACT_OK;
}

static bool segment_valid(struct zbd_segment s)
{
    return zbd_range(s.length_m, 0.05, 0.65) && zbd_range(s.mass_kg, 0.1, 8) &&
           zbd_range(s.inertia_kg_m2, 0.0001, 0.5);
}

static bool ball_valid(const struct zbd_bowler_spec *s)
{
    const double scale = s->ball_mass_kg * s->ball_radius_m * s->ball_radius_m;
    return zbd_range(s->ball_mass_kg, 2.7, 7.26) &&
           zbd_range(s->ball_radius_m, 0.106, 0.109) &&
           zbd_range(s->ball_inertia_kg_m2, 0.25 * scale, 0.67 * scale);
}

static bool spec_valid(const struct zbd_bowler_spec *s)
{
    return segment_valid(s->upper_arm) && segment_valid(s->forearm) &&
           segment_valid(s->hand) && ball_valid(s) &&
           zbd_range(s->shoulder_height_m, 0.8, 2.2) &&
           zbd_range(s->shoulder_offset_m, -0.6, 0.6) &&
           zbd_range(s->swing_plane_deg, -45, 45) &&
           zbd_range(s->release_angle_deg, -60, 70) &&
           zbd_range(s->grip_friction, 0.1, 2);
}

enum zcontract_err zbd_init(struct zbd_world *w, const struct zbd_bowler_spec *s)
{
    if (!w || !s || zbd_overlap(w, sizeof *w, s, sizeof *s)) return ZCONTRACT_INVALID_ARG;
    if (!spec_valid(s)) return ZCONTRACT_OUT_OF_RANGE;
    const double reach = s->upper_arm.length_m + s->forearm.length_m + s->hand.length_m;
    if (s->shoulder_height_m < reach + 2 * s->ball_radius_m) return ZCONTRACT_OUT_OF_RANGE;
    struct zbd_world next = {.spec = *s, .initialized = true, .arm.approach_z = -4};
    double gravity;
    next.arm.effective_inertia = zbd_shoulder_load(&next, true, &gravity);
    zbd_geometry(&next, true, (struct zbd_joint){0}, true);
    *w = next;
    return ZCONTRACT_OK;
}

static bool input_valid(const struct zbd_control_input *u)
{
    return zbd_range(u->target_swing_torque, -300, 300) &&
           zbd_range(u->wrist_cup_target, -40, 30) &&
           zbd_range(u->hand_turn_target, 0, 90) &&
           zbd_range(u->elbow_target_deg, 0, 60) &&
           zbd_range(u->wrist_snap_torque, 0, 100) &&
           zbd_range(u->approach_vx_target, -3, 3) &&
           zbd_range(u->approach_vz_target, -3, 5) &&
           zbd_range(u->hip_drop_target_m, 0, 0.65);
}

static enum zcontract_err step_args(const struct zbd_world *w, const void *input,
                                    size_t size, double dt)
{
    if (!w || !input || zbd_overlap(w, sizeof *w, input, size) || !isfinite(dt))
        return ZCONTRACT_INVALID_ARG;
    if (!zbd_range(dt, 0, 0.05)) return ZCONTRACT_OUT_OF_RANGE;
    if (!w->initialized) return ZCONTRACT_INVALID_ARG;
    if (w->tick > UINT64_MAX - 24) return ZCONTRACT_OVERFLOW;
    return ZCONTRACT_OK;
}

static void phase(struct zbd_world *w, enum zbd_phase p)
{
    w->arm.phase = p;
    w->arm.phase_tick = w->tick;
}

static void begin_contact(struct zbd_world *w, const struct zbd_control_input *u)
{
    struct zbd_arm_state *a = &w->arm;
    const double opening = fmax(0, a->wrist.rate) + u->wrist_snap_torque / 12;
    const double duration = zbd_clamp(0.029 + 0.004*w->spec.grip_friction -
                                      0.0015*opening, 0.015, 0.035);
    a->contact_tick = w->tick;
    a->contact_ticks = (uint64_t)lround(duration / ZBD_H);
    a->contact_ticks = a->contact_ticks < 8 ? 8 : a->contact_ticks;
    a->contact_ticks = a->contact_ticks > 16 ? 16 : a->contact_ticks;
    w->release_requested = false;
    phase(w, ZBD_PHASE_THUMB_CLEAR);
}

struct zbd_joint zbd_roll(const struct zbd_world *w)
{
    const struct zbd_arm_state *a = &w->arm;
    if (a->contact_ticks == 0) return (struct zbd_joint){0};
    const double duration = (double)a->contact_ticks * ZBD_H;
    const double u = zbd_clamp((double)(w->tick - a->contact_tick) * ZBD_H / duration, 0, 1);
    const double v = 1 - u;
    return (struct zbd_joint){
        0.06*u*u*u * (10 + u * (-15 + 6*u)),
        1.8*u*u*v*v / duration,
        3.6*u*v*(1 - 2*u) / (duration * duration)
    };
}

static void advance_joint(struct zbd_joint *j, double acceleration)
{
    j->angle += ZBD_H * (j->rate + 0.5 * ZBD_H * acceleration);
    j->rate += ZBD_H * acceleration;
    j->acceleration = acceleration;
}

static void servo(struct zbd_joint *j, double target, double response)
{
    advance_joint(j, response * (response * (target - j->angle) - 2 * j->rate));
}

static void approach(struct zbd_world *w, const struct zbd_control_input *u)
{
    struct zbd_arm_state *a = &w->arm;
    const struct zbd_bowler_spec *s = &w->spec;
    a->approach_ax = 5 * (u->approach_vx_target - a->approach_vx);
    a->approach_az = 5 * (u->approach_vz_target - a->approach_vz);
    a->approach_x += ZBD_H * (a->approach_vx + 0.5 * ZBD_H * a->approach_ax);
    a->approach_z += ZBD_H * (a->approach_vz + 0.5 * ZBD_H * a->approach_az);
    a->approach_vx += ZBD_H * a->approach_ax;
    a->approach_vz += ZBD_H * a->approach_az;
    const double reach = s->upper_arm.length_m + s->forearm.length_m + s->hand.length_m;
    const double safe_drop = s->shoulder_height_m - reach - 2 * s->ball_radius_m;
    struct zbd_joint crouch = {a->hip_drop_m, a->hip_drop_rate, 0};
    servo(&crouch, zbd_clamp(u->hip_drop_target_m, 0, safe_drop), 27);
    a->hip_drop_m = crouch.angle;
    a->hip_drop_rate = crouch.rate;
    a->hip_drop_accel = crouch.acceleration;
}

static void swing(struct zbd_world *w, const struct zbd_control_input *u, bool attached)
{
    struct zbd_arm_state *a = &w->arm;
    double gravity;
    const double inertia = zbd_shoulder_load(w, attached, &gravity);
    const double damping = attached ? 1.4 : 2.4;
    a->shoulder_torque_nm += 55 * ZBD_H * (u->target_swing_torque - a->shoulder_torque_nm);
    advance_joint(&a->shoulder, (a->shoulder_torque_nm + gravity -
                                damping * a->shoulder.rate) / inertia);
    servo(&a->elbow, u->elbow_target_deg * ZBD_RAD, 35);
    servo(&a->turn, u->hand_turn_target * ZBD_RAD, 22);
    const double wrist_target = u->wrist_cup_target * ZBD_RAD;
    const double spring = 0.22 * 33 * (33 * (wrist_target - a->wrist.angle) - 2*a->wrist.rate);
    const double snap = u->wrist_snap_torque * (wrist_target - a->wrist.angle);
    /* Extra opening torque gets absorbed by damping as the wrist nears its target. */
    advance_joint(&a->wrist, (spring + fmax(0, snap) - 0.05*u->wrist_snap_torque*a->wrist.rate) / 0.22);
}

static bool should_release(const struct zbd_world *w)
{
    const struct zbd_joint s = w->arm.shoulder;
    return w->release_requested || (s.rate > 0 && s.angle >= w->spec.release_angle_deg * ZBD_RAD);
}

static void transition(struct zbd_world *w, const struct zbd_control_input *u)
{
    struct zbd_arm_state *a = &w->arm;
    const uint64_t age = w->tick - a->phase_tick;
    switch (a->phase) {
    case ZBD_PHASE_STANCE:
        if (age >= 300) phase(w, ZBD_PHASE_PUSHAWAY);
        break;
    case ZBD_PHASE_PUSHAWAY:
        if ((age >= 45 && a->shoulder.rate <= 0) || a->shoulder.angle >= 0.30)
            phase(w, ZBD_PHASE_BACKSWING);
        break;
    case ZBD_PHASE_BACKSWING:
        if (a->shoulder.angle < 0 && a->shoulder.rate >= 0) phase(w, ZBD_PHASE_DOWNSWING);
        break;
    case ZBD_PHASE_DOWNSWING:
        if (should_release(w)) begin_contact(w, u);
        break;
    case ZBD_PHASE_THUMB_CLEAR:
        if (age * 2 >= a->contact_ticks) phase(w, ZBD_PHASE_FINGER_LIFT);
        break;
    case ZBD_PHASE_RELEASED:
        phase(w, ZBD_PHASE_FOLLOW_THROUGH);
        break;
    default:
        break;
    }
}

static void substep(struct zbd_world *w, const struct zbd_control_input *u)
{
    struct zbd_arm_state *a = &w->arm;
    const bool attached = a->phase < ZBD_PHASE_RELEASED;
    const bool held = a->phase < ZBD_PHASE_THUMB_CLEAR;
    const zbd_vec3 old_spin = w->ball.omega;
    approach(w, u);
    swing(w, u, attached);
    ++w->tick;
    if (a->phase <= ZBD_PHASE_BACKSWING)
        a->backswing_apex_deg = fmin(a->backswing_apex_deg, a->shoulder.angle / ZBD_RAD);
    const struct zbd_joint roll = zbd_roll(w);
    zbd_geometry(w, held, roll, attached);
    if (attached && !held) zbd_finger_spin(w, u, roll, old_spin);
    transition(w, u);
    const bool detach = attached && !held && w->tick - a->contact_tick >= a->contact_ticks;
    if (detach) {
        zbd_handoff(w);
        a->grip_force_n = 0;
        phase(w, ZBD_PHASE_RELEASED);
    }
    double gravity;
    a->effective_inertia = zbd_shoulder_load(w, attached && !detach, &gravity);
}

static void footwork(struct zbd_world *w, struct zbd_control_input *u)
{
    const double stride = ((double)w->tick * ZBD_H - 0.17) / 0.35;
    w->approach_step = stride < 0 ? 0 : (unsigned)fmin(5, floor(stride) + 1);
    const double cadence = stride >= 0 && stride < 4 ? sin(stride * 360 * ZBD_RAD) : 0;
    u->approach_vz_target = zbd_clamp(-2.8 * (w->arm.approach_z + 0.07), 0, 2.75) *
                           (1 + 0.05 * cadence);
}

static struct zbd_control_input scripted(struct zbd_world *w, const struct zbd_script *s)
{
    const struct zbd_arm_state *a = &w->arm;
    const double age = (double)(w->tick - a->phase_tick) * ZBD_H;
    struct zbd_control_input u = {.wrist_cup_target = s->wrist_cup_deg};
    u.hip_drop_target_m = 0.475 * zbd_clamp((a->approach_z + 2.4) / 1.1, 0, 1);
    if (a->phase >= ZBD_PHASE_DOWNSWING) {
        const double rise = zbd_clamp((a->shoulder.angle - 0.22) / 0.34, 0, 1);
        u.hip_drop_target_m -= 0.46 * rise*rise * (3 - 2*rise);
    }
    footwork(w, &u);
    switch (a->phase) {
    case ZBD_PHASE_STANCE:
        u.approach_vz_target *= zbd_clamp((age - 0.10) / 0.14, 0, 1);
        u.target_swing_torque = -210 * a->shoulder.angle - 44 * a->shoulder.rate;
        break;
    case ZBD_PHASE_PUSHAWAY:
        u.target_swing_torque = age < 0.22 ? 38 : -42;
        break;
    case ZBD_PHASE_BACKSWING:
        u.target_swing_torque = -82 * (a->shoulder.angle + 1.40) - 13 * a->shoulder.rate;
        u.elbow_target_deg = 25 * zbd_clamp((-a->shoulder.angle - 0.42) / 0.60, 0, 1);
        break;
    case ZBD_PHASE_DOWNSWING:
        u.target_swing_torque = zbd_clamp(32 * (10.2 - a->shoulder.rate), -35, 155);
        u.wrist_snap_torque = s->wrist_snap_torque;
        u.elbow_target_deg = 25 * zbd_clamp((-a->shoulder.angle - 0.63) / 0.38, 0, 1);
        u.hand_turn_target = s->hand_turn_deg * zbd_clamp((a->shoulder.angle + 1.30) / 0.50, 0, 1);
        break;
    case ZBD_PHASE_THUMB_CLEAR:
    case ZBD_PHASE_FINGER_LIFT:
        u.target_swing_torque = 38 * (10.2 - a->shoulder.rate);
        u.wrist_cup_target = -0.18 * s->wrist_cup_deg;
        u.hand_turn_target = s->hand_turn_deg;
        u.wrist_snap_torque = s->wrist_snap_torque;
        break;
    default:
        u.target_swing_torque = 11 * (1.65 - a->shoulder.angle);
        u.wrist_cup_target = 0;
        u.hand_turn_target = s->hand_turn_deg;
        break;
    }
    return u;
}

static void advance(struct zbd_world *w, const struct zbd_control_input *input,
                    const struct zbd_script *script, double dt)
{
    if (input && input->release_trigger && w->arm.phase < ZBD_PHASE_THUMB_CLEAR)
        w->release_requested = true;
    w->pending_s += dt;
    while (w->pending_s >= ZBD_H - 1e-14) {
        const struct zbd_control_input u = script ? scripted(w, script) : *input;
        substep(w, &u);
        w->pending_s = fmax(0, w->pending_s - ZBD_H);
    }
}

enum zcontract_err zbd_step_interactive(struct zbd_world *w,
                                       const struct zbd_control_input *u, double dt)
{
    const enum zcontract_err err = step_args(w, u, sizeof *u, dt);
    if (err != ZCONTRACT_OK) return err;
    if (!input_valid(u)) return ZCONTRACT_OUT_OF_RANGE;
    advance(w, u, nullptr, dt);
    return ZCONTRACT_OK;
}

enum zcontract_err zbd_step_scripted(struct zbd_world *w, const struct zbd_script *s, double dt)
{
    const enum zcontract_err err = step_args(w, s, sizeof *s, dt);
    if (err != ZCONTRACT_OK) return err;
    if (!zbd_range(s->wrist_cup_deg, -40, 30) || !zbd_range(s->hand_turn_deg, 0, 90) ||
        !zbd_range(s->wrist_snap_torque, 0, 100)) return ZCONTRACT_OUT_OF_RANGE;
    advance(w, nullptr, s, dt);
    return ZCONTRACT_OK;
}

const char *zbd_phase_name(enum zbd_phase p)
{
    static const char *const names[] = {"stance", "pushaway", "backswing", "downswing",
        "thumb clear", "finger lift", "released", "follow-through"};
    return (unsigned)p < sizeof names / sizeof *names ? names[p] : "invalid";
}
