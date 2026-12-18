/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

struct digest_writer {
    struct zcontract_digest value;
    bool valid;
};

static void word(struct digest_writer *d, uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i)
        bytes[i] = (unsigned char)(value >> (8 * i));
    zcontract_digest_update(&d->value, bytes, sizeof bytes);
}

static void numbers(struct digest_writer *d, const double *values, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        const double value = round(values[i] * 1e8);
        if (value >= -0x1p63 && value < 0x1p63)
            word(d, (uint64_t)(int64_t)value);
        else
            d->valid = false;
    }
}

#define NUMBERS(d, ...) numbers(d, (const double[]){__VA_ARGS__}, \
                              sizeof((const double[]){__VA_ARGS__}) / sizeof(double))

static void vec(struct digest_writer *d, zbd_vec3 v)
{
    NUMBERS(d, v.x, v.y, v.z);
}

static void quat(struct digest_writer *d, zbd_quat q)
{
    NUMBERS(d, q.w, q.x, q.y, q.z);
}

static void body(struct digest_writer *d, const struct zbd_bowler_spec *s)
{
    NUMBERS(d, s->shoulder_height_m, s->shoulder_offset_m, s->ball_mass_kg,
            s->ball_radius_m, s->ball_inertia_kg_m2, s->swing_plane_deg,
            s->release_angle_deg, s->grip_friction);
    const struct zbd_segment segments[] = {s->upper_arm, s->forearm, s->hand};
    for (size_t i = 0; i < sizeof segments / sizeof *segments; ++i) {
        const struct zbd_segment a = segments[i];
        NUMBERS(d, a.length_m, a.mass_kg, a.inertia_kg_m2);
    }
}

static void arm(struct digest_writer *d, const struct zbd_arm_state *a)
{
    word(d, (uint64_t)a->phase);
    word(d, a->phase_tick);
    word(d, a->contact_tick);
    word(d, a->contact_ticks);
    const struct zbd_joint joints[] = {a->shoulder, a->elbow, a->wrist, a->turn};
    for (size_t i = 0; i < sizeof joints / sizeof *joints; ++i) {
        const struct zbd_joint j = joints[i];
        NUMBERS(d, j.angle, j.rate, j.acceleration);
    }
    NUMBERS(d, a->approach_x, a->approach_z, a->approach_vx, a->approach_vz,
            a->approach_ax, a->approach_az, a->hip_drop_m, a->hip_drop_rate, a->hip_drop_accel,
            a->shoulder_torque_nm, a->effective_inertia, a->grip_force_n, a->peak_grip_force_n, a->backswing_apex_deg);
}

static void pose(struct digest_writer *d, const struct zbd_arm_pose *p)
{
    vec(d, p->shoulder_pos);
    vec(d, p->elbow_pos);
    vec(d, p->wrist_pos);
    vec(d, p->palm_pos);
    vec(d, p->thumb_pos);
    vec(d, p->finger_pos);
    quat(d, p->upper_arm_q);
    quat(d, p->forearm_q);
    quat(d, p->hand_q);
}

static void release(struct digest_writer *d, const struct zbd_release_handoff *r)
{
    vec(d, r->pos);
    vec(d, r->vel);
    vec(d, r->omega);
    quat(d, r->q);
    NUMBERS(d, r->start_board, r->loft_height_m, r->speed_mps, r->launch_deg, r->loft_deg,
            r->rev_rpm, r->axis_rotation_deg, r->axis_tilt_deg,
            r->peak_grip_force_n, r->backswing_apex_deg);
    word(d, r->foul_line_fault);
}

enum zcontract_err zbd_world_digest(const struct zbd_world *w, uint64_t *out)
{
    if (!w || !out || zbd_overlap(w, sizeof *w, out, sizeof *out) || !w->initialized)
        return ZCONTRACT_INVALID_ARG;
    struct digest_writer d = {.valid = true};
    zcontract_digest_init(&d.value);
    word(&d, 1); /* Digest schema. */
    word(&d, w->tick);
    word(&d, w->approach_step);
    NUMBERS(&d, w->pending_s);
    word(&d, w->release_requested);
    word(&d, w->initialized);
    body(&d, &w->spec);
    arm(&d, &w->arm);
    pose(&d, &w->pose);
    vec(&d, w->ball.pos);
    vec(&d, w->ball.vel);
    vec(&d, w->ball.omega);
    quat(&d, w->ball.q);
    release(&d, &w->release);
    if (!d.valid) return ZCONTRACT_OUT_OF_RANGE;
    *out = zcontract_digest_finish(&d.value);
    return ZCONTRACT_OK;
}
