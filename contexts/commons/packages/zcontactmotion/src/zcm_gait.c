/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Displacement-driven gait: foot locks, swing targets, contact poses, pelvis,
 * leg IK and the procedural body driven by the measured contact velocity. */
#include "zcm_internal.h"

#include <string.h>

struct zcm_gait_ctx {
    double phase;
    double support;
    double dir[2];
};

static double zcm_foot_phase(const struct zcm_gait_ctx *g, int foot)
{
    return foot == ZCM_LEFT ? g->phase : fmod(g->phase + 0.5, 1.0);
}

static bool zcm_in_stance(const struct zcm_gait_ctx *g, int foot)
{
    return zcm_foot_phase(g, foot) < g->support;
}

static double zcm_swing_u(const struct zcm_gait_ctx *g, int foot)
{
    double u = (zcm_foot_phase(g, foot) - g->support) / (1.0 - g->support);
    return zcm_clamp(u, 0.0, 1.0);
}

static void zcm_lateral(const struct zcm_state *s, int foot, double out[3])
{
    zcm_left_vector(s->heading, out);
    for (int k = 0; k < 3; ++k)
        out[k] *= (foot == ZCM_LEFT ? 1.0 : -1.0) * s->config.hip_half_width;
}

/* Keep a landing point outside any box that occupies the foot's height. */
static bool zcm_unblock(const struct zcm_world_view *view, double p[3], double height)
{
    bool moved = false;
    for (size_t i = 0; i < view->box_count; ++i) {
        const struct zchar_aabb *box = &view->boxes[i];
        double dx0, dx1, dz0, dz1, m;
        if (!zcm_over_box(box, p[0], p[2]) || box->min[1] > p[1] + height ||
            box->max[1] < p[1] + height)
            continue;
        moved = true;
        dx0 = p[0] - box->min[0];
        dx1 = box->max[0] - p[0];
        dz0 = p[2] - box->min[2];
        dz1 = box->max[2] - p[2];
        m = fmin(fmin(dx0, dx1), fmin(dz0, dz1));
        if (m == dx0)
            p[0] = box->min[0] - ZCM_FOOT_CLEAR;
        else if (m == dx1)
            p[0] = box->max[0] + ZCM_FOOT_CLEAR;
        else if (m == dz0)
            p[2] = box->min[2] - ZCM_FOOT_CLEAR;
        else
            p[2] = box->max[2] + ZCM_FOOT_CLEAR;
    }
    return moved;
}

/* Where a swinging foot will plant: ahead of the body by half the stance
 * travel, beside it by the hip width, on the surface found there. */
static void zcm_landing(const struct zcm_state *s, const struct zcm_world_view *view,
                        const struct zcm_gait_ctx *g, const double lateral[3],
                        double out[3])
{
    const struct zcm_contact *c = &s->contact;
    struct zcm_surface_hit hit;
    double lead = 0.5 * g->support * zcm_stride_length(c->ground_speed) *
                  zcm_clamp(c->ground_speed / 0.3, 0.0, 1.0);
    double drop = s->config.snap_distance + s->config.max_step_height;
    out[0] = s->body.position[0] + g->dir[0] * lead + lateral[0];
    out[1] = s->body.position[1];
    out[2] = s->body.position[2] + g->dir[1] * lead + lateral[2];
    if (zcm_probe(view, out[0], out[2], out[1], drop, s->config.max_step_height, &hit))
        out[1] = hit.y;
    if (zcm_unblock(view, out, s->config.foot_height) &&
        zcm_probe(view, out[0], out[2], s->body.position[1], drop,
                  s->config.max_step_height, &hit))
        out[1] = hit.y;
}

static void zcm_swing_target(const struct zcm_state *s, const double landing[3],
                             double u, int foot, double out[3])
{
    const double *from = s->swing_from[foot];
    double w = u * u * (3.0 - 2.0 * u);
    for (int k = 0; k < 3; ++k)
        out[k] = from[k] + (landing[k] - from[k]) * w;
    out[1] += s->config.foot_height * sin(ZCM_PI * u);
}

/* The motion-matching foot lock blends a lifting foot away from its plant. */
static bool zcm_lock_blend(struct zcm_state *s, int foot, bool stance,
                           double target[3], double dt)
{
    zmm_foot_lock_state *lock = &s->lock[foot];
    zmm_vec3 desired = {(float)target[0], (float)target[1], (float)target[2]};
    zmm_vec3 solved;
    lock->locked_position = (zmm_vec3){(float)s->plant[foot][0],
                                       (float)s->plant[foot][1],
                                       (float)s->plant[foot][2]};
    if (!zmm_foot_lock(lock, stance ? 1u : 0u, (float)target[1], &desired, (float)dt,
                       (float)(1.0 / (ZCM_LOCK_TICKS * dt)), &solved))
        return false;
    if (stance || lock->blend <= 0.0f)
        return true;
    target[0] = solved.x;
    target[1] = solved.y;
    target[2] = solved.z;
    return true;
}

/* Contact pose for a foot: the surface normal tilts the sole within the
 * ankle limits and the stance flag marks it locked. Falls back to a level
 * sole when the normal cannot be expressed. */
bool zcm_foot_pose(struct zcm_state *s, int foot, bool stance, const double target[3],
                   const double normal[3])
{
    zfootik_foot pose = s->foot[foot];
    zfootik_vec point = {target[0], target[1], target[2]};
    zfootik_vec up = {0.0, 1.0, 0.0};
    zfootik_vec n = {normal[0], normal[1], normal[2]};
    pose.locked = false;
    if (zfootik_contact(&pose, stance, point, n, ZCM_FOOT_TILT, ZCM_FOOT_TILT) !=
        ZFOOTIK_OK) {
        n = up;
        pose.locked = false;
        if (zfootik_contact(&pose, stance, point, n, ZCM_FOOT_TILT, ZCM_FOOT_TILT) !=
            ZFOOTIK_OK)
            return false;
    }
    s->foot[foot] = pose;
    memcpy(s->contact.foot[foot].normal, &n, sizeof n);
    return true;
}

static bool zcm_foot_contact(struct zcm_state *s, const struct zcm_world_view *view,
                             int foot, bool stance, const double target[3])
{
    struct zcm_surface_hit hit;
    double normal[3] = {0.0, 1.0, 0.0};
    double drop = s->config.max_step_height + s->config.foot_height;
    if (zcm_probe(view, target[0], target[2], target[1], drop,
                  s->config.max_step_height, &hit))
        memcpy(normal, hit.normal, sizeof normal);
    return zcm_foot_pose(s, foot, stance, target, normal);
}

static bool zcm_foot_update(struct zcm_state *s, const struct zcm_world_view *view,
                            const struct zcm_gait_ctx *g, int foot, double dt)
{
    struct zcm_contact *c = &s->contact;
    struct zcm_foot *f = &c->foot[foot];
    bool stance = zcm_in_stance(g, foot);
    double lateral[3], target[3], landing[3];
    zcm_lateral(s, foot, lateral);
    zcm_landing(s, view, g, lateral, landing);
    /* After flight the previous stance belongs to a different contact. */
    if (s->grounded && !c->grounded) {
        memcpy(s->plant[foot], landing, sizeof landing);
        s->planted[foot] = true;
    }
    if (stance) {
        if (!s->planted[foot]) {
            memcpy(s->plant[foot], s->swing_to[foot], sizeof target);
            s->planted[foot] = true;
        }
        memcpy(target, s->plant[foot], sizeof target);
    } else {
        double blend = 1.0 - exp(-ZCM_LANDING_RATE * dt);
        if (s->planted[foot]) {
            memcpy(s->swing_from[foot], s->plant[foot], sizeof target);
            memcpy(s->swing_to[foot], landing, sizeof target);
            s->planted[foot] = false;
        }
        /* The landing point eases toward its prediction so a tread edge
         * crossed mid-swing moves the target continuously. */
        for (int k = 0; k < 3; ++k)
            s->swing_to[foot][k] += (landing[k] - s->swing_to[foot][k]) * blend;
        zcm_swing_target(s, s->swing_to[foot], zcm_swing_u(g, foot), foot, target);
    }
    if (!zcm_lock_blend(s, foot, stance, target, dt))
        return false;
    memcpy(f->target, target, sizeof target);
    f->locked = stance;
    return zcm_foot_contact(s, view, foot, stance, target);
}

static void zcm_limbs(const struct zcm_state *s, zfootik_limb limbs[2],
                      double drop)
{
    double forward[3] = {sin(s->heading), 0.0, cos(s->heading)};
    for (int i = 0; i < 2; ++i) {
        double lateral[3], hip[3];
        const struct zcm_foot *f = &s->contact.foot[i];
        zcm_lateral(s, i, lateral);
        for (int k = 0; k < 3; ++k)
            hip[k] = s->pelvis[k] + lateral[k] + forward[k];
        hip[1] += s->config.hip_height - drop;
        limbs[i].root = (zfootik_vec){s->pelvis[0] + lateral[0], hip[1],
                                      s->pelvis[2] + lateral[2]};
        limbs[i].pole = (zfootik_vec){hip[0], hip[1], hip[2]};
        limbs[i].target = (zfootik_vec){f->target[0], f->target[1], f->target[2]};
        limbs[i].upper = s->config.leg_upper;
        limbs[i].lower = s->config.leg_lower;
        limbs[i].soft = 0.0;
    }
}

static bool zcm_legs_ok(zfootik_status status)
{
    return status == ZFOOTIK_OK || status == ZFOOTIK_LIMIT;
}

/* Smooth the pelvis height over step edges, lower it until both feet are
 * reachable, and solve both legs. dt of zero initializes the springs. */
bool zcm_pelvis(struct zcm_state *s, double dt)
{
    zfootik_limb limbs[2];
    zfootik_status status;
    double drop = 0.0, max_drop;
    s->pelvis[0] = s->body.position[0];
    s->pelvis[2] = s->body.position[2];
    if (dt > 0.0) {
        if (!zpm_spring_step(&s->pelvis_y, (float)s->body.position[1],
                             ZCM_PELVIS_OMEGA, (float)dt))
            return false;
    } else {
        s->pelvis_y.value = (float)s->body.position[1];
    }
    s->pelvis[1] = s->pelvis_y.value;
    /* A spring still descending after a step uses part of the reach budget. */
    max_drop = ZCM_MAX_DROP + fmax(0.0, s->pelvis[1] - s->body.position[1]);
    zcm_limbs(s, limbs, 0.0);
    status = zfootik_drop(limbs[0], limbs[1], max_drop, &drop);
    if (status == ZFOOTIK_LIMIT)
        drop = max_drop;
    else if (status != ZFOOTIK_OK)
        return false;
    if (dt > 0.0) {
        if (!zpm_spring_step(&s->pelvis_drop, (float)drop, ZCM_PELVIS_OMEGA, (float)dt))
            return false;
    } else {
        s->pelvis_drop.value = (float)drop;
    }
    /* Let the spring smooth recovery without delaying the drop needed now. */
    s->pelvis_drop_m = fmax(s->pelvis_drop.value, drop);
    /* Keep an exactly extended target inside the reach boundary after rounding. */
    if (drop > 0.0 && drop < max_drop)
        s->pelvis_drop_m = fmin(max_drop, s->pelvis_drop_m + 1e-12);
    zcm_limbs(s, limbs, s->pelvis_drop_m);
    status = zfootik_solve(limbs, 2, s->leg, 2);
    /* A lingering drop can over-compress an asymmetric leg. */
    if (status == ZFOOTIK_LIMIT && s->pelvis_drop_m > drop) {
        s->pelvis_drop_m = drop;
        zcm_limbs(s, limbs, drop);
        status = zfootik_solve(limbs, 2, s->leg, 2);
    }
    return zcm_legs_ok(status);
}

/* The procedural body is driven by the measured contact velocity so its legs
 * stop with the body instead of walking in place against an obstacle. */
static bool zcm_puppet(struct zcm_state *s, const struct zchar_input *input, double dt)
{
    struct zpm_input in;
    const struct zcm_contact *c = &s->contact;
    memset(&in, 0, sizeof in);
    in.move_x = (float)c->velocity[0];
    in.move_z = (float)c->velocity[1];
    in.body_yaw = (float)s->heading;
    in.ground_y_left = (float)(c->foot[ZCM_LEFT].target[1] - s->body.position[1]);
    in.ground_y_right = (float)(c->foot[ZCM_RIGHT].target[1] - s->body.position[1]);
    in.air_height = (float)s->air_height;
    in.crouch_target = input->crouch ? 1.0f : 0.0f;
    for (int k = 0; k < 3; ++k)
        in.root_pos[k] = (float)s->body.position[k];
    s->puppet.gait_phase = (float)s->stride_phase;
    return zpm_step(&s->puppet, &in, (float)dt, &s->pose);
}

/* The stride direction eases toward the measured velocity so a reversal
 * swings the feet around instead of teleporting the next landing. */
static void zcm_gait_direction(struct zcm_state *s, double dt)
{
    const struct zcm_contact *c = &s->contact;
    double target[2], length, blend = 1.0 - exp(-ZCM_DIR_RATE * dt);
    if (c->ground_speed > ZCM_STOP_SPEED) {
        target[0] = c->velocity[0] / c->ground_speed;
        target[1] = c->velocity[1] / c->ground_speed;
    } else {
        target[0] = sin(s->heading);
        target[1] = cos(s->heading);
    }
    for (int k = 0; k < 2; ++k)
        s->gait_dir[k] += (target[k] - s->gait_dir[k]) * blend;
    length = hypot(s->gait_dir[0], s->gait_dir[1]);
    if (length > 1e-9) {
        s->gait_dir[0] /= length;
        s->gait_dir[1] /= length;
    } else {
        memcpy(s->gait_dir, target, sizeof target);
    }
}

static void zcm_measure_slip(struct zcm_state *s)
{
    struct zcm_contact *c = &s->contact;
    for (int i = 0; i < 2; ++i) {
        struct zcm_foot *f = &c->foot[i];
        const zfootik_vec end = s->leg[i].end;
        const double *plant = s->plant[i];
        f->slip = f->locked ? hypot(end.x - plant[0], end.z - plant[2]) : 0.0;
        s->skate_total += f->slip;
    }
    c->foot_slip = fmax(c->foot[0].slip, c->foot[1].slip);
}

bool zcm_gait(struct zcm_state *s, const struct zcm_world_view *view,
              const struct zchar_input *input, double dt)
{
    struct zcm_contact *c = &s->contact;
    struct zcm_gait_ctx g;
    zcm_advance_phase(s, c, dt);
    zcm_gait_direction(s, dt);
    g.phase = s->stride_phase;
    g.support = ZCM_STANCE_BASE -
                ZCM_STANCE_TAPER * zcm_clamp(c->ground_speed / s->config.max_speed,
                                             0.0, 1.0);
    memcpy(g.dir, s->gait_dir, sizeof g.dir);
    for (int foot = 0; foot < 2; ++foot) {
        if (!zcm_foot_update(s, view, &g, foot, dt))
            return false;
    }
    c->stride_phase = s->stride_phase;
    c->grounded = s->grounded;
    c->on_platform = s->on_platform;
    s->air_height = zcm_air_height(s, view);
    if (!zcm_pelvis(s, dt))
        return false;
    zcm_measure_slip(s);
    return zcm_puppet(s, input, dt);
}
