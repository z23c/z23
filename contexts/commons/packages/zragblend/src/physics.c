/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

void zrb_seed(struct zragblend *s)
{
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        s->physics[i] = s->animation[i];
        s->body.pos[i] = from_anim(s->animation[i].t);
        s->body.vel[i] = s->linear[i];
        s->spin[i] = s->angular[i];
        s->residual[i] = s->animation_residual[i];
    }
    vec left = unit(sub(s->body.pos[ZRG_L_THIGH], s->body.pos[ZRG_R_THIGH]));
    if (dot(left, left) > 0)
        for (unsigned i = 0; i < ZRG_HINGE_COUNT; ++i)
            s->body.hinge_axis[i] = left;
}

static quat pelvis_delta(const vec *old, const vec *next)
{
    quat a, b;
    if (zrb_pelvis_frame(old, &a) && zrb_pelvis_frame(next, &b))
        return zrb_mul(b, inverse(a));
    return (quat){1,0,0,0};
}

static quat limb_delta(const vec *old, const vec *next, struct zrg_bone bone)
{
    vec a = unit(sub(old[bone.child], old[bone.parent]));
    vec b = unit(sub(next[bone.child], next[bone.parent]));
    return zrb_arc(a, b);
}

static vec residual_velocity(zanim_quat old, zanim_quat next, quat swing, double dt)
{
    quat carried = zrb_mul(swing, from_quat(old));
    return scale(zrb_error(from_quat(next), carried), 1 / dt);
}

/* Retain only the part of animated rotation the point motion cannot carry.
 * A coherent whole-body turn thus does not acquire a second copy of its spin. */
void zrb_track_residual(struct zragblend *s, const zanim_trs *prior, double dt)
{
    vec old[ZRG_NODE_COUNT], next[ZRG_NODE_COUNT];
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        old[i] = from_anim(prior[i].t);
        next[i] = from_anim(s->animation[i].t);
    }
    unsigned root = ZRG_PELVIS;
    s->animation_residual[root] = residual_velocity(prior[root].r, s->animation[root].r,
                                                   pelvis_delta(old, next), dt);
    for (unsigned j = 0; j < ZRG_BONE_COUNT; ++j) {
        struct zrg_bone bone = zrg_bones[j];
        unsigned i = bone.child;
        s->animation_residual[i] = residual_velocity(prior[i].r, s->animation[i].r,
                                                    limb_delta(old, next, bone), dt);
    }
}

static bool pinned(const struct zragblend *s, unsigned i)
{
    return s->mode == ZRAGBLEND_PARTIAL_ACTIVE && s->weights[i] == 0;
}

/* A force couple across the two points gives the swing component of the
 * requested angular acceleration. The point masses determine its inertia. */
static void swing(struct zrg_ragdoll *r, unsigned parent, unsigned child,
                  vec alpha, double dt)
{
    double a = r->inv_mass[parent], b = r->inv_mass[child];
    if (a + b == 0)
        return;
    vec delta = sub(r->pos[child], r->pos[parent]);
    vec dv = scale(cross(alpha, delta), dt / (a + b));
    r->vel[parent] = sub(r->vel[parent], scale(dv, a));
    r->vel[child] = add(r->vel[child], scale(dv, b));
}

static vec drive(const struct zragblend *s, unsigned i)
{
    vec error = zrb_error(from_quat(s->animation[i].r), from_quat(s->physics[i].r));
    vec relative = sub(s->spin[i], s->angular[i]);
    return limit(sub(scale(error, s->config.kp), scale(relative, s->config.kd)), 800);
}

static void motors(struct zragblend *s, const vec *target, double dt)
{
    struct zrg_ragdoll *r = &s->body;
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        if (pinned(s, i))
            continue;
        vec displacement = sub(target[i], r->pos[i]);
        vec relative = sub(r->vel[i], s->linear[i]);
        vec tracking = sub(scale(displacement, s->config.kp),
                           scale(relative, s->config.kd));
        /* Support driven points against gravity, even at the target. */
        vec acceleration = add(limit(tracking, 200), (vec){0,9.81,0});
        r->vel[i] = add(r->vel[i], scale(acceleration, dt));
    }
    for (unsigned j = 0; j < ZRG_BONE_COUNT; ++j) {
        struct zrg_bone bone = zrg_bones[j];
        if (pinned(s, bone.child))
            continue;
        vec alpha = drive(s, bone.child);
        swing(r, bone.parent, bone.child, alpha, dt);
    }
    if (!pinned(s, ZRG_PELVIS)) {
        vec alpha = drive(s, ZRG_PELVIS);
        swing(r, ZRG_PELVIS, ZRG_SPINE, alpha, dt);
        swing(r, ZRG_R_THIGH, ZRG_L_THIGH, alpha, dt);
    }
}

static void rotate_node(struct zragblend *s, unsigned i, quat swing_delta, double dt)
{
    quat old = from_quat(s->physics[i].r);
    quat extra = zrb_rotation(scale(limit(s->residual[i], 160), dt));
    quat next = zrb_mul(extra, zrb_mul(swing_delta, old));
    s->physics[i].r = zrb_normalize(next);
    s->spin[i] = scale(zrb_error(from_quat(s->physics[i].r), old), 1 / dt);
}

static void rotate_limb(struct zragblend *s, struct zrg_bone bone,
                        const vec *old, double dt)
{
    unsigned i = bone.child;
    vec prev = unit(sub(old[i], old[bone.parent]));
    if (s->mode == ZRAGBLEND_PARTIAL_ACTIVE) {
        vec alpha = drive(s, i);
        s->residual[i] = add(scale(s->residual[i], exp(-6 * dt)),
                             scale(prev, dot(alpha, prev) * dt));
    } else {
        s->residual[i] = scale(s->residual[i], exp(-6 * dt));
    }
    rotate_node(s, i, limb_delta(old, s->body.pos, bone), dt);
}

static bool update_pose(struct zragblend *s, const vec *old, double dt)
{
    if (!pinned(s, ZRG_PELVIS)) {
        s->residual[ZRG_PELVIS] = scale(s->residual[ZRG_PELVIS], exp(-6 * dt));
        rotate_node(s, ZRG_PELVIS, pelvis_delta(old, s->body.pos), dt);
    }
    for (unsigned j = 0; j < ZRG_BONE_COUNT; ++j) {
        struct zrg_bone bone = zrg_bones[j];
        if (!pinned(s, bone.child))
            rotate_limb(s, bone, old, dt);
    }
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        if (!bounded(s->body.pos[i], 1e6) || !bounded(s->spin[i], 1e7))
            return false;
        if (pinned(s, i)) {
            s->physics[i] = s->animation[i];
            s->spin[i] = s->angular[i];
            s->residual[i] = s->animation_residual[i];
        }
        s->physics[i].t = to_anim(s->body.pos[i]);
    }
    return true;
}

static bool active_step(struct zragblend *s, double dt, double remaining)
{
    struct zrg_ragdoll *r = &s->body;
    vec old[ZRG_NODE_COUNT], target[ZRG_NODE_COUNT];
    double mass[ZRG_NODE_COUNT];
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        old[i] = r->pos[i];
        mass[i] = r->inv_mass[i];
        target[i] = sub(from_anim(s->animation[i].t), scale(s->linear[i], remaining));
        if (pinned(s, i)) {
            r->pos[i] = target[i];
            r->inv_mass[i] = 0;
        }
    }
    motors(s, target, dt);
    if (!zrg_step(r, dt))
        return false;
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        r->inv_mass[i] = mass[i];
        if (pinned(s, i))
            r->vel[i] = s->linear[i];
    }
    return update_pose(s, old, dt);
}

static void measure_rest(struct zragblend *s, double dt)
{
    const struct zrg_ragdoll *r = &s->body;
    bool contact = false;
    s->energy = 0;
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        double inertia_per_mass = 0.4 * r->radius[i] * r->radius[i];
        double spin_squared = fmax(dot(s->spin[i], s->spin[i]),
                                   dot(s->residual[i], s->residual[i]));
        s->energy += 0.5 * (dot(r->vel[i], r->vel[i])
                    + inertia_per_mass * spin_squared) / r->inv_mass[i];
        contact |= r->pos[i].y - r->radius[i] <= r->floor_y + 1e-5;
    }
    if (contact && s->energy < s->config.rest_energy)
        s->rest_time += dt;
    else
        s->rest_time = 0;
    s->settled = s->rest_time >= s->config.rest_seconds;
}

bool zrb_physics(struct zragblend *s, double dt)
{
    if (s->mode == ZRAGBLEND_PARTIAL_ACTIVE) {
        unsigned steps = (unsigned)ceil(dt * 120);
        double h = dt / steps;
        for (unsigned i = 0; i < steps; ++i)
            if (!active_step(s, h, (steps - i - 1) * h))
                return false;
        return true;
    }
    if (s->settled)
        return true;
    vec old[ZRG_NODE_COUNT];
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i)
        old[i] = s->body.pos[i];
    if (!zrg_step(&s->body, dt) || !update_pose(s, old, dt))
        return false;
    measure_rest(s, dt);
    return true;
}
