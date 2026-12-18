/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "warp_internal.h"

static const double release_epsilon = 1e-4;

static zfootik_limb limb_at(const pw_frame *f, zpw_leg leg)
{
    pw_vec hip = pw_from(f->world[leg.hip].t);
    pw_vec knee = pw_from(f->world[leg.knee].t);
    return (zfootik_limb){
        .root = hip, .pole = knee,
        .upper = pw_len(pw_from(f->local[leg.knee].t)),
        .lower = pw_len(pw_from(f->local[leg.ankle].t))
    };
}

static bool margin_valid(zfootik_limb limb, double margin)
{
    return margin >= 0 && margin < 2*fmin(limb.upper, limb.lower);
}

static double max_reach(zfootik_limb limb, double margin)
{
    double length = limb.upper + limb.lower;
    return fmax(fabs(limb.upper-limb.lower), length-margin-2e-7*length);
}

static zpw_status solve_leg(pw_frame *f, zpw_leg leg, zfootik_limb limb,
                             zanim_quat foot, double margin)
{
    limb.pole = pw_sub(limb.pole, limb.root);
    limb.target = pw_sub(limb.target, limb.root);
    limb.root = (pw_vec){0};
    double distance = pw_len(limb.target), far = max_reach(limb, margin);
    bool limited = distance > far + 1e-9;
    if (distance > far)
        limb.target = pw_scale(limb.target, far/distance);
    zfootik_pose solved;
    zfootik_status status = zfootik_solve(&limb, 1, &solved, 1);
    if (status != ZFOOTIK_OK && status != ZFOOTIK_LIMIT)
        return ZPW_INVALID;
    zanim_quat thigh = pw_aim(f, leg.hip, leg.knee, pw_parent(f, leg.hip), solved.joint);
    zanim_quat shin = pw_aim(f, leg.knee, leg.ankle, thigh, pw_sub(solved.end, solved.joint));
    f->local[leg.ankle].r = pw_mul(pw_inv(shin), foot);
    return limited || status == ZFOOTIK_LIMIT ? ZPW_LIMIT : ZPW_OK;
}

static double stride_component(double along, double limit, double actual, double clip)
{
    if (along == 0 || actual == 0)
        return 0;
    /* Saturate the component before multiplying by a large speed ratio. */
    if (actual/clip >= limit/fabs(along))
        return copysign(limit, along);
    return along*(actual/clip);
}

zpw_status zpw_stride_warp(zpw_rig rig, zpw_leg leg, zanim_vec3 travel,
                           double actual_speed, double clip_speed, double margin)
{
    pw_frame f;
    if (!pw_begin(&f, rig) || !pw_leg_valid(&f, leg) ||
        !pw_finite(pw_from(travel)) || !isfinite(actual_speed) || actual_speed < 0 ||
        !isfinite(clip_speed) || clip_speed < 0)
        return ZPW_INVALID;
    zfootik_limb limb = limb_at(&f, leg);
    if (!margin_valid(limb, margin))
        return ZPW_INVALID;
    double speed = hypot(travel.x, travel.z);
    if (speed == 0 || clip_speed == 0)
        return ZPW_OK;
    pw_vec axis = {travel.x/speed, 0, travel.z/speed};
    pw_vec delta = pw_sub(pw_from(f.world[leg.ankle].t), limb.root);
    double along = pw_dot(delta, axis), far = max_reach(limb, margin);
    pw_vec rest = pw_sub(delta, pw_scale(axis, along));
    double offset = pw_len(rest), limit = sqrt(fmax(0, (far-offset)*(far+offset)));
    double desired = stride_component(along, limit, actual_speed, clip_speed);
    limb.target = pw_add(limb.root, pw_add(rest, pw_scale(axis, desired)));
    zpw_status status = solve_leg(&f, leg, limb, f.world[leg.ankle].r, margin);
    if (status == ZPW_INVALID)
        return status;
    if (along != 0 && fabs(along)*(actual_speed/clip_speed) > limit + 1e-9)
        status = ZPW_LIMIT;
    return pw_commit(&f, status);
}

static bool ground_valid(const pw_frame *f, const zpw_ground *s, double dt)
{
    if (!s || !isfinite(dt) || dt < 0 || !isfinite(s->max_drop) || s->max_drop < 0 ||
        !isfinite(s->release_rate) || s->release_rate <= 0)
        return false;
    zpw_leg a = s->legs[0], b = s->legs[1];
    return pw_leg_valid(f, a) && pw_leg_valid(f, b) &&
        pw_below(f, a.hip, s->pelvis) && pw_below(f, b.hip, s->pelvis) &&
        a.hip != b.hip && !pw_below(f, a.hip, b.hip) && !pw_below(f, b.hip, a.hip);
}

static bool capture(zpw_lock *lock, zpw_contact in, zanim_quat sampled)
{
    if (lock->contact.locked)
        return true;
    if (zfootik_contact(&lock->contact, true, pw_from(in.point), pw_from(in.normal),
                        .65, .65) != ZFOOTIK_OK)
        return false;
    zfootik_quat tilt = lock->contact.tilt;
    zanim_quat q = {(float)tilt.x, (float)tilt.y, (float)tilt.z, (float)tilt.w};
    pw_vec up = {0,1,0};
    lock->rotation = pw_mul(pw_swing(pw_rotate(sampled, up), pw_rotate(q, up)), sampled);
    return true;
}

static bool contact_target(zpw_lock *lock, zpw_contact in, zanim_trs sampled,
                           double release, pw_vec *point, zanim_quat *rotation)
{
    if (!(lock->weight >= 0 && lock->weight <= 1))
        return false;
    if (in.stance) {
        if (!capture(lock, in, sampled.r))
            return false;
        lock->weight = 1;
    } else {
        lock->contact.locked = false;
        lock->weight *= release;
        if (lock->weight < release_epsilon)
            lock->weight = 0.0;
    }
    *point = pw_from(sampled.t);
    *rotation = sampled.r;
    if (lock->weight > 0) {
        if (!pw_unit(lock->rotation) || !pw_fits(lock->contact.point))
            return false;
        *point = pw_add(*point, pw_scale(pw_sub(lock->contact.point, *point), lock->weight));
        *rotation = pw_blend(sampled.r, lock->rotation, lock->weight);
    }
    return pw_unit(*rotation);
}

static zfootik_limb envelope(zfootik_limb limb, double margin)
{
    double inset = .5*(limb.upper + limb.lower - max_reach(limb, margin));
    limb.upper -= inset;
    limb.lower -= inset;
    /* Vertical interval geometry depends only on the hip-target delta. */
    limb.target = pw_sub(limb.target, limb.root);
    limb.root = (pw_vec){0};
    return limb;
}

static double requested_drop(zfootik_limb limb)
{
    double far = limb.upper + limb.lower;
    double h = hypot(limb.target.x, limb.target.z);
    double available = sqrt(fmax(0, (far-h)*(far+h)));
    return fmax(0, -limb.target.y - available);
}

static double pelvis_drop(const zfootik_limb limbs[2], const zpw_lock locks[2],
                          const zpw_ground *s)
{
    zfootik_limb a = envelope(limbs[0], s->margin), b = envelope(limbs[1], s->margin);
    if (locks[0].weight == 0 && locks[1].weight == 0)
        return 0;
    if (locks[0].weight == 0)
        a = b;
    if (locks[1].weight == 0)
        b = a;
    double needed = fmax(requested_drop(a), requested_drop(b));
    if (needed == 0)
        return 0;
    double drop;
    if (zfootik_drop(a, b, s->max_drop, &drop) == ZFOOTIK_OK)
        return drop;
    /* Favor a planted foot when the two vertical reach intervals conflict. */
    if (locks[0].contact.locked != locks[1].contact.locked) {
        zfootik_limb planted = locks[0].contact.locked ? a : b;
        if (zfootik_drop(planted, planted, s->max_drop, &drop) == ZFOOTIK_OK)
            return drop;
    }
    return fmin(needed, s->max_drop);
}

static bool prepare_ground(pw_frame *f, const zpw_ground *s, const zpw_contact contacts[2],
                           zpw_lock locks[2], double dt, zfootik_limb limbs[2],
                           zanim_quat rotations[2])
{
    double release = exp(-s->release_rate*dt);
    for (size_t i = 0; i < 2; ++i) {
        limbs[i] = limb_at(f, s->legs[i]);
        if (!margin_valid(limbs[i], s->margin) ||
            !contact_target(&locks[i], contacts[i], f->world[s->legs[i].ankle],
                            release, &limbs[i].target, &rotations[i]))
            return false;
    }
    return true;
}

zpw_status zpw_ground_and_lock(zpw_rig rig, const zpw_ground *s,
                               const zpw_contact contacts[2], zpw_lock locks[2],
                               double dt, double *drop)
{
    pw_frame f;
    if (!contacts || !locks || !drop || !pw_begin(&f, rig) || !ground_valid(&f, s, dt))
        return ZPW_INVALID;
    zpw_lock next[2] = {locks[0], locks[1]};
    zfootik_limb limbs[2];
    zanim_quat rotations[2];
    if (!prepare_ground(&f, s, contacts, next, dt, limbs, rotations))
        return ZPW_INVALID;
    double d = pelvis_drop(limbs, next, s);
    pw_vec shift = {0, -d, 0};
    pw_vec local_shift = pw_rotate(pw_inv(pw_parent(&f, s->pelvis)), shift);
    pw_vec position = pw_add(pw_from(f.local[s->pelvis].t), local_shift);
    if (!pw_fits(position))
        return ZPW_INVALID;
    f.local[s->pelvis].t = pw_to(position);
    zpw_status status = ZPW_OK;
    for (size_t i = 0; i < 2; ++i) {
        limbs[i].root = pw_add(limbs[i].root, shift);
        limbs[i].pole = pw_add(limbs[i].pole, shift);
        zpw_status one = solve_leg(&f, s->legs[i], limbs[i], rotations[i], s->margin);
        if (one == ZPW_INVALID)
            return one;
        if (one == ZPW_LIMIT)
            status = one;
    }
    status = pw_commit(&f, status);
    if (status != ZPW_INVALID) {
        locks[0] = next[0];
        locks[1] = next[1];
        *drop = d;
    }
    return status;
}
