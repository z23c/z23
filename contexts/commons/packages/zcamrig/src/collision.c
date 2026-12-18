/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

static bool valid_box(struct zcol_aabb b)
{
    return cam_finite(cam_widen(b.min)) && cam_finite(cam_widen(b.max))
        && b.min.x < b.max.x && b.min.y < b.max.y && b.min.z < b.max.z;
}

static double distance_squared(cam_vec p, struct zcol_aabb b)
{
    cam_vec sep = {
        p.x - cam_clamp(p.x, b.min.x, b.max.x),
        p.y - cam_clamp(p.y, b.min.y, b.max.y),
        p.z - cam_clamp(p.z, b.min.z, b.max.z)
    };
    return cam_dot(sep, sep);
}

static bool clear(cam_vec p, double radius, const struct zcol_aabb *boxes, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (distance_squared(p, boxes[i]) < radius * radius) return false;
    return true;
}

static void relative_axis(float *lo, float *hi, double eye)
{
    /* Subtract before narrowing and keep very distant bounds representable. */
    *lo = (float)cam_clamp((double)*lo - eye, -FLT_MAX, FLT_MAX);
    *hi = (float)cam_clamp((double)*hi - eye, -FLT_MAX, FLT_MAX);
    if (*lo != *hi) return;
    /* zcollision requires positive extent, even for distant thin walls. */
    *lo = nextafterf(*lo, -FLT_MAX);
    *hi = nextafterf(*hi, FLT_MAX);
}

static enum zcontract_err sweep(const struct zcamrig_config *c,
                                const struct zcol_aabb *boxes, size_t count,
                                cam_vec eye, cam_vec offset, double length, double *cap)
{
    if (length == 0) return ZCONTRACT_OK;

    /* Cover displacement conversion and contact-time rounding in the sweep. */
    double skin = 1e-6 + 4.0 * FLT_EPSILON * length;
    double radius = c->probe_radius + skin;
    if (length > FLT_MAX || radius > FLT_MAX) return ZCONTRACT_OVERFLOW;

    struct zcol_sphere probe = {{0, 0, 0}, (float)radius};
    struct zcol_vec3 delta = {(float)offset.x, (float)offset.y, (float)offset.z};
    for (size_t i = 0; i < count; ++i) {
        struct zcol_aabb box = boxes[i];
        relative_axis(&box.min.x, &box.max.x, eye.x);
        relative_axis(&box.min.y, &box.max.y, eye.y);
        relative_axis(&box.min.z, &box.max.z, eye.z);
        struct zcol_sweep hit;
        if (zcol_sweep_sphere_aabb(probe, delta, box, &hit))
            *cap = fmin(*cap, fmax(0, length * (double)hit.toi - skin));
    }
    return ZCONTRACT_OK;
}

static double recover(const struct zcamrig_config *c, double arm, double cap, double dt)
{
    if (cap <= arm) return cap;
    double remaining = cap - arm;
    /* Integrate the speed cap first, then the exponential tail. */
    double crossover = (double)c->recovery_speed / c->recovery_rate;
    double linear = fmax(0, remaining - crossover);
    double linear_time = linear / c->recovery_speed;
    double limit_time = remaining / c->recovery_speed;
    if (remaining < 1e-9 && dt >= limit_time) return cap;
    if (dt <= linear_time) return fmin(cap, arm + c->recovery_speed * dt);
    double tail = remaining - linear;
    double increase = linear + tail * cam_ease(c->recovery_rate, dt - linear_time);
    double bounded = fmin(increase, c->recovery_speed * fmin(dt, limit_time));
    return fmin(cap, arm + bounded);
}

static void update_arm(struct zcamrig_state *s, const struct zcamrig_config *c,
                       double length, double cap, double dt, bool snap)
{
    bool obstructed = cap < length;
    bool blending = s->blend > 0 && s->blend < 1;
    bool limited = !snap && (s->recovering || obstructed || blending);
    s->arm = limited ? recover(c, s->arm, cap, dt) : cap;
    s->recovering = obstructed || s->arm < cap;
}

enum zcontract_err cam_place(const struct zcamrig_config *c,
                             const struct zcol_aabb *boxes, size_t count,
                             cam_vec eye, cam_vec offset, double dt, bool snap,
                             struct zcamrig_state *s, struct zcamrig_pose *pose)
{
    for (size_t i = 0; i < count; ++i)
        if (!valid_box(boxes[i])) return ZCONTRACT_INVALID_ARG;
    if (!clear(eye, c->probe_radius, boxes, count)) return ZCONTRACT_DENIED;

    double length = cam_length(offset);
    if (!isfinite(length)) return ZCONTRACT_OVERFLOW;
    double cap = length;
    if (count) {
        enum zcontract_err status = sweep(c, boxes, count, eye, offset, length, &cap);
        if (status != ZCONTRACT_OK) return status;
    }
    update_arm(s, c, length, cap, dt, snap);
    double fraction = length > 0 ? s->arm / length : 0;
    pose->position = cam_add(eye, cam_scale(offset, fraction));
    if (!clear(pose->position, c->probe_radius, boxes, count))
        return ZCONTRACT_DENIED;

    pose->effective_arm = s->arm;
    pose->obstruction_ratio = length > 0 ? 1 - cap / length : 0;
    return ZCONTRACT_OK;
}
