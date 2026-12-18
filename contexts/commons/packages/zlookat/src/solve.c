/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlookat_internal.h"
#include <math.h>

static zdq_quat rotation(zlookat_angles a)
{
    double sy = sin(-a.yaw / 2), cy = cos(a.yaw / 2);
    double sp = sin(a.pitch / 2), cp = cos(a.pitch / 2);
    return (zdq_quat){cy * cp, cy * sp, sy * cp, -sy * sp};
}

zlookat_joint_pose zlookat_joint_output(zlookat_angles a)
{
    zdq_quat q = rotation(a);
    return (zlookat_joint_pose){a, {(float)q.x, (float)q.y, (float)q.z, (float)q.w}};
}

static double bound(double v, double min, double max)
{
    return fmin(max, fmax(min, v));
}

static zlookat_angles track(zlookat_angles a, zlookat_angles goal, zlookat_limits l,
                            double gain, double deadband, double dt)
{
    double yaw = bound(goal.yaw, l.min.yaw, l.max.yaw) - a.yaw;
    double pitch = bound(goal.pitch, l.min.pitch, l.max.pitch) - a.pitch;
    double distance = hypot(yaw, pitch);
    if (distance <= deadband) return a;
    /* Yaw and rotated pitch axes are orthogonal along this local path. */
    double fraction = fmin(gain, (l.speed_rad_s * dt) / distance);
    return (zlookat_angles){
        bound(a.yaw + fraction * yaw, l.min.yaw, l.max.yaw),
        bound(a.pitch + fraction * pitch, l.min.pitch, l.max.pitch)
    };
}

static bool body(zlookat_state *s, zlookat_angles aim, double deadband, double dt,
                 zdq_pose *head_from_root)
{
    static const double share[] = {0.20, 0.15, 0.35};
    static const double response[] = {4, 10, 10};
    zdq_pose root_from_head = {.real = {.w = 1}};
    for (size_t i = ZLOOKAT_TORSO; i <= ZLOOKAT_HEAD; ++i) {
        double weight = share[i] * s->blend_weight;
        zlookat_angles goal = {aim.yaw * weight, aim.pitch * weight};
        double gain = -expm1(-response[i] * dt);
        s->angles[i] = track(s->angles[i], goal, s->config.limits[i], gain, deadband, dt);
        zdq_pose local = {.real = rotation(s->angles[i])};
        if (!zdq_mul(root_from_head, local, &root_from_head)) return false;
    }
    return zdq_inverse(root_from_head, head_from_root);
}

static double random_signed(zlookat_state *s)
{
    uint32_t x = s->rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s->rng = x;
    return (double)x / UINT32_MAX * 2 - 1;
}

static void update_jitter(zlookat_state *s, double dt)
{
    const double period = 1.0 / 12;
    if (s->config.jitter_rad == 0) return;
    if (dt >= s->jitter_time) {
        double amplitude = s->config.jitter_rad;
        s->jitter.yaw = random_signed(s) * amplitude;
        s->jitter.pitch = random_signed(s) * amplitude;
        s->jitter_time = period;
        return;
    }
    s->jitter_time -= dt;
}

static double ray_error(zlookat_angles a, zdq_vec v)
{
    zdq_vec ray = {sin(a.yaw) * cos(a.pitch), sin(a.pitch), -cos(a.yaw) * cos(a.pitch)};
    double cx = ray.y * v.z - ray.z * v.y;
    double cy = ray.z * v.x - ray.x * v.z;
    double cz = ray.x * v.y - ray.y * v.x;
    return atan2(hypot(hypot(cx, cy), cz), ray.x * v.x + ray.y * v.y + ray.z * v.z);
}

static double eye(zlookat_state *s, size_t i, zdq_vec ray, double yaw_reference,
                  bool active, bool switched, double dt)
{
    zlookat_angles goal = {0};
    double gain = -expm1(-14 * dt), deadband = 0;
    if (active) {
        goal = zlookat_aim(ray);
        /* Stay on the body turn side if a large switch leaves the focus behind the head. */
        const double half_turn = 180 * ZLOOKAT_DEG;
        if (fabs(goal.yaw - yaw_reference) > half_turn)
            goal.yaw = yaw_reference + remainder(goal.yaw - yaw_reference, 2 * half_turn);
        double error = ray_error(s->angles[i], ray);
        double jitter = !switched && error < ZLOOKAT_DEG ? 1 : 0;
        goal.yaw = (goal.yaw + jitter * s->jitter.yaw) * s->blend_weight;
        goal.pitch = (goal.pitch + jitter * s->jitter.pitch) * s->blend_weight;
        gain = 1;
        if (!switched) deadband = s->config.deadband_rad;
    }
    s->angles[i] = track(s->angles[i], goal, s->config.limits[i], gain, deadband, dt);
    return active ? ray_error(s->angles[i], ray) : 0;
}

bool zlookat_solve(zlookat_state *s, zlookat_focus focus, double dt, zlookat_output *out)
{
    bool active = focus.id != 0, switched = focus.id != s->active_target_id;
    s->active_target_id = focus.id;
    s->blend_weight += bound(focus.visibility - s->blend_weight, -4 * dt, 60 * dt);
    double deadband = active && !switched ? s->config.deadband_rad : 0;
    zdq_pose head_from_root;
    if (!body(s, focus.angles, deadband, dt, &head_from_root)) return false;

    zdq_vec center = {0, 0, -1};
    if (active && !zdq_direction(head_from_root, focus.direction, &center)) return false;
    if (active) update_jitter(s, dt);
    double offset = (s->config.ipd_m / 2) * focus.inverse_range;
    zdq_vec left = {center.x + offset, center.y, center.z};
    zdq_vec right = {center.x - offset, center.y, center.z};
    double yaw_reference = focus.angles.yaw - s->angles[ZLOOKAT_TORSO].yaw -
                           s->angles[ZLOOKAT_NECK].yaw - s->angles[ZLOOKAT_HEAD].yaw;
    double left_error = eye(s, ZLOOKAT_EYE_LEFT, left, yaw_reference, active, switched, dt);
    double right_error = eye(s, ZLOOKAT_EYE_RIGHT, right, yaw_reference, active, switched, dt);

    *out = (zlookat_output){
        .torso = zlookat_joint_output(s->angles[ZLOOKAT_TORSO]),
        .neck = zlookat_joint_output(s->angles[ZLOOKAT_NECK]),
        .head = zlookat_joint_output(s->angles[ZLOOKAT_HEAD]),
        .eye_left = zlookat_joint_output(s->angles[ZLOOKAT_EYE_LEFT]),
        .eye_right = zlookat_joint_output(s->angles[ZLOOKAT_EYE_RIGHT]),
        .gaze_error_rad = fmax(left_error, right_error),
        .active_target_id = focus.id, .blend_weight = s->blend_weight
    };
    return true;
}
