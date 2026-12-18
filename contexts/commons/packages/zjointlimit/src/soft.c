/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "joint_internal.h"

#include <math.h>

static double gain(double distance, double margin)
{
    if (margin > 0.0 && distance < margin) {
        double x = distance / margin;
        return x * x * (3.0 - 2.0 * x);
    }
    return 1.0;
}

static double interval_distance(double value, double direction, double lo, double hi)
{
    if (direction == 0.0) return INFINITY;
    double edge = direction > 0.0 ? hi : lo;
    return fmax(0.0, (edge - value) / direction);
}

/* Ray intersection in unit disk coordinates. Normalize the direction
 * before solving the quadratic to avoid squaring extreme axis ratios. */
static double disk_distance(double x, double y, double dx, double dy)
{
    double speed = hypot(dx, dy);
    dx /= speed;
    dy /= speed;
    double dot = x * dx + y * dy;
    double slack = fmax(0.0, 1.0 - x*x - y*y);
    double root = sqrt(dot*dot + slack);
    double t = dot > 0.0 ? slack / (root + dot) : root - dot;
    return t / speed;
}

static double thin_distance(zjl_angles a, double dx, double dy,
                            double rx, double ry)
{
    double lo = 0.0;
    double hi = fmin(interval_distance(a.sx, dx, -rx, rx),
                     interval_distance(a.sy, dy, -ry, ry));
    for (unsigned i = 0; i < 64; ++i) {
        double m = lo + 0.5 * (hi - lo);
        if (hypot((a.sx + m*dx) / rx, (a.sy + m*dy) / ry) <= 1.0)
            lo = m;
        else
            hi = m;
    }
    return lo;
}

static void swing_delta(const zjl_limit *limit, zjl_angles start, zjl_angles *d)
{
    double rx = limit->radius_x, ry = zjl_y_radius(limit);
    if (rx == 0.0) d->sx = 0.0;
    if (ry == 0.0) d->sy = 0.0;
    double scale = fmax(fabs(d->sx), fabs(d->sy));
    if (scale == 0.0) return;
    double dx = d->sx / scale, dy = d->sy / scale;
    double norm = hypot(dx, dy);
    dx /= norm;
    dy /= norm;
    double distance;
    if (limit->kind == ZJL_SADDLE_2DOF || rx == 0.0 || ry == 0.0) {
        distance = fmin(interval_distance(start.sx, dx, -rx, rx),
                        interval_distance(start.sy, dy, -ry, ry));
        if (limit->kind == ZJL_SADDLE_2DOF)
            distance = fmin(distance, disk_distance(start.sx / ZJL_PI,
                start.sy / ZJL_PI, dx / ZJL_PI, dy / ZJL_PI));
    } else if (rx < ZJL_THIN_RADIUS || ry < ZJL_THIN_RADIUS) {
        distance = thin_distance(start, dx, dy, rx, ry);
    } else {
        distance = disk_distance(start.sx / rx, start.sy / ry, dx / rx, dy / ry);
    }
    double scaled = scale * gain(distance, limit->margin_rad);
    double step = fmin(scaled, distance / norm) * norm;
    d->sx = dx * step;
    d->sy = dy * step;
}

static bool finite_angles(zjl_angles d)
{
    return isfinite(d.sx) && isfinite(d.sy) && isfinite(d.twist);
}

enum zcontract_err zjl_limit_delta(const zjl_limit *limit, zdq_quat rest,
                                   zdq_quat local, zjl_angles delta,
                                   zjl_angles *out)
{
    if (!out || !finite_angles(delta) ||
        (limit && zjl_overlap(limit, sizeof *limit, out, sizeof *out)))
        return ZCONTRACT_INVALID_ARG;
    zjl_frame frame;
    enum zcontract_err err = zjl_input(limit, &rest, &local, &frame);
    if (err != ZCONTRACT_OK) return err;
    if (limit->kind == ZJL_LOCKED) delta = (zjl_angles){0};
    if (limit->kind <= ZJL_LOCKED) {
        *out = delta;
        return ZCONTRACT_OK;
    }
    zjl_angles start = zjl_bound(limit, zjl_coordinates(
        zjl_mul(zjl_inverse(rest), local), limit, frame));
    if (limit->kind == ZJL_HINGE) {
        delta.sx = delta.sy = 0.0;
    } else {
        swing_delta(limit, start, &delta);
    }
    if (limit->kind == ZJL_SADDLE_2DOF) {
        delta.twist = 0.0;
    } else if (delta.twist != 0.0 &&
               (limit->twist_min != -ZJL_PI || limit->twist_max != ZJL_PI)) {
        double sign = copysign(1.0, delta.twist);
        double distance = interval_distance(start.twist, sign, limit->twist_min,
                                            limit->twist_max);
        delta.twist = sign * fmin(fabs(delta.twist) * gain(distance, limit->margin_rad),
                                  distance);
    }
    *out = delta;
    return ZCONTRACT_OK;
}

enum zcontract_err zjl_limit_velocity(const zjl_limit *limit, zdq_quat rest,
                                      zdq_quat local, zjl_angles velocity,
                                      double dt, zjl_angles *out)
{
    if (!out || !finite_angles(velocity) || !isfinite(dt) || dt <= 0.0 ||
        (limit && zjl_overlap(limit, sizeof *limit, out, sizeof *out)))
        return ZCONTRACT_INVALID_ARG;
    if (limit && limit->kind <= ZJL_LOCKED)
        return zjl_limit_delta(limit, rest, local, velocity, out);
    zjl_angles delta = {velocity.sx * dt, velocity.sy * dt, velocity.twist * dt};
    if (!finite_angles(delta)) return ZCONTRACT_OVERFLOW;
    enum zcontract_err err = zjl_limit_delta(limit, rest, local, delta, &delta);
    if (err != ZCONTRACT_OK) return err;
    zjl_angles bounded = {delta.sx / dt, delta.sy / dt, delta.twist / dt};
    if (!finite_angles(bounded)) return ZCONTRACT_OVERFLOW;
    *out = bounded;
    return ZCONTRACT_OK;
}
