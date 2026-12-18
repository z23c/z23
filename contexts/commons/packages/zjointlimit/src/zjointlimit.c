/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "joint_internal.h"

#include <float.h>
#include <math.h>

double zjl_clamp(double x, double lo, double hi)
{
    return fmin(fmax(x, lo), hi);
}

static bool radius(double r)
{
    return isfinite(r) && r >= 0.0 && r <= ZJL_PI;
}

static bool angle(double a)
{
    return isfinite(a) && fabs(a) <= ZJL_PI;
}

static bool limits_in_range(const zjl_limit *limit)
{
    return radius(limit->radius_x) && radius(limit->radius_y) &&
           radius(limit->margin_rad) && angle(limit->twist_min) &&
           angle(limit->twist_max) && limit->twist_min <= limit->twist_max;
}

enum zcontract_err zjl_prepare(const zjl_limit *limit, zjl_frame *frame)
{
    if (!limit) return ZCONTRACT_INVALID_ARG;
    if (limit->kind < ZJL_FREE || limit->kind > ZJL_SADDLE_2DOF ||
        !limits_in_range(limit)) return ZCONTRACT_OUT_OF_RANGE;
    *frame = (zjl_frame){0};
    if (!zjl_unit_vec(limit->axis, &frame->axis)) return ZCONTRACT_INVALID_ARG;
    zik_vec ref;
    bool has_ref = zjl_unit_vec(limit->swing_x, &ref);
    if (limit->kind < ZJL_SWING_TWIST_CIRCULAR) {
        zik_vec v = limit->swing_x;
        return isfinite(v.x) && isfinite(v.y) && isfinite(v.z)
            ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
    }
    if (!has_ref) return ZCONTRACT_INVALID_ARG;
    zik_vec normal = zjl_cross(frame->axis, ref);
    if (zjl_dot(normal, normal) <= 1e-18)
        return ZCONTRACT_INVALID_ARG;
    zjl_unit_vec(normal, &frame->y);
    zjl_unit_vec(zjl_cross(frame->y, frame->axis), &frame->x);
    frame->y = zjl_cross(frame->axis, frame->x);
    return ZCONTRACT_OK;
}

enum zcontract_err zjl_input(const zjl_limit *limit, zdq_quat *rest,
                             zdq_quat *local, zjl_frame *frame)
{
    enum zcontract_err err = zjl_prepare(limit, frame);
    if (err != ZCONTRACT_OK) return err;
    if (!zjl_unit_quat(*rest, rest) || !zjl_unit_quat(*local, local))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

double zjl_y_radius(const zjl_limit *limit)
{
    return limit->kind == ZJL_SWING_TWIST_CIRCULAR ? limit->radius_x : limit->radius_y;
}

static double twist_bound(const zjl_limit *limit, double t)
{
    double lo = limit->twist_min, hi = limit->twist_max;
    if (t >= lo && t <= hi) return t;
    double dl = fabs(remainder(t - lo, 2.0 * ZJL_PI));
    double dh = fabs(remainder(t - hi, 2.0 * ZJL_PI));
    return dl <= dh ? lo : hi;
}

static double antipodal_twist(zdq_quat q, const zjl_limit *limit, zjl_frame frame)
{
    if (limit->kind == ZJL_SADDLE_2DOF || limit->kind == ZJL_HINGE)
        return 0.0;
    zik_vec v = {q.x, q.y, q.z};
    double beta = atan2(zjl_dot(v, frame.y), zjl_dot(v, frame.x));
    double target = limit->radius_x >= zjl_y_radius(limit) ? 0.0 : ZJL_PI;
    if (limit->radius_x == zjl_y_radius(limit)) return twist_bound(limit, 0.0);
    /* At a half turn, changing twist rotates the swing direction by half
     * that angle. Choose the available direction nearest the major axis. */
    return twist_bound(limit, remainder(target - 2.0 * beta, 2.0 * ZJL_PI));
}

zjl_angles zjl_coordinates(zdq_quat relative, const zjl_limit *limit,
                            zjl_frame frame)
{
    if (limit->kind <= ZJL_LOCKED) return (zjl_angles){0};
    zdq_quat swing, twist;
    double fallback = 0.0;
    double axial = zjl_dot((zik_vec){relative.x, relative.y, relative.z}, frame.axis);
    /* Within this band the orientation is less than 2e-8 rad from the
     * antipode and the recovered twist can be dominated by roundoff. */
    const double singular = 1e-8;
    if (hypot(relative.w, axial) <= singular)
        fallback = antipodal_twist(relative, limit, frame);
    zjl_split(relative, frame.axis, fallback, singular, &swing, &twist);
    zik_vec v = {swing.x, swing.y, swing.z};
    double x = zjl_dot(v, frame.x), y = zjl_dot(v, frame.y);
    double n = hypot(x, y);
    double rad = 2.0 * atan2(n, fmax(swing.w, 0.0));
    double scale = n > 0.0 ? rad / n : 0.0;
    zik_vec tv = {twist.x, twist.y, twist.z};
    double t = 2.0 * atan2(zjl_dot(tv, frame.axis), twist.w);
    return (zjl_angles){x * scale, y * scale, t};
}

/* For an exterior point, lambda >= 0 and the ellipse level decreases
 * monotonically. The upper endpoint is feasible throughout bisection. */
static void ellipse(double rx, double ry, double *x, double *y)
{
    if (rx > 0.0 && ry > 0.0 && fabs(*x) <= rx && fabs(*y) <= ry &&
        hypot(*x / rx, *y / ry) <= 1.0) return;
    /* Below this absolute scale the thin ellipse is within ZJL_THIN_RADIUS rad
     * of its major-axis segment, including at degenerate tips. */
    if (rx < ZJL_THIN_RADIUS || ry < ZJL_THIN_RADIUS) {
        *x = rx < ZJL_THIN_RADIUS ? 0.0 : zjl_clamp(*x, -rx, rx);
        *y = ry < ZJL_THIN_RADIUS ? 0.0 : zjl_clamp(*y, -ry, ry);
        return;
    }
    double px = *x / rx, py = *y / ry;
    double level = hypot(px, py);
    if (level <= 1.0) return;
    double a = rx * rx, b = ry * ry;
    double lo = 0.0, hi = hypot(*x * rx, *y * ry);
    for (unsigned i = 0; i < 160; ++i) {
        double m = lo + 0.5 * (hi - lo);
        if (m == lo || m == hi) break;
        if (hypot(px * (a / (a + m)), py * (b / (b + m))) > 1.0)
            lo = m;
        else
            hi = m;
    }
    *x *= a / (a + hi);
    *y *= b / (b + hi);
}

zjl_angles zjl_bound(const zjl_limit *limit, zjl_angles a)
{
    switch (limit->kind) {
    case ZJL_FREE:
        return a;
    case ZJL_LOCKED:
        return (zjl_angles){0};
    case ZJL_HINGE:
        return (zjl_angles){0.0, 0.0, twist_bound(limit, a.twist)};
    case ZJL_SADDLE_2DOF: {
        a.sx = zjl_clamp(a.sx, -limit->radius_x, limit->radius_x);
        a.sy = zjl_clamp(a.sy, -limit->radius_y, limit->radius_y);
        double scale = ZJL_PI / fmax(ZJL_PI, hypot(a.sx, a.sy));
        return (zjl_angles){a.sx * scale, a.sy * scale, 0.0};
    }
    default:
        ellipse(limit->radius_x, zjl_y_radius(limit), &a.sx, &a.sy);
        a.twist = twist_bound(limit, a.twist);
        return a;
    }
}

static zdq_quat compose(zjl_angles a, zjl_frame f)
{
    double swing = hypot(a.sx, a.sy);
    double scale = swing > 0.0 ? sin(0.5 * swing) / swing : 0.5;
    zdq_quat s = {cos(0.5 * swing), scale * (a.sx*f.x.x + a.sy*f.y.x),
                  scale * (a.sx*f.x.y + a.sy*f.y.y), scale * (a.sx*f.x.z + a.sy*f.y.z)};
    double t = sin(0.5 * a.twist);
    zdq_quat twist = {cos(0.5 * a.twist), t*f.axis.x, t*f.axis.y, t*f.axis.z};
    return zjl_mul(s, twist);
}

zdq_quat zjl_project_capped(const zjl_limit *limit, zjl_frame frame,
                           zdq_quat rest, zdq_quat local, double swing_max)
{
    if (limit->kind == ZJL_FREE) return local;
    zdq_quat relative = zjl_mul(zjl_inverse(rest), local);
    zjl_angles a = zjl_bound(limit, zjl_coordinates(relative, limit, frame));
    double factor = swing_max / fmax(swing_max, hypot(a.sx, a.sy));
    a.sx *= factor;
    a.sy *= factor;
    zdq_quat result = zjl_mul(rest, compose(a, frame));
    zjl_unit_quat(result, &result);
    return zjl_align(result, local);
}

zdq_quat zjl_project(const zjl_limit *limit, zjl_frame frame, zdq_quat rest,
                    zdq_quat local)
{
    return zjl_project_capped(limit, frame, rest, local, ZJL_PI);
}

enum zcontract_err zjl_project_joint(const zjl_limit *limit, zdq_quat rest,
                                    zdq_quat local, zdq_quat *out)
{
    if (!out || (limit && zjl_overlap(limit, sizeof *limit, out, sizeof *out)))
        return ZCONTRACT_INVALID_ARG;
    zjl_frame frame;
    enum zcontract_err err = zjl_input(limit, &rest, &local, &frame);
    if (err != ZCONTRACT_OK) return err;
    *out = zjl_project(limit, frame, rest, local);
    return ZCONTRACT_OK;
}

enum zcontract_err zjl_measure_violation(const zjl_limit *limit, zdq_quat rest,
                                         zdq_quat local, double *out)
{
    if (!out || (limit && zjl_overlap(limit, sizeof *limit, out, sizeof *out)))
        return ZCONTRACT_INVALID_ARG;
    zjl_frame frame;
    enum zcontract_err err = zjl_input(limit, &rest, &local, &frame);
    if (err != ZCONTRACT_OK) return err;
    *out = zjl_distance(local, zjl_project(limit, frame, rest, local));
    return ZCONTRACT_OK;
}
