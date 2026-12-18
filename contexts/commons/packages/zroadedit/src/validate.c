/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { CHECK_SPEED = 1, CHECK_GRADE = 2, CHECK_TURN = 4 };

typedef struct {
    double curvature_limit, grade_limit;
} curve_limits;

typedef struct {
    zre_report report;
    zre_diagnostic *diagnostics;
    size_t capacity;
} validation;

static void emit(validation *v, zre_issue issue, zre_id node, zre_id seg, zre_id other)
{
    size_t index = v->report.diagnostic_count++;
    if (index < v->capacity)
        v->diagnostics[index] = (zre_diagnostic){issue, node, seg, other};
    v->report.valid = false;
}

static double min3(double a, double b, double c)
{
    return fmin(a, fmin(b, c));
}

static double max3(double a, double b, double c)
{
    return fmax(a, fmax(b, c));
}

static void bisect(zre_velocity v, zre_velocity *left, zre_velocity *right)
{
    zre_vec ab = zre_blend(v.a, v.b, 0.5), bc = zre_blend(v.b, v.c, 0.5);
    zre_vec mid = zre_blend(ab, bc, 0.5);
    *left = (zre_velocity){v.a, ab, mid};
    *right = (zre_velocity){mid, bc, v.c};
}

static double arc_length(zre_velocity v, unsigned depth)
{
    /* The chord and control polygon bracket the length of the cubic. */
    double low = zre_norm(zre_add(zre_add(v.a, v.b), v.c)) / 3;
    double high = (zre_norm(v.a) + zre_norm(v.b) + zre_norm(v.c)) / 3;
    if (!depth || high - low <= 1e-10 * high + 1e-12)
        return (low + high) * 0.5;
    zre_velocity left, right;
    bisect(v, &left, &right);
    return 0.5 * (arc_length(left, depth - 1) + arc_length(right, depth - 1));
}

static unsigned check_sample(zre_vec v, zre_vec a, curve_limits limits, unsigned checks)
{
    double speed = zre_norm(v);
    if (!(speed > 0))
        return CHECK_SPEED;
    unsigned failed = 0;
    if ((checks & CHECK_GRADE) && fabs(v.y)/speed > limits.grade_limit)
        failed |= CHECK_GRADE;
    if ((checks & CHECK_TURN) && zre_norm(zre_cross(v, a))/speed/speed/speed > limits.curvature_limit)
        failed |= CHECK_TURN;
    return failed;
}

static bool grade_control(zre_vec v, zre_vec axis, double limit)
{
    return fabs(v.y) <= limit * zre_dot(v, axis);
}

static unsigned proven_checks(zre_velocity v, zre_vec axis, double span, curve_limits limits)
{
    double min_speed = min3(zre_dot(v.a, axis), zre_dot(v.b, axis), zre_dot(v.c, axis));
    if (!(min_speed > 0))
        return 0;

    /* Projection lower-bounds speed. If all controls satisfy the grade
     * bound against this axis, their convex combinations satisfy it too. */
    unsigned proven = CHECK_SPEED;
    if (grade_control(v.a, axis, limits.grade_limit) &&
        grade_control(v.b, axis, limits.grade_limit) &&
        grade_control(v.c, axis, limits.grade_limit))
        proven |= CHECK_GRADE;

    /* Quadratic Bernstein controls of v cross dv/dt on this interval. */
    double cross_bound = max3(2*zre_norm(zre_cross(v.a, v.b)),
                               zre_norm(zre_cross(v.a, v.c)),
                             2*zre_norm(zre_cross(v.b, v.c))) / span;
    if (cross_bound/min_speed/min_speed/min_speed <= limits.curvature_limit)
        proven |= CHECK_TURN;
    return proven;
}

static unsigned curve_failures(zre_velocity v, double span, curve_limits limits,
                                unsigned checks, unsigned depth)
{
    zre_velocity left, right;
    bisect(v, &left, &right);
    zre_vec m = left.c;
    zre_vec a = zre_scale(zre_sub(v.b, v.a), 2/span);
    zre_vec b = zre_scale(zre_sub(v.c, v.b), 2/span);
    unsigned failed = check_sample(v.a, a, limits, checks) |
                      check_sample(m, zre_blend(a, b, 0.5), limits, checks) |
                      check_sample(v.c, b, limits, checks);
    double speed = zre_norm(m);
    if (speed > 0)
        checks &= ~proven_checks(v, (zre_vec){m.x/speed, m.y/speed, m.z/speed}, span, limits);
    checks &= ~failed;
    if (!checks || !depth)
        return failed | checks;

    failed |= curve_failures(left, span*0.5, limits, checks, depth - 1);
    return failed | curve_failures(right, span*0.5, limits, checks & ~failed, depth - 1);
}

static bool velocity_scale(zre_velocity *v, double *scale)
{
    *scale = max3(zre_norm(v->a), zre_norm(v->b), zre_norm(v->c));
    if (!zre_finite(v->a) || !zre_finite(v->b) || !zre_finite(v->c) ||
        !isfinite(*scale) || *scale == 0)
        return false;
    v->a = (zre_vec){v->a.x / *scale, v->a.y / *scale, v->a.z / *scale};
    v->b = (zre_vec){v->b.x / *scale, v->b.y / *scale, v->b.z / *scale};
    v->c = (zre_vec){v->c.x / *scale, v->c.y / *scale, v->c.z / *scale};
    return true;
}

static bool usable_profile(const zre_segment *s)
{
    return isfinite(s->speed_limit_mps) && s->speed_limit_mps > 0 &&
           isfinite(s->max_grade) && s->max_grade >= 0 && s->max_grade <= 1 &&
           (s->lanes_fwd || s->lanes_rev) &&
           isfinite(s->lane_width_m) && s->lane_width_m > 0 &&
           isfinite(s->sidewalk_w_m) && s->sidewalk_w_m >= 0 &&
           zre_template_exists(s->template_kind);
}

static void check_geometry(validation *v, const zre_segment *s, zre_velocity velocity)
{
    double scale;
    if (!velocity_scale(&velocity, &scale) || !usable_profile(s)) {
        emit(v, ZRE_BAD_GEOMETRY, 0, s->seg_id, 0);
        return;
    }
    double length = scale * arc_length(velocity, 18);
    double total = v->report.centerline_length_m + length;
    double lane_km = v->report.lane_km + (length / 1000) * ((double)s->lanes_fwd + s->lanes_rev);
    if (!isfinite(total) || !isfinite(lane_km) || length == 0) {
        emit(v, ZRE_BAD_GEOMETRY, 0, s->seg_id, 0);
        return;
    }
    v->report.centerline_length_m = total;
    v->report.lane_km = lane_km;

    /* Speed squared divided by 2.5 m/s² gives the minimum turning radius. */
    const double roundoff = 64 * 0x1p-52;
    curve_limits limits = {
        .curvature_limit = ((scale / s->speed_limit_mps) / s->speed_limit_mps) * 2.5 * (1 + roundoff),
        .grade_limit = s->max_grade * (1 + roundoff),
    };
    unsigned failed = curve_failures(velocity, 1, limits, CHECK_SPEED | CHECK_GRADE | CHECK_TURN, 16);
    if (failed & CHECK_SPEED)
        emit(v, ZRE_BAD_GEOMETRY, 0, s->seg_id, 0);
    if (failed & CHECK_TURN)
        emit(v, ZRE_TURN_RADIUS, 0, s->seg_id, 0);
    if (failed & CHECK_GRADE)
        emit(v, ZRE_GRADE, 0, s->seg_id, 0);
}

static bool check_endpoints(validation *v, const zre_network *net, const zre_segment *seg)
{
    if (seg->start_node == seg->end_node) {
        emit(v, ZRE_SELF_LOOP, seg->start_node, seg->seg_id, 0);
        return false;
    }
    const zre_node *a = zre_find_node(net, seg->start_node);
    const zre_node *b = zre_find_node(net, seg->end_node);
    if (!a || !b) {
        emit(v, ZRE_UNKNOWN_NODE, a ? seg->end_node : seg->start_node, seg->seg_id, 0);
        return false;
    }
    check_geometry(v, seg, zre_derivatives(a->pos_xyz, b->pos_xyz, seg));
    return true;
}

static bool incident(const zre_segment *s, zre_id node)
{
    return s->start_node == node || s->end_node == node;
}

static zre_vec outward(const zre_segment *s, zre_id node)
{
    zre_vec v = s->start_node == node ? s->tan_start : zre_scale(s->tan_end, -1);
    double scale = fmax(fabs(v.x), fabs(v.z));
    if (!(scale > 0) || !isfinite(scale))
        return (zre_vec){0};
    double x = v.x / scale, z = v.z / scale;
    double length = hypot(x, z);
    return (zre_vec){x/length, 0, z/length};
}

static void check_pair(validation *v, const zre_segment *a, const zre_segment *b)
{
    if (!incident(b, a->start_node) && !incident(b, a->end_node))
        return;
    if (incident(b, a->start_node) && incident(b, a->end_node)) {
        emit(v, ZRE_DUPLICATE_SEGMENT, 0, a->seg_id, b->seg_id);
        return;
    }
    zre_id node = incident(b, a->start_node) ? a->start_node : a->end_node;
    /* Opposing tangents meet at 180 degrees. Compare against cos(30°). */
    if (zre_dot(outward(a, node), outward(b, node)) > 0.8660254037844386 + 0x1p-48)
        emit(v, ZRE_ACUTE_ANGLE, node, a->seg_id, b->seg_id);
}

bool zre_validate(const zre_network *net, zre_report *out,
                  zre_diagnostic *diagnostics, size_t capacity)
{
    if (!zre_ready(net) || !out || !diagnostics || capacity > SIZE_MAX / sizeof *diagnostics)
        return false;
    validation v = {.report = {.valid = true}, .diagnostics = diagnostics, .capacity = capacity};
    for (size_t i = 0; i < net->node_capacity; ++i) {
        const zre_node *node = &net->nodes[i];
        if (node->node_id && node->junction_kind >= ZRE_T_JUNCTION)
            ++v.report.junction_count;
    }
    for (size_t i = 0; i < net->segment_capacity; ++i) {
        const zre_segment *s = &net->segments[i];
        if (!s->seg_id || !check_endpoints(&v, net, s))
            continue;
        for (size_t j = i + 1; j < net->segment_capacity; ++j)
            if (net->segments[j].seg_id)
                check_pair(&v, s, &net->segments[j]);
    }
    v.report.digest = zre_digest(net);
    *out = v.report;
    return true;
}
