/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { CORNER_STEPS = 8, TURN_STEPS = 16 };

typedef struct {
    zrm_arm arm;
    zrm_point first, last;
    zs_vec inward;
    zrm_row row;
    double angle;
} mouth;

typedef struct { zs_vec a, b, c, d; } cubic;
typedef struct { zrm_point point[CORNER_STEPS + 1]; double handle; } corner;

static double cross_xz(zs_vec a, zs_vec b)
{
    return a.x * b.z - a.z * b.x;
}

static double dot_xz(zs_vec a, zs_vec b)
{
    return a.x * b.x + a.z * b.z;
}

static cubic curve(zs_vec a, zs_vec d, zs_vec inward_a, zs_vec inward_d, double handle)
{
    return (cubic){a, zrm_add(a, zrm_mul(inward_a, handle)),
                    zrm_add(d, zrm_mul(inward_d, handle)), d};
}

static zs_vec cubic_point(cubic c, double t)
{
    zs_vec a = zrm_mix(c.a, c.b, t);
    zs_vec b = zrm_mix(c.b, c.c, t);
    zs_vec d = zrm_mix(c.c, c.d, t);
    return zrm_mix(zrm_mix(a, b, t), zrm_mix(b, d, t), t);
}

static bool read_mouth(mouth *m, const zrm_segment_desc *s, zrm_arm arm, zs_vec center)
{
    const double epsilon = 1e-9;
    double u = arm.at_end ? (double)zs_spans(s->centerline) : 0;
    zs_sample sample = zs_eval(s->centerline, u);
    zs_frame frame = zs_start(sample.d1, (zs_vec){0, 1, 0});
    double roll = arm.at_end ? s->roll_end : s->roll_start;
    if (!sample.ok || !frame.ok || fabs(roll) > epsilon ||
        fabs(sample.p.y - center.y) > epsilon || fabs(frame.tangent.y) > epsilon)
        return false;

    zs_vec radial = zrm_sub(sample.p, center);
    zs_vec inward = zrm_mul(frame.tangent, arm.at_end ? 1 : -1);
    if (!(dot_xz(inward, radial) < 0))
        return false;

    zrm_row row = {sample.p, frame.binormal, frame.tangent, 0};
    zrm_point left = zrm_offset(row, zrm_left(s), 0);
    zrm_point right = zrm_offset(row, zrm_right(s), 0);
    *m = (mouth){arm, arm.at_end ? right : left, arm.at_end ? left : right,
                 inward, row, atan2(radial.z, radial.x)};
    return true;
}

static bool read_mouths(mouth mouths[4], const zrm_segment_desc *segments,
                        const zrm_intersection_desc *j)
{
    for (size_t i = 0; i < j->arm_count; ++i) {
        zrm_arm arm = j->arms[i];
        mouth m;
        if (!read_mouth(&m, &segments[arm.segment], arm, j->center))
            return false;
        size_t at = i;
        while (at > 0 && mouths[at - 1].angle > m.angle) {
            mouths[at] = mouths[at - 1];
            --at;
        }
        mouths[at] = m;
    }
    return true;
}

static bool make_corner(corner *out, mouth a, mouth b, zs_vec center, double fillet)
{
    double handle = fillet * zrm_length(zrm_sub(b.first.p, a.last.p));
    for (size_t attempt = 0; attempt < 9; ++attempt) {
        cubic c = curve(a.last.p, b.first.p, a.inward, b.inward, handle);
        out->point[0] = a.last;
        out->point[CORNER_STEPS] = b.first;
        for (size_t i = 1; i < CORNER_STEPS; ++i)
            out->point[i] = (zrm_point){cubic_point(c, (double)i / CORNER_STEPS), 0, 0};

        size_t i = 0;
        for (; i < CORNER_STEPS; ++i) {
            zs_vec current = zrm_sub(out->point[i].p, center);
            zs_vec next = zrm_sub(out->point[i + 1].p, center);
            if (!(cross_xz(current, next) > 0))
                break;
        }
        if (i == CORNER_STEPS) {
            out->handle = handle;
            return true;
        }
        handle *= 0.5;
    }
    return false;
}

static zrm_point next_point(const corner corners[4], size_t count, size_t i, size_t k)
{
    return k < CORNER_STEPS ? corners[i].point[k + 1] : corners[(i + 1) % count].point[0];
}

static zrm_point planar(zrm_point p)
{
    p.u = p.p.x;
    p.v = p.p.z;
    return p;
}

static bool make_deck(zrm_output *o, const corner corners[4], const zrm_intersection_desc *j)
{
    zrm_point center = {.p = j->center};
    for (size_t i = 0; i < j->arm_count; ++i)
        for (size_t k = 0; k <= CORNER_STEPS; ++k)
            if (!zrm_face(o, planar(center), planar(corners[i].point[k]),
                          planar(next_point(corners, j->arm_count, i, k)),
                          ZRM_ASPHALT, ZRM_GRADE, ZRM_NONE))
                return false;
    return true;
}

static void offset_corner(corner *out, const corner *road, const mouth *a, const mouth *b,
                          double offset_a, double offset_b, double height_a, double height_b)
{
    zrm_point start = zrm_offset(a->row, offset_a, height_a);
    zrm_point end = zrm_offset(b->row, offset_b, height_b);
    cubic c = curve(start.p, end.p, a->inward, b->inward, road->handle);
    out->point[0] = start;
    out->point[CORNER_STEPS] = end;
    for (size_t i = 1; i < CORNER_STEPS; ++i)
        out->point[i] = (zrm_point){cubic_point(c, (double)i / CORNER_STEPS), 0, 0};
}

static double turn(zrm_point a, zrm_point b, zrm_point c)
{
    return cross_xz(zrm_sub(b.p, a.p), zrm_sub(c.p, a.p));
}

static bool ribbon_face(zrm_output *o, zrm_point a, zrm_point b, zrm_point c,
                        zrm_surface_kind kind)
{
    if (zrm_length(zrm_sub(a.p, b.p)) == 0 || zrm_length(zrm_sub(b.p, c.p)) == 0 ||
        zrm_length(zrm_sub(c.p, a.p)) == 0)
        return true;
    return turn(a, b, c) > 0 && zrm_face(o, planar(a), planar(b), planar(c), kind, ZRM_GRADE, ZRM_NONE);
}

static bool make_ribbon(zrm_output *o, const corner *inner, const corner *outer,
                        zrm_surface_kind kind)
{
    for (size_t i = 0; i < CORNER_STEPS; ++i) {
        zrm_point a = inner->point[i + 1], b = inner->point[i];
        zrm_point c = outer->point[i], d = outer->point[i + 1];
        if (!ribbon_face(o, a, b, c, kind) || !ribbon_face(o, a, c, d, kind))
            return false;
        if (kind == ZRM_SIDEWALK && !zrm_nav_quad(o, a, b, c, d))
            return false;
    }
    return true;
}

/* One positive winding makes the projected fan disjoint. All vertices must
 * stay inside the mouth planes so the fan cannot cover an approach. */
static bool valid_perimeter(const corner corners[4], const mouth mouths[4],
                            const zrm_intersection_desc *j)
{
    double winding = 0;
    for (size_t i = 0; i < j->arm_count; ++i) {
        for (size_t k = 0; k <= CORNER_STEPS; ++k) {
            zs_vec p = corners[i].point[k].p;
            zs_vec next = next_point(corners, j->arm_count, i, k).p;
            zs_vec a = zrm_sub(p, j->center), b = zrm_sub(next, j->center);
            double cross = cross_xz(a, b);
            if (!(cross > 0))
                return false;
            for (size_t m = 0; m < j->arm_count; ++m)
                if (dot_xz(zrm_sub(p, mouths[m].row.p), mouths[m].inward) < -1e-9)
                    return false;
            winding += atan2(cross, dot_xz(a, b));
        }
    }
    return fabs(winding - 2 * acos(-1)) < 1e-9;
}

static bool make_footways(zrm_output *o, const zrm_segment_desc *segments, const mouth mouths[4],
                          const corner roads[4], const zrm_intersection_desc *j)
{
    corner perimeter[4];
    for (size_t i = 0; i < j->arm_count; ++i) {
        const mouth *a = &mouths[i], *b = &mouths[(i + 1) % j->arm_count];
        const zrm_segment_desc *sa = &segments[a->arm.segment], *sb = &segments[b->arm.segment];
        perimeter[i] = roads[i];
        if (sa->sidewalk_width == 0 || sb->sidewalk_width == 0)
            continue;
        double ha = j->crosswalk_width > 0 ? 0 : sa->curb_height;
        double hb = j->crosswalk_width > 0 ? 0 : sb->curb_height;
        double sign_a = a->arm.at_end ? -1 : 1;
        double sign_b = b->arm.at_end ? 1 : -1;
        double inner_a = a->last.v + sign_a * sa->curb_width;
        double inner_b = b->first.v + sign_b * sb->curb_width;
        corner curb;
        offset_corner(&curb, &roads[i], a, b, inner_a, inner_b, ha, hb);
        offset_corner(&perimeter[i], &roads[i], a, b, inner_a + sign_a * sa->sidewalk_width,
                      inner_b + sign_b * sb->sidewalk_width, ha, hb);
        if ((sa->curb_width > 0 || sb->curb_width > 0) && !make_ribbon(o, &roads[i], &curb, ZRM_CURB))
            return false;
        if (!make_ribbon(o, &curb, &perimeter[i], ZRM_SIDEWALK))
            return false;
    }
    return valid_perimeter(perimeter, mouths, j);
}

static bool inside_fan(const corner corners[4], const zrm_intersection_desc *j, zs_vec p)
{
    zs_vec r = zrm_sub(p, j->center);
    for (size_t i = 0; i < j->arm_count; ++i) {
        const corner *c = &corners[i];
        for (size_t k = 0; k <= CORNER_STEPS; ++k) {
            zs_vec a = zrm_sub(c->point[k].p, j->center);
            zs_vec b = zrm_sub(next_point(corners, j->arm_count, i, k).p, j->center);
            if (cross_xz(a, r) >= 0 && cross_xz(r, b) >= 0 &&
                cross_xz(zrm_sub(b, a), zrm_sub(r, a)) >= 0)
                return true;
        }
    }
    return false;
}

static bool turn_points(zrm_waypoint points[TURN_STEPS + 1], cubic c,
                        const corner corners[4], const zrm_intersection_desc *j)
{
    points[0].position = c.a;
    points[TURN_STEPS].position = c.d;
    for (size_t i = 1; i < TURN_STEPS; ++i) {
        zs_vec p = cubic_point(c, (double)i / TURN_STEPS);
        if (!inside_fan(corners, j, p))
            return false;
        points[i].position = p;
    }
    return true;
}

static bool connect(zrm_output *o, size_t in, size_t out, const mouth *a, const mouth *b,
                    const corner corners[4], const zrm_intersection_desc *j)
{
    zrm_lane inbound = o->lanes[in], outbound = o->lanes[out];
    zs_vec p = o->waypoints[inbound.first + inbound.count - 1].position;
    zs_vec q = o->waypoints[outbound.first].position;
    double handle = zrm_length(zrm_sub(q, p)) / 3;
    cubic c = curve(p, q, a->inward, b->inward, handle);
    size_t id = o->lane_count;
    zrm_lane lane = {.from = j->node, .to = j->node, .segment = ZRM_NONE,
                     .inbound_lane = (uint32_t)in, .outbound_lane = (uint32_t)out,
                     .count = TURN_STEPS + 1,
                     .speed_m_s = fmin(inbound.speed_m_s, outbound.speed_m_s)};
    if (!zrm_polyline(o, lane))
        return false;
    return turn_points(&o->waypoints[o->lanes[id].first], c, corners, j) &&
           zrm_finish_lane(o, id);
}

static bool connect_mouths(zrm_output *o, const zrm_segment_desc *segments,
                           const mouth *a, const mouth *b, const corner corners[4],
                           const zrm_intersection_desc *j)
{
    size_t first_in = o->work[a->arm.segment].first_lane;
    size_t first_out = o->work[b->arm.segment].first_lane;
    size_t end_in = first_in + segments[a->arm.segment].edge.lanes;
    size_t end_out = first_out + segments[b->arm.segment].edge.lanes;
    for (size_t in = first_in; in < end_in; ++in) {
        if (o->lanes[in].to != j->node)
            continue;
        for (size_t out = first_out; out < end_out; ++out)
            if (o->lanes[out].from == j->node && !connect(o, in, out, a, b, corners, j))
                return false;
    }
    return true;
}

bool zrm_junction(zrm_output *o, const zrm_segment_desc *segments,
                  const zrm_intersection_desc *j)
{
    mouth mouths[4];
    corner corners[4];
    size_t first = o->triangle_count;
    if (!read_mouths(mouths, segments, j))
        return false;
    for (size_t i = 0; i < j->arm_count; ++i) {
        mouth next = mouths[(i + 1) % j->arm_count];
        if (!make_corner(&corners[i], mouths[i], next, j->center, j->fillet))
            return false;
    }
    if (!valid_perimeter(corners, mouths, j) || !make_deck(o, corners, j) ||
        !make_footways(o, segments, mouths, corners, j))
        return false;
    for (size_t a = 0; a < j->arm_count; ++a)
        for (size_t b = 0; b < j->arm_count; ++b)
            if (a != b && !connect_mouths(o, segments, &mouths[a], &mouths[b], corners, j))
                return false;
    return zrm_bound_range(o, first);
}
