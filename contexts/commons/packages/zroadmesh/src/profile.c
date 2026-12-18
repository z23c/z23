/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "sweep.h"

static bool strip(const zrm_sweep_state *s, const zrm_band *b, double lo, double hi,
                  bool raised, zrm_surface_kind kind, uint32_t lane)
{
    double a = raised ? b->curb_a : 0, c = raised ? b->curb_b : 0;
    zrm_point p = zrm_offset(b->a, lo, a), q = zrm_offset(b->a, hi, a);
    zrm_point r = zrm_offset(b->b, hi, c), t = zrm_offset(b->b, lo, c);
    return zrm_quad(s->out, p, q, r, t, kind, b->structure, lane) &&
           (kind != ZRM_SIDEWALK || zrm_nav_quad(s->out, p, q, r, t));
}

static zrm_surface_kind pavement(const zrm_band *b)
{
    if (b->crossing)
        return ZRM_CROSSWALK;
    return b->structure == ZRM_BRIDGE ? ZRM_BRIDGE_DECK : ZRM_ASPHALT;
}

static double wedge(zs_vec a, zs_vec b)
{
    return a.x * b.z - a.z * b.x;
}

static bool lane_diagonal(const zrm_sweep_state *s, const zrm_band *b, uint32_t lane,
                          double lo, double hi, double middle, bool forward)
{
    zs_vec start = zrm_offset(b->a, lo, 0).p, end = zrm_offset(b->b, hi, 0).p;
    zs_vec a = zrm_offset(b->a, middle, 0).p, c = zrm_offset(b->b, middle, 0).p;
    zs_vec axis = zrm_sub(c, a);
    double t = wedge(zrm_sub(a, start), axis) / wedge(zrm_sub(end, start), axis);
    if (!(t > 0 && t < 1))
        return false;
    size_t row = forward ? b->row_index - 1 : s->count - b->row_index;
    size_t first = s->out->lanes[lane].first;
    s->out->waypoints[first + 2 * row + 1].position = zrm_mix(start, end, t);
    return true;
}

static bool paved_lanes(const zrm_sweep_state *s, const zrm_band *b)
{
    const zrm_segment_desc *d = s->desc;
    double reverse = d->edge.lanes - d->forward_lanes;
    zrm_surface_kind kind = pavement(b);
    for (uint32_t i = 0; i < d->edge.lanes; ++i) {
        double lo = ((double)i - reverse) * d->lane_width;
        double hi = ((double)i + 1 - reverse) * d->lane_width;
        double middle = ((double)i + 0.5 - reverse) * d->lane_width;
        uint32_t lane = (uint32_t)(s->first_lane + i);
        double mark = i + 1 < d->edge.lanes && !b->crossing ? fmin(0.10, d->lane_width / 10) : 0;
        if (!strip(s, b, lo, hi - mark, false, kind, lane) ||
            !lane_diagonal(s, b, lane, lo, hi - mark, middle, i >= reverse))
            return false;
        if (mark > 0 && !strip(s, b, hi - mark, hi, false, ZRM_LANE_MARKING, lane))
            return false;
    }
    return true;
}

static bool verge(const zrm_sweep_state *s, const zrm_band *b, double edge, double side)
{
    const zrm_segment_desc *d = s->desc;
    if (d->shoulder_width > 0 &&
        !strip(s, b, edge - side * d->shoulder_width, edge, false, pavement(b), ZRM_NONE))
        return false;
    double inner = edge + side * d->curb_width;
    if (d->curb_width > 0) {
        zrm_surface_kind kind = b->crossing ? ZRM_CROSSWALK : ZRM_CURB;
        if (!zrm_quad(s->out, zrm_offset(b->a, edge, 0), zrm_offset(b->a, inner, b->curb_a),
                      zrm_offset(b->b, inner, b->curb_b), zrm_offset(b->b, edge, 0),
                      kind, b->structure, ZRM_NONE))
            return false;
    }
    return d->sidewalk_width == 0 ||
           strip(s, b, inner, inner + side * d->sidewalk_width, true, ZRM_SIDEWALK, ZRM_NONE);
}

bool zrm_cross_section(const zrm_sweep_state *s, const zrm_band *b)
{
    double left = zrm_left(s->desc), right = zrm_right(s->desc);
    if (!paved_lanes(s, b) || !verge(s, b, left, -1) || !verge(s, b, right, 1))
        return false;
    if (!b->crossing)
        return true;
    double curb = s->desc->curb_width;
    return zrm_nav_quad(s->out, zrm_offset(b->a, left - curb, b->curb_a),
                        zrm_offset(b->a, right + curb, b->curb_a),
                        zrm_offset(b->b, right + curb, b->curb_b),
                        zrm_offset(b->b, left - curb, b->curb_b));
}

static bool skirt(const zrm_sweep_state *s, const zrm_band *b, double edge, double side)
{
    const zrm_segment_desc *d = s->desc;
    zrm_point a = zrm_offset(b->a, edge, b->curb_a), c = zrm_offset(b->b, edge, b->curb_b);
    double far = edge + side * d->skirt_width;
    zrm_point end_a = zrm_offset(b->a, far, 0), end_b = zrm_offset(b->b, far, 0);
    if (!ztr_height(*s->terrain, end_a.p.x, end_a.p.z, &end_a.p.y) ||
        !ztr_height(*s->terrain, end_b.p.x, end_b.p.z, &end_b.p.y))
        return false;
    zrm_point prev_a = a, prev_b = c;
    for (int i = 1; i <= 4; ++i) {
        double t = i / 4.0, h = zrm_smooth(t);
        zrm_point next_a = {zrm_mix(a.p, end_a.p, t), a.u, edge + (far - edge) * t};
        zrm_point next_b = {zrm_mix(c.p, end_b.p, t), c.u, next_a.v};
        next_a.p.y = a.p.y + (end_a.p.y - a.p.y) * h;
        next_b.p.y = c.p.y + (end_b.p.y - c.p.y) * h;
        bool ok = side > 0
                  ? zrm_quad(s->out, prev_a, next_a, next_b, prev_b, ZRM_EMBANKMENT, ZRM_GRADE, ZRM_NONE)
                  : zrm_quad(s->out, prev_b, next_b, next_a, prev_a, ZRM_EMBANKMENT, ZRM_GRADE, ZRM_NONE);
        if (!ok)
            return false;
        prev_a = next_a;
        prev_b = next_b;
    }
    return true;
}

static zrm_point wall_point(zrm_row row, double edge, double height)
{
    zrm_point p = zrm_offset(row, edge, height);
    p.v = height;
    return p;
}

static bool liner(const zrm_sweep_state *s, const zrm_band *b, double left, double right)
{
    double roof = s->desc->tunnel_height;
    zrm_point a = zrm_offset(b->a, left, roof), c = zrm_offset(b->b, left, roof);
    zrm_point d = zrm_offset(b->a, right, roof), e = zrm_offset(b->b, right, roof);
    return zrm_quad(s->out, c, e, d, a, ZRM_TUNNEL_LINER, ZRM_TUNNEL, ZRM_NONE) &&
           zrm_quad(s->out, wall_point(b->b, left, roof), wall_point(b->a, left, roof),
                    wall_point(b->a, left, b->curb_a), wall_point(b->b, left, b->curb_b),
                    ZRM_TUNNEL_LINER, ZRM_TUNNEL, ZRM_NONE) &&
           zrm_quad(s->out, wall_point(b->a, right, roof), wall_point(b->b, right, roof),
                    wall_point(b->b, right, b->curb_b), wall_point(b->a, right, b->curb_a),
                    ZRM_TUNNEL_LINER, ZRM_TUNNEL, ZRM_NONE);
}

bool zrm_structure_faces(const zrm_sweep_state *s, const zrm_band *b)
{
    double extra = s->desc->curb_width + s->desc->sidewalk_width;
    double left = zrm_left(s->desc) - extra, right = zrm_right(s->desc) + extra;
    if (b->structure == ZRM_TUNNEL)
        return liner(s, b, left, right);
    if (b->structure == ZRM_GRADE && s->terrain && s->desc->skirt_width > 0)
        return skirt(s, b, left, -1) && skirt(s, b, right, 1);
    return true;
}
