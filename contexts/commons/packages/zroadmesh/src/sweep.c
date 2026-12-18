/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "sweep.h"

static bool lanes(const zrm_sweep_state *s)
{
    const struct zcity_road_edge *e = &s->desc->edge;
    for (uint32_t i = 0; i < e->lanes; ++i) {
        bool forward = i >= e->lanes - s->desc->forward_lanes;
        zrm_lane lane = {.from = forward ? e->from : e->to, .to = forward ? e->to : e->from,
                         .segment = s->segment, .inbound_lane = ZRM_NONE,
                         .outbound_lane = ZRM_NONE, .count = 2 * s->count + 1, .speed_m_s = e->speed_m_s};
        if (!zrm_polyline(s->out, lane))
            return false;
    }
    return true;
}

static void lane_points(const zrm_sweep_state *s, zrm_row row, size_t j)
{
    const zrm_segment_desc *d = s->desc;
    for (uint32_t i = 0; i < d->edge.lanes; ++i) {
        const zrm_lane *lane = &s->out->lanes[s->first_lane + i];
        double t = ((double)i + 0.5 - (d->edge.lanes - d->forward_lanes)) * d->lane_width;
        size_t k = i < d->edge.lanes - d->forward_lanes ? s->count - j : j;
        s->out->waypoints[lane->first + 2 * k].position = zrm_offset(row, t, 0).p;
    }
}

static bool frame_at(const zrm_sweep_state *s, double station, zrm_row *row)
{
    double u = zs_inverse(s->table, station);
    zs_sample point = zs_eval(s->table.curve, u);
    if (!point.ok)
        return false;
    zs_frame f = zs_start(point.d1, (zs_vec){0, 1, 0});
    if (!f.ok)
        return false;
    const zrm_segment_desc *d = s->desc;
    *row = (zrm_row){point.p, f.binormal, f.tangent, station};
    /* Junction mouths use the unrolled spline frame at the shared endpoint. */
    if ((s->at_start && station == 0) || (s->at_end && station == s->length))
        return true;
    double roll = d->roll_start + (d->roll_end - d->roll_start) * zrm_smooth(station / s->length);
    row->lateral = zrm_add(zrm_mul(f.binormal, cos(roll)), zrm_mul(f.normal, sin(roll)));
    return true;
}

static bool terrain_height(const zrm_sweep_state *s, zs_vec p, double *height)
{
    *height = p.y;
    return !s->terrain || ztr_height(*s->terrain, p.x, p.z, height);
}

static bool road_row(const zrm_sweep_state *s, double station, zrm_row *row)
{
    double ground;
    if (!frame_at(s, station, row) || !terrain_height(s, row->p, &ground))
        return false;
    double delta = ground - row->p.y;
    double t = 1 - zrm_smooth(fabs(delta) / s->desc->clearance);
    if (s->at_start)
        t *= zrm_smooth(station / s->desc->station_step);
    if (s->at_end)
        t *= zrm_smooth((s->length - station) / s->desc->station_step);
    row->p.y += delta * (t * s->desc->terrain_follow);
    return zrm_finite(row->p);
}

static double station_at(const zrm_sweep_state *s, size_t i)
{
    if (i == 0)
        return 0;
    if (i == s->count)
        return s->length;
    if (s->cross.end > 0 && i == s->count - 1)
        return s->length - s->cross.end;
    size_t k = i - (s->cross.start > 0);
    double w = s->length - s->cross.start - s->cross.end;
    return s->cross.start + w * ((double)k / (double)s->inner_count);
}

static double curb_at(const zrm_sweep_state *s, double station)
{
    if (s->cross.start > 0 && station <= s->cross.start)
        return 0;
    if (s->cross.end > 0 && station >= s->length - s->cross.end)
        return 0;
    return s->desc->curb_height;
}

static bool span(const zrm_sweep_state *s, zrm_band *b)
{
    zrm_row mid;
    double ground;
    if (!frame_at(s, b->a.s + (b->b.s - b->a.s) / 2, &mid) ||
        !terrain_height(s, mid.p, &ground))
        return false;
    double clearance = s->desc->clearance;
    b->structure = ZRM_GRADE;
    if (mid.p.y - ground > clearance)
        b->structure = ZRM_BRIDGE;
    if (ground - mid.p.y > clearance)
        b->structure = ZRM_TUNNEL;
    zs_vec deck = zrm_mix(b->a.p, b->b.p, 0.5);
    zs_vec foundation = deck;
    if (b->structure == ZRM_BRIDGE && !terrain_height(s, deck, &foundation.y))
        return false;
    if (b->structure == ZRM_BRIDGE && !(foundation.y < deck.y))
        return false;
    if (s->out->span_count == s->out->span_cap)
        return false;
    s->out->spans[s->out->span_count++] =
        (zrm_span){s->segment, b->a.s, b->b.s, b->structure, deck, foundation};
    return true;
}

static bool portal(const zrm_sweep_state *s, zrm_row row, double direction)
{
    zrm_output *o = s->out;
    if (o->portal_count == o->portal_cap)
        return false;
    const zrm_segment_desc *d = s->desc;
    double left = zrm_left(d) - d->curb_width - d->sidewalk_width;
    double right = zrm_right(d) + d->curb_width + d->sidewalk_width;
    double curb = curb_at(s, row.s);
    double height = d->tunnel_height - curb;
    o->portals[o->portal_count++] = (zrm_portal){
        s->segment, row.s, right - left, height,
        zrm_offset(row, (left + right) / 2, curb + 0.5 * height).p,
        zrm_mul(row.tangent, direction), row.lateral
    };
    return true;
}

static bool sweep_band(const zrm_sweep_state *s, zrm_row a, zrm_row b, size_t i, bool *inside)
{
    zrm_band band = {.a = a, .b = b, .curb_a = curb_at(s, a.s), .curb_b = curb_at(s, b.s), .row_index = i};
    band.crossing = (i == 1 && s->cross.start > 0) || (i == s->count && s->cross.end > 0);
    size_t first = s->out->triangle_count;
    if (!span(s, &band) || !zrm_cross_section(s, &band) || !zrm_structure_faces(s, &band) ||
        !zrm_bound_range(s->out, first))
        return false;
    bool tunnel = band.structure == ZRM_TUNNEL;
    if (tunnel != *inside && !portal(s, a, tunnel ? -1 : 1))
        return false;
    *inside = tunnel;
    return true;
}

static bool sweep_rows(const zrm_sweep_state *s)
{
    zrm_row a;
    bool inside = false;
    if (!road_row(s, 0, &a))
        return false;
    lane_points(s, a, 0);
    for (size_t i = 1; i <= s->count; ++i) {
        zrm_row b;
        if (!road_row(s, station_at(s, i), &b) || !sweep_band(s, a, b, i, &inside))
            return false;
        lane_points(s, b, i);
        a = b;
    }
    return !inside || portal(s, a, 1);
}

bool zrm_sweep(zrm_output *o, const zrm_segment_desc *d, uint32_t id,
               zrm_crossings cross, const ztr_grid *terrain)
{
    zs_table table = zs_build(d->centerline, o->arc, o->arc_cap, 1e-8);
    if (!table.count)
        return false;
    double length = table.nodes[table.count - 1].s;
    double inner = length - cross.start - cross.end;
    double n = ceil(inner / d->station_step);
    if (!(inner > 0) || !(n >= 1 && n <= UINT32_MAX - 3) || !(d->tunnel_height > d->curb_height))
        return false;
    size_t count = (size_t)n + (cross.start > 0) + (cross.end > 0);
    if (count > (SIZE_MAX - 1) / 2 || count > o->span_cap - o->span_count)
        return false;
    zrm_segment_work w = o->work[id];
    zrm_sweep_state s = {o, d, terrain, table, cross, length, id, w.first_lane,
                         (size_t)n, count, w.start_used, w.end_used};
    if (!lanes(&s) || !sweep_rows(&s))
        return false;
    for (size_t i = w.first_lane; i < o->lane_count; ++i)
        if (!zrm_finish_lane(o, i))
            return false;
    return true;
}
