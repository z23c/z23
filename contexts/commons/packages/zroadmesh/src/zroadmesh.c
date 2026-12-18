/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void clear(zrm_output *o)
{
    o->vertex_count = o->triangle_count = o->bounds_count = 0;
    o->lane_count = o->waypoint_count = o->nav_count = 0;
    o->span_count = o->portal_count = 0;
}

static bool buffers_ok(const zrm_output *o, size_t count)
{
    if (!o->vertices || !o->triangles || !o->bounds || !o->lanes || !o->waypoints)
        return false;
    if (!o->arc || !o->work || !o->spans || o->work_cap < count)
        return false;
    return o->vertex_cap <= UINT32_MAX && o->lane_cap <= UINT32_MAX &&
           (o->nav_cap == 0 || o->nav) && (o->portal_cap == 0 || o->portals);
}

static bool segment_ok(const zrm_segment_desc *s)
{
    const double positive[] = {s->lane_width, s->station_step, s->clearance, s->tunnel_height};
    const double optional[] = {s->shoulder_width, s->curb_width, s->curb_height,
                               s->sidewalk_width, s->skirt_width, s->terrain_follow};
    for (size_t i = 0; i < sizeof positive / sizeof *positive; ++i)
        if (!(positive[i] > 0) || !isfinite(positive[i]))
            return false;
    for (size_t i = 0; i < sizeof optional / sizeof *optional; ++i)
        if (!(optional[i] >= 0) || !isfinite(optional[i]))
            return false;
    return s->terrain_follow <= 1 && fabs(s->roll_start) < 1.5 && fabs(s->roll_end) < 1.5 &&
           (s->curb_width > 0 || s->curb_height == 0) && !s->centerline.closed;
}

static bool lanes_ok(const zrm_segment_desc *s)
{
    if (s->edge.from == s->edge.to || s->edge.lanes == 0 || s->edge.bidirectional > 1 || s->edge.speed_m_s == 0 ||
        s->edge.speed_m_s > ZTRF_MAX_SPEED || s->forward_lanes > s->edge.lanes)
        return false;
    if (s->edge.bidirectional)
        return s->forward_lanes > 0 && s->forward_lanes < s->edge.lanes;
    return s->forward_lanes == s->edge.lanes;
}

static bool bind_arm(zrm_output *o, const zrm_segment_desc *segments, size_t count,
                     const zrm_intersection_desc *j, zrm_arm arm)
{
    if (arm.segment >= count)
        return false;
    const zrm_segment_desc *s = &segments[arm.segment];
    zrm_segment_work *w = &o->work[arm.segment];
    bool *used = arm.at_end ? &w->end_used : &w->start_used;
    double *cross = arm.at_end ? &w->end_crossing : &w->start_crossing;
    uint32_t node = arm.at_end ? s->edge.to : s->edge.from;
    if (*used || node != j->node)
        return false;
    *used = true;
    *cross = s->sidewalk_width > 0 ? j->crosswalk_width : 0;
    return true;
}

static bool prepare(zrm_output *o, const zrm_segment_desc *segments, size_t count,
                    const zrm_intersection_desc *junctions, size_t junction_count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!segment_ok(&segments[i]) || !lanes_ok(&segments[i]))
            return false;
        o->work[i] = (zrm_segment_work){0};
    }
    for (size_t i = 0; i < junction_count; ++i) {
        const zrm_intersection_desc *j = &junctions[i];
        if (j->arm_count < 3 || j->arm_count > 4 || !zrm_finite(j->center) ||
            !(j->fillet > 0 && j->fillet <= 1.0 / 3) ||
            !(j->crosswalk_width >= 0) || !isfinite(j->crosswalk_width))
            return false;
        for (size_t k = 0; k < j->arm_count; ++k)
            if (!bind_arm(o, segments, count, j, j->arms[k]))
                return false;
    }
    return true;
}

bool zrm_polyline(zrm_output *o, zrm_lane lane)
{
    if (o->lane_count == o->lane_cap || lane.count > o->waypoint_cap - o->waypoint_count)
        return false;
    lane.first = o->waypoint_count;
    o->waypoint_count += lane.count;
    o->lanes[o->lane_count++] = lane;
    return true;
}

bool zrm_finish_lane(zrm_output *o, size_t id)
{
    zrm_lane *lane = &o->lanes[id];
    zrm_waypoint *p = &o->waypoints[lane->first];
    p->distance = 0;
    for (size_t i = 1; i < lane->count; ++i) {
        double length = zrm_length(zrm_sub(p[i].position, p[i - 1].position));
        if (!(length > 0) || !isfinite(length))
            return false;
        p[i].distance = p[i - 1].distance + length;
    }
    lane->length = p[lane->count - 1].distance;
    return isfinite(lane->length);
}

bool zrm_traffic_params(const zrm_lane *lane, struct ztrf_idm_params *params)
{
    if (!lane || !params || !(lane->speed_m_s > 0) || !(lane->speed_m_s <= ZTRF_MAX_SPEED))
        return false;
    params->v0 = lane->speed_m_s;
    return true;
}

static bool generate(zrm_output *o, const zrm_segment_desc *segments, size_t count,
                     const zrm_intersection_desc *junctions, size_t junction_count,
                     const ztr_grid *terrain)
{
    if (!prepare(o, segments, count, junctions, junction_count))
        return false;
    for (size_t i = 0; i < count; ++i) {
        zrm_segment_work *w = &o->work[i];
        w->first_lane = o->lane_count;
        if (!zrm_sweep(o, &segments[i], (uint32_t)i,
                       (zrm_crossings){w->start_crossing, w->end_crossing}, terrain))
            return false;
    }
    for (size_t i = 0; i < junction_count; ++i)
        if (!zrm_junction(o, segments, &junctions[i]))
            return false;
    return zrm_build_bounds(o);
}

bool zrm_generate_road(const zrm_segment_desc *segments, size_t count,
                       const zrm_intersection_desc *junctions, size_t junction_count,
                       const ztr_grid *terrain, zrm_output *o)
{
    if (!o)
        return false;
    clear(o);
    if (!segments || count == 0 || count > UINT32_MAX || (junction_count && !junctions))
        return false;
    if (!buffers_ok(o, count) || (terrain && !ztr_valid(*terrain)))
        return false;
    if (generate(o, segments, count, junctions, junction_count, terrain))
        return true;
    clear(o);
    return false;
}
