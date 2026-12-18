/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "climb_internal.h"

climb_vec climb_rung(const struct zclimb_ladder *ladder, double index)
{
    double metres = index * ladder->rung_spacing;
    return (climb_vec){
        ladder->first_rung.x + ladder->axis.x * metres,
        ladder->first_rung.y + ladder->axis.y * metres,
        ladder->first_rung.z + ladder->axis.z * metres
    };
}

static bool rungs_distinct(const struct zclimb_ladder *l)
{
    climb_vec end = climb_rung(l, l->rung_count - 1);
    double first_ulp = (double)nextafterf(l->first_rung.y, INFINITY) - l->first_rung.y;
    double last_ulp = (double)nextafterf(end.y, INFINITY) - end.y;
    return climb_vector_valid(end) && (double)l->rung_spacing * l->axis.y > fmax(first_ulp, last_ulp);
}

bool climb_ladder_valid(const struct zclimb_ladder *l)
{
    if (!climb_vector_valid(l->first_rung) || !climb_vector_valid(l->axis)
        || !climb_vector_valid(l->normal)) return false;
    if (!(l->rung_spacing > 0 && l->rung_spacing <= 1.f && l->width > 0 && l->width <= 5.f))
        return false;
    if (l->rung_count < 2 || l->rung_count > 65535) return false;
    if (l->axis.y < .5f || l->normal.y != 0) return false;
    return fabs(climb_dot(l->axis, l->axis) - 1) <= 1e-5
        && fabs(climb_dot(l->normal, l->normal) - 1) <= 1e-5
        && fabs(climb_dot(l->axis, climb_right(l->normal))) <= 1e-5
        && rungs_distinct(l);
}

bool climb_ledge_valid(const struct zclimb_ledge *l)
{
    if (!climb_vector_valid(l->first) || !climb_vector_valid(l->last)) return false;
    if (l->normal.y != 0 || fabsf(l->normal.x) + fabsf(l->normal.z) != 1.f
        || l->normal.x * l->normal.z != 0) return false;
    climb_vec edge = climb_sub(l->last, l->first);
    return edge.y == 0 && climb_dot(edge, l->normal) == 0 && climb_dot(edge, edge) > 0;
}

static bool on_rim(const struct zcol_aabb *b, climb_vec p, climb_vec n)
{
    if (b->max.y != p.y) return false;
    if (n.x < 0) return p.x == b->min.x && p.z >= b->min.z && p.z <= b->max.z;
    if (n.x > 0) return p.x == b->max.x && p.z >= b->min.z && p.z <= b->max.z;
    if (n.z < 0) return p.z == b->min.z && p.x >= b->min.x && p.x <= b->max.x;
    return p.z == b->max.z && p.x >= b->min.x && p.x <= b->max.x;
}

const struct zcol_aabb *climb_ledge_face(const struct zclimb_world *w, const struct zclimb_ledge *l)
{
    for (size_t i = 0; i < w->box_count; ++i) {
        const struct zcol_aabb *b = &w->boxes[i];
        if (on_rim(b, l->first, l->normal) && on_rim(b, l->last, l->normal)) return b;
    }
    return NULL;
}

double climb_ledge_margin(const struct zclimb_state *s)
{
    return fmax(.15, s->radius);
}

double climb_shimmy_stages(double span, double margin)
{
    return ceil(span / (.9 * margin));
}

climb_vec climb_hang(const struct zclimb_state *s, double along)
{
    climb_vec rim = climb_lerp(s->ledge.first, s->ledge.last, along);
    climb_vec bottom = climb_add(rim, climb_scale(s->normal, s->radius + .025));
    bottom.y -= .83f * s->height;
    return bottom;
}

static bool reachable(climb_vec from, climb_vec to, climb_vec forward, climb_vec normal)
{
    climb_vec gap = climb_sub(to, from);
    return climb_dot(forward, normal) < -.45 && climb_dot(gap, gap) <= 1.2 * 1.2
        && climb_dot(gap, normal) <= .05;
}

static bool ladder_plan(const struct zclimb_world *w, struct zclimb_state *s, climb_vec forward)
{
    double best = INFINITY;
    for (size_t i = 0; i < w->ladder_count; ++i) {
        struct zclimb_ladder l = w->ladders[i];
        climb_vec stand_off = climb_scale(l.normal, s->radius + .025);
        climb_vec start = climb_add(l.first_rung, stand_off);
        start.y -= .25f;
        climb_vec top = climb_add(climb_rung(&l, l.rung_count - 1), stand_off);
        top.y -= .25f;
        if (top.y <= start.y) continue;
        if (!reachable(s->bottom, start, forward, l.normal)) continue;
        if (!climb_clear(w, s, s->bottom, start)) continue;
        climb_vec gap = climb_sub(start, s->bottom);
        double distance = climb_dot(gap, gap);
        if (distance >= best) continue;
        best = distance;
        s->ladder = l;
        s->normal = l.normal;
        s->path[0] = s->path[1] = start;
        s->path[2] = top;
    }
    return isfinite(best);
}

static bool ledge_candidate(const struct zclimb_world *w, struct zclimb_state *s,
    climb_vec forward)
{
    climb_vec edge = climb_sub(s->ledge.last, s->ledge.first);
    double length2 = climb_dot(edge, edge);
    double margin = climb_ledge_margin(s) / sqrt(length2);
    if (margin >= .5 || !climb_ledge_face(w, &s->ledge)) return false;
    double projected = climb_dot(climb_sub(s->bottom, s->ledge.first), edge) / length2;
    s->progress = fmax(margin, fmin(1 - margin, projected));
    s->path[0] = s->path[1] = climb_hang(s, s->progress);
    return reachable(s->bottom, s->path[0], forward, s->normal)
        && climb_clear(w, s, s->bottom, s->path[0]);
}

static bool ledge_plan(const struct zclimb_world *w, struct zclimb_state *s, climb_vec forward)
{
    double best = INFINITY;
    for (size_t i = 0; i < w->ledge_count; ++i) {
        struct zclimb_state candidate = *s;
        candidate.ledge = w->ledges[i];
        candidate.normal = candidate.ledge.normal;
        if (!ledge_candidate(w, &candidate, forward)) continue;
        climb_vec gap = climb_sub(candidate.path[0], s->bottom);
        double distance = climb_dot(gap, gap);
        if (distance >= best) continue;
        best = distance;
        *s = candidate;
    }
    return isfinite(best);
}

bool climb_attach_plan(const struct zclimb_world *w, struct zclimb_state *s, climb_vec forward)
{
    bool found = s->mode == ZCLIMB_LADDER ? ladder_plan(w, s, forward) : ledge_plan(w, s, forward);
    if (found) s->tangent = climb_right(s->normal);
    return found;
}

bool climb_ladder_exit(const struct zclimb_world *w, struct zclimb_state *s)
{
    climb_vec top = climb_rung(&s->ladder, s->ladder.rung_count - 1);
    climb_vec land = climb_sub(top, climb_scale(s->normal, 2 * s->radius + .35));
    if (!climb_support(w, s->radius, &land, top.y + .65f, s->bottom.y)) return false;
    s->path[3] = s->bottom;
    s->path[3].y = land.y;
    s->path[4] = land;
    return climb_path_clear(w, s, &s->path[3], 2);
}
