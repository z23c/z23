/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "climb_internal.h"

bool climb_vector_valid(climb_vec p)
{
    return fabsf(p.x) <= 1e6f && fabsf(p.y) <= 1e6f && fabsf(p.z) <= 1e6f;
}

static bool box_valid(const struct zcol_aabb *b)
{
    return climb_vector_valid(b->min) && climb_vector_valid(b->max)
        && b->min.x < b->max.x && b->min.y < b->max.y && b->min.z < b->max.z;
}

bool climb_world_valid(const struct zclimb_world *w)
{
    if (!w) return false;
    if ((w->box_count && !w->boxes) || (w->ladder_count && !w->ladders)
        || (w->ledge_count && !w->ledges)) return false;
    for (size_t i = 0; i < w->box_count; ++i)
        if (!box_valid(&w->boxes[i])) return false;
    for (size_t i = 0; i < w->ladder_count; ++i)
        if (!climb_ladder_valid(&w->ladders[i])) return false;
    for (size_t i = 0; i < w->ledge_count; ++i)
        if (!climb_ledge_valid(&w->ledges[i])) return false;
    return true;
}

/* Clip to the open time interval of strict overlap. The capsule is contained
 * by a moving box with horizontal half-width radius and full capsule height. */
static bool clip_axis(double start, double end, double lower, double upper,
    double *enter, double *exit)
{
    if (start == end) return lower < start && start < upper;
    double a = (lower - start) / (end - start);
    double b = (upper - start) / (end - start);
    *enter = fmax(*enter, fmin(a, b));
    *exit = fmin(*exit, fmax(a, b));
    return *enter < *exit;
}

static bool swept_bounds(const struct zcol_aabb *box, const struct zclimb_state *s,
    climb_vec from, climb_vec to)
{
    const double r = s->radius;
    double enter = 0, exit = 1;
    return clip_axis(from.x, to.x, box->min.x - r, box->max.x + r, &enter, &exit)
        && clip_axis(from.z, to.z, box->min.z - r, box->max.z + r, &enter, &exit)
        && clip_axis(from.y, to.y, (double)box->min.y - s->height, box->max.y,
            &enter, &exit);
}

struct sweep_axis {
    double start, delta, lower, upper;
};

static void add_cut(double cuts[8], unsigned *count, double t)
{
    if (!(t > 0 && t < 1)) return;
    unsigned i = (*count)++;
    while (i > 0 && cuts[i - 1] > t) {
        cuts[i] = cuts[i - 1];
        --i;
    }
    cuts[i] = t;
}

static double gap_at(struct sweep_axis a, double t)
{
    double p = a.start + a.delta * t;
    return p - fmax(a.lower, fmin(a.upper, p));
}

static bool interval_hits(const struct sweep_axis axes[3], double lo, double hi,
    double radius2)
{
    double rate2 = 0, rate_gap = 0;
    for (unsigned i = 0; i < 3; ++i) {
        struct sweep_axis a = axes[i];
        if (gap_at(a, (lo + hi) * .5) == 0) continue;
        rate2 += a.delta * a.delta;
        rate_gap += a.delta * gap_at(a, lo);
    }
    double t = rate2 > 0 ? fmax(lo, fmin(hi, lo - rate_gap / rate2)) : lo;
    double distance2 = 0;
    for (unsigned i = 0; i < 3; ++i) {
        double gap = gap_at(axes[i], t);
        distance2 += gap * gap;
    }
    return distance2 < radius2;
}

/* Collapse the upright capsule's vertical center segment into the obstacle
 * bounds. Between slab crossings the three sphere-to-box gaps are affine,
 * so their squared length has one analytic minimum. */
static bool swept_capsule(const struct zcol_aabb *b, const struct zclimb_state *s,
    climb_vec from, climb_vec to)
{
    if (!swept_bounds(b, s, from, to)) return false;
    const double r = s->radius;
    const struct sweep_axis axes[3] = {
        {from.x, (double)to.x - from.x, b->min.x, b->max.x},
        {from.y, (double)to.y - from.y, b->min.y - (s->height - r), b->max.y - r},
        {from.z, (double)to.z - from.z, b->min.z, b->max.z}
    };
    double cuts[8] = {0, 1};
    unsigned count = 2;
    for (unsigned i = 0; i < 3; ++i) {
        struct sweep_axis a = axes[i];
        if (a.delta == 0) continue;
        add_cut(cuts, &count, (a.lower - a.start) / a.delta);
        add_cut(cuts, &count, (a.upper - a.start) / a.delta);
    }
    for (unsigned i = 1; i < count; ++i)
        if (interval_hits(axes, cuts[i - 1], cuts[i], r * r)) return true;
    return false;
}

bool climb_clear(const struct zclimb_world *w, const struct zclimb_state *s,
    climb_vec from, climb_vec to)
{
    if (!climb_vector_valid(from) || !climb_vector_valid(to)) return false;
    for (size_t i = 0; i < w->box_count; ++i)
        if (swept_capsule(&w->boxes[i], s, from, to)) return false;
    return true;
}

bool climb_path_clear(const struct zclimb_world *w, const struct zclimb_state *s,
    const climb_vec *path, unsigned count)
{
    climb_vec start = s->bottom;
    for (unsigned i = 0; i < count; ++i) {
        if (!climb_clear(w, s, start, path[i])) return false;
        start = path[i];
    }
    return true;
}

static bool supports(const struct zcol_aabb *b, climb_vec p, double r)
{
    return (double)p.x - r >= b->min.x && (double)p.x + r <= b->max.x
        && (double)p.z - r >= b->min.z && (double)p.z + r <= b->max.z;
}

bool climb_support(const struct zclimb_world *w, float radius,
    climb_vec *bottom, float highest, float lowest)
{
    const float probe_radius = fminf(radius, .01f);
    struct zcol_sphere probe = {{bottom->x, highest + .125f, bottom->z}, probe_radius};
    climb_vec down = {0, lowest - probe.center.y, 0};
    const struct zcol_aabb *best = NULL;
    for (size_t i = 0; i < w->box_count; ++i) {
        const struct zcol_aabb *b = &w->boxes[i];
        if (b->max.y < lowest || b->max.y > highest || !supports(b, *bottom, radius))
            continue;
        if (!best || b->max.y > best->max.y) best = b;
    }
    if (!best) return false;
    struct zcol_sweep hit;
    if (!zcol_sweep_sphere_aabb(probe, down, *best, &hit) || hit.normal.y < .99f)
        return false;
    bottom->y = best->max.y;
    return true;
}

static const struct zcol_aabb *front_box(const struct zclimb_world *w,
    const struct zclimb_state *s, climb_vec forward, climb_vec *normal, climb_vec *rim)
{
    struct zcol_sphere probe = {s->bottom, .01f};
    probe.center.y += .045f;
    climb_vec delta = climb_scale(forward, s->radius + .85);
    const struct zcol_aabb *box = NULL;
    float best = 2;
    for (size_t i = 0; i < w->box_count; ++i) {
        struct zcol_sweep hit;
        if (!zcol_sweep_sphere_aabb(probe, delta, w->boxes[i], &hit)) continue;
        if (fabsf(hit.normal.y) >= .01f || hit.toi >= best) continue;
        box = &w->boxes[i];
        best = hit.toi;
        *rim = hit.point;
        *normal = hit.normal;
    }
    if (box) rim->y = box->max.y;
    return box;
}

static bool face_room(const struct zcol_aabb *b, climb_vec p, climb_vec n, double r)
{
    if (n.x != 0) return p.z - r >= b->min.z && p.z + r <= b->max.z;
    return p.x - r >= b->min.x && p.x + r <= b->max.x;
}

static enum zclimb_mode box_mode(enum zclimb_mode requested, float rise)
{
    if (rise >= .05f && rise < .4f && (requested == ZCLIMB_AUTO || requested == ZCLIMB_STAIR_STEP))
        return ZCLIMB_STAIR_STEP;
    if (rise >= .4f && rise <= 1.2f && (requested == ZCLIMB_AUTO || requested == ZCLIMB_VAULT))
        return ZCLIMB_VAULT;
    if (rise >= 1.f && rise <= 2.4f && (requested == ZCLIMB_AUTO || requested == ZCLIMB_MANTLE))
        return ZCLIMB_MANTLE;
    return ZCLIMB_GROUNDED;
}

static double slab_depth(const struct zcol_aabb *b, climb_vec n)
{
    return n.x != 0 ? (double)b->max.x - b->min.x : (double)b->max.z - b->min.z;
}

static bool box_path(const struct zclimb_world *w, struct zclimb_state *s,
    const struct zcol_aabb *box, enum zclimb_mode mode)
{
    const double stand_off = s->radius + .025;
    const double depth = slab_depth(box, s->normal);
    climb_vec land = climb_sub(s->rim, climb_scale(s->normal, stand_off));
    if (mode == ZCLIMB_VAULT) {
        if (depth > 1.2) return false;
        land = climb_sub(land, climb_scale(s->normal, depth));
        if (!climb_support(w, s->radius, &land, s->rim.y, s->bottom.y - .4f)) return false;
        if (land.y > s->rim.y - .1f) return false;
    } else if (!climb_support(w, s->radius, &land, s->rim.y, s->rim.y)) {
        return false;
    }
    s->path[0] = climb_add(s->rim, climb_scale(s->normal, stand_off));
    s->path[0].y = s->bottom.y;
    s->path[1] = s->path[0];
    s->path[1].y = s->rim.y;
    s->path[2] = land;
    s->path[2].y = s->rim.y;
    s->path[3] = land;
    s->path[4] = land;
    s->mode = mode;
    return climb_path_clear(w, s, s->path, 5);
}

bool climb_box_plan(const struct zclimb_world *w, struct zclimb_state *s, climb_vec forward)
{
    const struct zcol_aabb *b = front_box(w, s, forward, &s->normal, &s->rim);
    if (!b || fabsf(s->normal.x) + fabsf(s->normal.z) != 1.f) return false;
    if (!face_room(b, s->rim, s->normal, s->radius)) return false;
    const enum zclimb_mode requested = s->mode;
    float rise = s->rim.y - s->bottom.y;
    enum zclimb_mode mode = box_mode(requested, rise);
    if (mode == ZCLIMB_GROUNDED) return false;
    s->tangent = climb_right(s->normal);
    if (box_path(w, s, b, mode)) return true;
    return requested == ZCLIMB_AUTO && mode == ZCLIMB_VAULT && rise >= 1.f
        && box_path(w, s, b, ZCLIMB_MANTLE);
}
