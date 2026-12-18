/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

/* One traversal. Crossing times are never accumulated: each is derived from
   the voxel it belongs to, with the expression a dense walk uses, so both
   walks resolve every axis tie the same way. */
struct zbg_ray {
    double origin[3], dir[3];
    double t[3];    /* parameter of the next boundary crossing per axis */
    double arrival; /* parameter at which the walk reached pos */
    int step[3];
    uint32_t pos[3];
};

/* Parameter at which the ray meets the boundary plane along axis a. */
static double zbg_crossing(const struct zbg_ray *r, unsigned a, uint32_t plane)
{
    return ((double)plane - r->origin[a]) / r->dir[a];
}

static void zbg_retune(struct zbg_ray *r)
{
    for (unsigned a = 0; a < 3; ++a) {
        r->t[a] = INFINITY;
        if (r->dir[a] != 0.0)
            r->t[a] = zbg_crossing(r, a, r->pos[a] + (uint32_t)(r->step[a] > 0));
    }
}

/* Axis whose boundary comes first; the lowest axis wins a tie. */
static unsigned zbg_next_axis(const struct zbg_ray *r)
{
    unsigned a = 2;
    if (r->dir[0] != 0.0)
        a = 0;
    else if (r->dir[1] != 0.0)
        a = 1;
    for (unsigned i = 0; i < 3; ++i)
        if (r->t[i] < r->t[a])
            a = i;
    return a;
}

static void zbg_step(struct zbg_ray *r)
{
    unsigned a = zbg_next_axis(r);
    r->arrival = r->t[a];
    r->pos[a] += (uint32_t)r->step[a];
    r->t[a] = zbg_crossing(r, a, r->pos[a] + (uint32_t)(r->step[a] > 0));
}

static bool zbg_inside(const struct zbitgrid *g, const uint32_t p[3])
{
    return p[0] < g->dim[0] && p[1] < g->dim[1] && p[2] < g->dim[2];
}

/* Summary word of the root cell holding p. */
static uint64_t zbg_cell_word(const struct zbitgrid *g, const uint32_t p[3])
{
    uint32_t word = (p[0] >> 4) + g->rdim[0] * ((p[1] >> 4) + g->rdim[1] * (p[2] >> 4));
    return g->root[word];
}

/* Edge of the largest empty cell holding p, or 0 when its brick holds a leaf. */
static uint32_t zbg_empty_span(const struct zbitgrid *g, const uint32_t p[3])
{
    if (g->levels == ZBITGRID_LEVELS_3 && zbg_cell_word(g, p) == 0)
        return ZBITGRID_ROOT_EDGE;
    return (g->map[zbg_coarse(g, p[0], p[1], p[2])] == ZBITGRID_EMPTY) ? ZBITGRID_BRICK : 0u;
}

/* Voxel holding the ray along axis a once the exit axis has stepped at t.
   It is the voxel the ray is about to leave at t, with one exception: a lower
   axis that sits exactly on a voxel boundary at t has already stepped there,
   because a walk that steps one axis at a time resolves a tie in axis order.
   The walk only moves forward, so an exit tied with the arrival at the current
   voxel leaves the axis on that voxel. */
static uint32_t zbg_land(const struct zbg_ray *r, unsigned a, double t, bool lower)
{
    if (r->dir[a] == 0.0)
        return r->pos[a];
    double x = r->origin[a] + t * r->dir[a];
    double q = (r->step[a] > 0) ? ceil(x) - 1.0 : floor(x);
    if (lower && x == floor(x))
        q += (double)r->step[a];
    bool behind = (r->step[a] > 0) ? (q < (double)r->pos[a]) : (q > (double)r->pos[a]);
    if (behind)
        return r->pos[a];
    if (!(q > -1.0))
        return UINT32_MAX;           /* below the grid */
    if (q >= 2147483648.0)
        return UINT32_C(2147483648); /* above every grid */
    return (uint32_t)q;
}

/* Leave an empty cell of edge span: step its exit axis, the lowest one on a
   tie, and place the other axes where a walk that steps one axis at a time
   stands at that step (see zbg_land). False when no boundary is reachable in
   finite time. */
static bool zbg_skip(struct zbg_ray *r, uint32_t span)
{
    uint32_t lo[3];
    unsigned exit_axis = 3;
    double exit_t = INFINITY;
    for (unsigned a = 0; a < 3; ++a) {
        lo[a] = r->pos[a] & ~(span - 1u);
        if (r->dir[a] == 0.0)
            continue;
        uint32_t plane = (r->step[a] > 0) ? lo[a] + span : lo[a];
        double crossing = zbg_crossing(r, a, plane);
        if (crossing < exit_t) {
            exit_t = crossing;
            exit_axis = a;
        }
    }
    if (!isfinite(exit_t))
        return false;
    r->arrival = exit_t;
    for (unsigned a = 0; a < 3; ++a) {
        if (a != exit_axis)
            r->pos[a] = zbg_land(r, a, exit_t, a < exit_axis);
        else
            r->pos[a] = (r->step[a] > 0) ? lo[a] + span : lo[a] - 1u;
    }
    zbg_retune(r);
    return true;
}

static bool zbg_trace(const struct zbitgrid *g, struct zbg_ray *r, struct zbitgrid_hit *hit)
{
    /* Every iteration crosses at least one voxel boundary, and no axis has
       more boundaries than the grid is wide, so the walk ends within this. */
    uint64_t steps_left = (uint64_t)g->dim[0] + g->dim[1] + g->dim[2] + 2u;
    while (steps_left-- != 0) {
        if (!zbg_inside(g, r->pos))
            return false;
        uint32_t span = zbg_empty_span(g, r->pos);
        if (span == 0 && zbitgridi_test(g, r->pos)) {
            hit->voxel[0] = r->pos[0];
            hit->voxel[1] = r->pos[1];
            hit->voxel[2] = r->pos[2];
            hit->t = r->arrival;
            return true;
        }
        if (span != 0 && zbg_skip(r, span))
            ++hit->skips;
        else
            zbg_step(r);
        ++hit->steps;
    }
    return false;
}

static bool zbg_ray_ok(const struct zbitgrid *g, const struct zbitgrid_ray *ray)
{
    if (!g || !ray)
        return false;
    for (unsigned a = 0; a < 3; ++a) {
        if (!isfinite(ray->origin[a]) || !isfinite(ray->dir[a]))
            return false;
        if (!(ray->origin[a] >= 0.0 && (double)g->dim[a] > ray->origin[a]))
            return false;
    }
    return ray->dir[0] != 0.0 || ray->dir[1] != 0.0 || ray->dir[2] != 0.0;
}

static void zbg_ray_start(struct zbg_ray *r, const struct zbitgrid_ray *ray)
{
    r->arrival = 0.0;
    for (unsigned a = 0; a < 3; ++a) {
        r->origin[a] = ray->origin[a];
        r->dir[a] = ray->dir[a];
        r->step[a] = (ray->dir[a] > 0.0) - (ray->dir[a] < 0.0);
        r->pos[a] = (uint32_t)floor(ray->origin[a]);
    }
    zbg_retune(r);
}

bool zbitgrid_raycast(const struct zbitgrid *g, struct zbitgrid_ray ray, struct zbitgrid_hit *out)
{
    struct zbitgrid_hit hit = {{0, 0, 0}, 0.0, 0, 0};
    bool found = false;
    if (out && zbg_ray_ok(g, &ray)) {
        struct zbg_ray r;
        zbg_ray_start(&r, &ray);
        found = zbg_trace(g, &r, &hit);
    }
    if (out)
        *out = hit;
    return found;
}
