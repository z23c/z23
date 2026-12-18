/* SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

#include <math.h>

typedef struct {
    long double lo[2], hi[2];
} footprint;

static bool valid_bounds(const zsc_aabb *bounds)
{
    for (unsigned i = 0; i < 3; ++i)
        if (!isfinite(bounds->min[i]) || !isfinite(bounds->max[i]) ||
            bounds->min[i] > bounds->max[i])
            return false;
    return true;
}

/* Remove the clip scale and translation so bounds stay in world-sized
 * light-space units as the camera scrolls. Divide at the page boundary
 * instead of multiplying the AABB by a rounded reciprocal. */
static bool project(const zsc_cache *c, const zsc_aabb *bounds, footprint *out)
{
    double scale = (2.0 / c->config.side) / zsc_page_width(c, 0);
    for (unsigned axis = 0; axis < 2; ++axis) {
        long double lo = 0, hi = 0;
        for (unsigned i = 0; i < 3; ++i) {
            long double u = c->cascades[0].matrix[axis][i] / scale;
            long double a = u * bounds->min[i], b = u * bounds->max[i];
            lo += fminl(a, b);
            hi += fmaxl(a, b);
        }
        if (!isfinite(lo) || !isfinite(hi))
            return false;
        out->lo[axis] = lo;
        out->hi[axis] = hi;
    }
    return true;
}

static bool interval(long double lo, long double hi, int64_t *start, int64_t *end)
{
    /* A zero-width footprint belongs to the page containing the point. */
    long double upper = hi == lo ? floorl(hi) + 1 : ceill(hi);
    long double a = fmaxl(floorl(lo), *start);
    long double b = fminl(upper, *end);
    if (a >= b)
        return false;
    *start = (int64_t)a;
    *end = (int64_t)b;
    return true;
}

static bool clip(const zsc_cache *c, footprint p, uint32_t level, zsc_rect *r)
{
    *r = zsc_window(c->origins[level], c->config.side);
    long double width = zsc_page_width(c, level);
    return interval(p.lo[0] / width, p.hi[0] / width, &r->x0, &r->x1) &&
           interval(p.lo[1] / width, p.hi[1] / width, &r->y0, &r->y1);
}

static uint32_t mark_footprint(zsc_cache *c, footprint p, uint32_t layer)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < c->config.levels; ++i) {
        zsc_rect r;
        if (clip(c, p, i, &r))
            count += zsc_mark(c, i, r, layer);
    }
    return count;
}

bool zsc_invalidate_caster(zsc_cache *c, uint32_t slot, const zsc_aabb *current,
                           zsc_state layer, uint32_t *invalidated)
{
    if (!c || !c->ready || slot >= ZSC_MAX_CASTERS ||
        (layer != ZSC_DIRTY_STATIC && layer != ZSC_DIRTY_DYNAMIC))
        return false;
    zsc_caster *s = &c->casters[slot];
    footprint old, next;
    if (current && (!valid_bounds(current) || !project(c, current, &next)))
        return false;
    if (s->active && !project(c, &s->current, &old))
        return false;

    uint32_t changed = 0;
    if (s->active)
        changed += mark_footprint(c, old, s->layer);
    if (current)
        changed += mark_footprint(c, next, layer);

    zsc_aabb next_bounds = current ? *current : s->current;
    s->current = next_bounds;
    s->layer = layer;
    s->active = current != NULL;
    s->proxy_only = false;
    if (invalidated)
        *invalidated = changed;
    return true;
}

uint32_t zsc_route_proxies(zsc_cache *c)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < ZSC_MAX_CASTERS; ++i) {
        zsc_caster *s = &c->casters[i];
        if (!s->active)
            continue;
        footprint p;
        zsc_rect r;
        /* A caster whose projection reaches the largest cascade window may
         * shadow a nearby receiver even if its world position is distant. */
        s->proxy_only = project(c, &s->current, &p) &&
                        !clip(c, p, c->config.levels - 1, &r);
        count += s->proxy_only;
    }
    return count;
}

zsc_state zsc_proxy(const zsc_cache *c, uint32_t slot, zsc_aabb *bounds)
{
    if (!c || slot >= ZSC_MAX_CASTERS || !c->casters[slot].proxy_only)
        return ZSC_CLEAN;
    if (bounds)
        *bounds = c->casters[slot].current;
    return ZSC_PROXY_ONLY;
}

static double gap(double a, double b, double lo, double hi)
{
    return fmax(0, fmax(lo - fmax(a, b), fmin(a, b) - hi));
}

bool zsc_local_caster(const zlg_light *light, const zsc_aabb *bounds)
{
    if (!light || !bounds || !valid_bounds(bounds) ||
        !(light->range > 0) || !isfinite(light->range))
        return false;
    zlg_vec p = light->position, q = light->type == ZLG_TUBE ? light->end : p;
    double a[] = {p.x, p.y, p.z}, b[] = {q.x, q.y, q.z};
    double d[3];
    for (unsigned i = 0; i < 3; ++i) {
        if (!isfinite(a[i]) || !isfinite(b[i]))
            return false;
        d[i] = gap(a[i], b[i], bounds->min[i], bounds->max[i]);
    }
    return hypot(hypot(d[0], d[1]), d[2]) <= light->range;
}
