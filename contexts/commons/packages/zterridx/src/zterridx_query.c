/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Bounded enumeration of the tiles whose world box meets a closed box, the
 * footprint of a frustum, or a closed disk. */
#include "zterridx_internal.h"

#include <math.h>

struct ter_region {
    int disk;          /* 0: closed box, 1: closed disk */
    double a, b, c, d; /* box: x0, y0, x1, y1; disk: cx, cy, radius, 0 */
};

/* World coordinate in cells of the finest level. A division followed by a
 * scaling by a power of two is exactly rounded on every target. */
static double ter_fine(const zterridx_store *s, double v)
{
    return v / s->cfg.extent * (double)ter_span(s->cfg.max_lod);
}

/* Distance from c to the closed interval [lo, hi]. */
static double ter_gap(double c, double lo, double hi)
{
    return c < lo ? lo - c : c > hi ? c - hi : 0.0;
}

/* Whether the region meets the closed box [x0, x1] x [y0, y1], given in
 * cells of the finest level. */
static int ter_hit(const struct ter_region *r, double x0, double y0, double x1, double y1)
{
    double dx, dy;
    if (!r->disk) return r->c >= x0 && r->a <= x1 && r->d >= y0 && r->b <= y1;
    dx = ter_gap(r->a, x0, x1);
    dy = ter_gap(r->b, y0, y1);
    if (dx > r->c || dy > r->c) return 0;
    return hypot(dx, dy) <= r->c;
}

/* Number of matching tiles; their indices go to out when out is not NULL. */
static uint32_t ter_scan(const zterridx_store *s, const struct ter_region *r,
                         uint32_t flags, uint32_t *out)
{
    const unsigned top = s->cfg.max_lod;
    uint32_t n = 0u;
    for (uint32_t i = 0u; i < s->count; i++) {
        const zterridx_tile *t = &s->tiles[i];
        const unsigned shift = top - t->lod;
        const double size = (double)ter_span(shift);
        const double x0 = (double)(t->x << shift), y0 = (double)(t->y << shift);
        if ((flags & ZTERRIDX_LEAVES) != 0u && t->leaf == 0u) continue;
        if (!ter_hit(r, x0, y0, x0 + size, y0 + size)) continue;
        if (out != NULL) out[n] = i;
        n++;
    }
    return n;
}

static int ter_query(const zterridx_store *s, const struct ter_region *r, uint32_t flags,
                     uint32_t *out, uint32_t cap, uint32_t *count)
{
    size_t bytes;
    uint32_t n;
    int rc = ter_check_store(s);
    if (rc != ZTERRIDX_OK) return rc;
    if (count == NULL || (out == NULL && cap != 0u) || (flags & ~ZTERRIDX_LEAVES) != 0u)
        return ZTERRIDX_E_ARGS;
    /* At most min(cap, count) indices can be written. */
    bytes = (size_t)(cap < s->count ? cap : s->count) * sizeof *out;
    rc = ter_out_guard(s, count, sizeof *count, out, bytes);
    if (rc != ZTERRIDX_OK) return rc;
    n = ter_scan(s, r, flags, NULL);
    /* Without an output array the call only counts, whatever cap says. */
    if (out != NULL && n > cap) return ZTERRIDX_E_CAPACITY;
    if (out != NULL) ter_scan(s, r, flags, out);
    *count = n;
    return ZTERRIDX_OK;
}

int zterridx_query_rect(const zterridx_store *s, const zterridx_rect *rect, uint32_t flags,
                        uint32_t *out, uint32_t cap, uint32_t *count)
{
    struct ter_region r;
    int rc = ter_check_store(s);
    if (rc != ZTERRIDX_OK) return rc;
    if (rect == NULL || !isfinite(rect->x0) || !isfinite(rect->y0) || !isfinite(rect->x1)
        || !isfinite(rect->y1))
        return ZTERRIDX_E_ARGS;
    if (rect->x0 > rect->x1 || rect->y0 > rect->y1) return ZTERRIDX_E_ARGS;
    r.disk = 0;
    r.a = ter_fine(s, rect->x0);
    r.b = ter_fine(s, rect->y0);
    r.c = ter_fine(s, rect->x1);
    r.d = ter_fine(s, rect->y1);
    return ter_query(s, &r, flags, out, cap, count);
}

int zterridx_query_radius(const zterridx_store *s, double cx, double cy, double radius,
                          uint32_t flags, uint32_t *out, uint32_t cap, uint32_t *count)
{
    struct ter_region r;
    int rc = ter_check_store(s);
    if (rc != ZTERRIDX_OK) return rc;
    if (!isfinite(cx) || !isfinite(cy) || !isfinite(radius) || radius < 0.0)
        return ZTERRIDX_E_ARGS;
    r.disk = 1;
    r.a = ter_fine(s, cx);
    r.b = ter_fine(s, cy);
    r.c = ter_fine(s, radius);
    r.d = 0.0;
    return ter_query(s, &r, flags, out, cap, count);
}
