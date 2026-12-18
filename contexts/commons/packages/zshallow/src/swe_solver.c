// SPDX-License-Identifier: Apache-2.0
#include "zshw_internal.h"
#include <string.h>
#include <float.h>

/* Depth (m) below which a film counts as dry and drops its momentum. */
#define ZSHW_DRY_DEPTH 1e-12

typedef struct { double h, u, v; } face_state;

/* Store velocity in the outward normal and positive tangent directions. */
static face_state reconstruct(zshw_cell q, double bed, double sill, bool x, int sign)
{
    if (!q.h)
        return (face_state){0};
    double h = bed == sill ? q.h : fmax(0, q.h + bed - sill);
    return (face_state){fmin(h, q.h), sign * (x ? q.hu : q.hv) / q.h,
                        (x ? q.hv : q.hu) / q.h};
}

/* Factor the mass flux into nonnegative one-sided contributions. The
   pressure correction removes the local hydrostatic pressure, whose
   opposite-face terms would cancel exactly on a flat bed. */
static zshw_cell flux(face_state l, face_state r, double gravity)
{
    double speed = fmax(fabs(l.u) + sqrt(gravity * l.h),
                        fabs(r.u) + sqrt(gravity * r.h));
    double a = 0.5 * (speed + l.u) * l.h;
    double b = 0.5 * (speed - r.u) * r.h;
    double pressure = 0.25 * gravity * (r.h - l.h) * (r.h + l.h);
    return (zshw_cell){a - b, a * l.u - b * r.u + pressure, a * l.v - b * r.v};
}

static zshw_cell face(const zshw_grid *g, size_t i, bool x, int sign)
{
    size_t stride = x ? 1 : g->nx;
    size_t n = x ? g->nx : g->nz;
    size_t k = (i / stride) % n;
    bool wall = sign < 0 ? k == 0 : k == n - 1;
    size_t j = wall ? i : (sign < 0 ? i - stride : i + stride);
    double sill = fmax(g->bed[i], g->bed[j]);
    face_state l = reconstruct(g->cells[i], g->bed[i], sill, x, sign);
    face_state r = reconstruct(g->cells[j], g->bed[j], sill, x, wall ? -sign : sign);
    zshw_cell f = flux(l, r, g->gravity);
    return (zshw_cell){f.h, x ? sign * f.hu : f.hv, x ? f.hv : sign * f.hu};
}

static zshw_cell advance(const zshw_grid *g, size_t i, double ratio)
{
    zshw_cell q = g->cells[i];
    zshw_cell east = face(g, i, true, 1), west = face(g, i, true, -1);
    zshw_cell north = face(g, i, false, 1), south = face(g, i, false, -1);
    q.h -= ratio * ((east.h + west.h) + (north.h + south.h));
    q.hu -= ratio * ((east.hu + west.hu) + (north.hu + south.hu));
    q.hv -= ratio * ((east.hv + west.hv) + (north.hv + south.hv));
    /* NaN, infinity and real negative depths stay for the caller to reject. */
    if (fabs(q.h) <= ZSHW_DRY_DEPTH)
        q = (zshw_cell){0};
    return q;
}

static bool all_dry(const zshw_cell *cells, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (cells[i].h > 0)
            return false;
    return true;
}

bool zshw_step(zshw_grid *g, double dt, zshw_cell *scratch, size_t count)
{
    double limit;
    if (!scratch || !isfinite(dt) || dt <= 0 || !zshw_limit(g, &limit) ||
        dt > limit || scratch == g->cells || count < g->nx * g->nz)
        return false;
    size_t n = g->nx * g->nz;
    if (limit == DBL_MAX && all_dry(g->cells, n))
        return true;
    for (size_t i = 0; i < n; ++i) {
        scratch[i] = advance(g, i, dt / g->dx);
        if (!zshw_valid_cell(scratch[i]) || !isfinite(scratch[i].h + g->bed[i]))
            return false;
    }
    memcpy(g->cells, scratch, n * sizeof *scratch);
    return true;
}
