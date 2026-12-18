/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zraygrid/zraygrid.h"
#include <float.h>
#include <math.h>
#include <string.h>

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (n > UINTPTR_MAX - x || m > UINTPTR_MAX - y) return true;
    return x < y + m && y < x + n;
}

static bool valid(const zr_ray *r, const zr_hit *h)
{
    if (!r || !h || overlap(r, sizeof *r, h, sizeof *h)) return false;
    if (!isfinite(r->max_t) || r->max_t <= 0) return false;
    bool moving = false;
    for (int i = 0; i < 3; ++i) {
        if (!isfinite(r->origin[i]) || !isfinite(r->direction[i])) return false;
        if (r->direction[i] != 0) moving = true;
    }
    return moving;
}

static size_t width(uint32_t n, unsigned scale)
{
    return 1 + (n - 1) / scale;
}

static size_t index3(const zr_grid *g, const uint32_t p[3], unsigned s)
{
    return (p[2] / s * width(g->size[1], s) + p[1] / s)
           * width(g->size[0], s) + p[0] / s;
}

static bool layout(const zr_grid *g, bool skip, size_t *count)
{
    if (!g || !g->cells) return false;
    size_t n = 1, b = 1;
    for (int i = 0; i < 3; ++i) {
        if (!g->size[i] || g->size[i] > SIZE_MAX / n) return false;
        n *= g->size[i];
        b *= width(g->size[i], 4);
    }
    if (n > g->capacity || overlap(g, sizeof *g, g->cells, n)) return false;
    *count = b;
    if (!skip) return true;
    return g->bricks && b <= g->brick_capacity &&
           !overlap(g, sizeof *g, g->bricks, b) &&
           !overlap(g->cells, n, g->bricks, b);
}

bool zr_build(const zr_grid *g)
{
    size_t count;
    if (!layout(g, true, &count)) return false;
    memset(g->bricks, 0, count);
    uint32_t p[3];
    for (p[2] = 0; p[2] < g->size[2]; ++p[2])
        for (p[1] = 0; p[1] < g->size[1]; ++p[1])
            for (p[0] = 0; p[0] < g->size[0]; ++p[0])
                if (g->cells[index3(g, p, 1)]) g->bricks[index3(g, p, 4)] = 1;
    return true;
}

typedef struct {
    double o, d;
    uint32_t n;
} axis;

static double crossing(axis a, uint32_t plane)
{
    double delta = plane - a.o;
    if (fabs(a.d) < 1 && fabs(delta) > DBL_MAX * fabs(a.d))
        return signbit(delta) == signbit(a.d) ? INFINITY : -INFINITY;
    return delta / a.d;
}

static bool clip(axis a, double *enter, double *leave)
{
    if (!a.d) return a.o >= 0 && a.o < a.n;
    double near = crossing(a, a.d > 0 ? 0 : a.n);
    double far = crossing(a, a.d > 0 ? a.n : 0);
    if (near > *enter) *enter = near;
    if (far < *leave) *leave = far;
    return *enter < *leave;
}

/* Resolve rounded coordinates against the same plane times used by the walk. */
static uint32_t locate(axis a, double t)
{
    double x = fma(t, a.d, a.o);
    uint32_t p = x <= 0 ? 0 : x >= a.n ? a.n - 1 : (uint32_t)x;
    if (a.d > 0) {
        if (p && crossing(a, p) > t) --p;
        if (p + 1 < a.n && crossing(a, p + 1) <= t) ++p;
    } else if (a.d < 0) {
        if (p + 1 < a.n && crossing(a, p + 1) > t) ++p;
        if (p && crossing(a, p) <= t) --p;
    }
    return p;
}

static double next_plane(axis a, uint32_t p, unsigned scale)
{
    if (!a.d) return INFINITY;
    uint32_t low = p - p % scale;
    uint32_t high = a.n - low < scale ? a.n : low + scale;
    return crossing(a, a.d > 0 ? high : low);
}

static void face(const axis axes[3], zr_hit *h)
{
    double latest = -INFINITY;
    int side = 0;
    for (int i = 0; i < 3; ++i) {
        axis a = axes[i];
        if (!a.d) continue;
        double t = crossing(a, h->cell[i] + (a.d < 0));
        if (!axes[side].d || t > latest) {
            latest = t;
            side = i;
        }
    }
    h->normal[side] = axes[side].d > 0 ? -1 : 1;
}

/* Along the fastest axis a unit interval spans at most one unit on
   every other axis. Shift near its zero plane in compensated stages. */
static bool rebase(axis axes[3], double *base, double *lo, double *hi)
{
    int k = 0;
    for (int i = 1; i < 3; ++i)
        if (fabs(axes[i].d) > fabs(axes[k].d)) k = i;
    while (fabs(axes[k].o) > 0x1p40) {
        double before = fabs(axes[k].o);
        double dt = crossing(axes[k], 0);
        if (!isfinite(dt)) return false;
        for (int i = 0; i < 3; ++i)
            axes[i].o = fma(dt, axes[i].d, axes[i].o);
        if (fabs(axes[k].o) >= before) return false;
        *base += dt;
        *lo -= dt;
        *hi -= dt;
        if (!isfinite(*base)) return false;
    }
    return true;
}

static double advance(const axis axes[3], const zr_hit *h, unsigned scale)
{
    double next = INFINITY;
    for (int i = 0; i < 3; ++i) {
        double t = next_plane(axes[i], h->cell[i], scale);
        if (t < next) next = t;
    }
    return next;
}

static zr_result walk(const zr_grid *g, const zr_ray *r, bool skip, zr_hit *h)
{
    axis axes[3];
    double base = 0, end = INFINITY, limit = r->max_t;
    for (int i = 0; i < 3; ++i)
        axes[i] = (axis){r->origin[i], r->direction[i], g->size[i]};
    if (!rebase(axes, &base, &h->t, &limit)) return ZR_INVALID;
    for (int i = 0; i < 3; ++i) {
        if (fabs(axes[i].o) > 0x1p41) return ZR_MISS;
        if (!clip(axes[i], &h->t, &end)) return ZR_MISS;
    }
    while (h->t < end && h->t <= limit) {
        ++h->steps;
        for (int i = 0; i < 3; ++i) h->cell[i] = locate(axes[i], h->t);
        bool empty = skip && !g->bricks[index3(g, h->cell, 4)];
        if (!empty && g->cells[index3(g, h->cell, 1)]) {
            face(axes, h);
            h->t += base;
            return ZR_HIT;
        }
        double next = advance(axes, h, empty ? 4 : 1);
        if (next <= h->t) return ZR_INVALID;
        h->t = next;
    }
    return ZR_MISS;
}

zr_result zr_cast(const zr_grid *g, const zr_ray *r, bool skip, zr_hit *out)
{
    size_t count;
    if (!valid(r, out) || !layout(g, skip, &count)) return ZR_INVALID;
    if (overlap(g, sizeof *g, out, sizeof *out) ||
        overlap(g->cells, g->capacity, out, sizeof *out) ||
        (skip && overlap(g->bricks, count, out, sizeof *out))) return ZR_INVALID;
    zr_hit h = {0};
    zr_result result = walk(g, r, skip, &h);
    if (result != ZR_INVALID) *out = h;
    return result;
}

static double length(const double v[3])
{
    return hypot(hypot(v[0], v[1]), v[2]);
}

static bool normal(const zr_trace *s, const double p[3], double n[3])
{
    static const int k[4][3] = {{1,1,1}, {1,-1,-1}, {-1,1,-1}, {-1,-1,1}};
    for (int j = 0; j < 4; ++j) {
        double q[3];
        for (int i = 0; i < 3; ++i) {
            q[i] = p[i] + k[j][i] * s->normal_step;
            if (!isfinite(q[i])) return false;
        }
        double d = s->field(q, s->context);
        if (!isfinite(d)) return false;
        for (int i = 0; i < 3; ++i) n[i] += k[j][i] * d;
    }
    double norm = length(n);
    if (!isfinite(norm) || !norm) return false;
    for (int i = 0; i < 3; ++i) n[i] /= norm;
    return true;
}

static bool settings(const zr_trace *s)
{
    return s && s->field && s->budget && isfinite(s->epsilon) && s->epsilon > 0 &&
           isfinite(s->normal_step) && s->normal_step > 0 &&
           s->omega >= 1 && s->omega <= 1.6;
}

static zr_result march(const zr_trace *s, const zr_ray *r, zr_hit *h)
{
    double speed = length(r->direction);
    if (!isfinite(speed) || !speed) return ZR_INVALID;
    double safe = 0, omega = s->omega;
    double previous = 0;
    while (h->steps < s->budget) {
        double p[3];
        for (int i = 0; i < 3; ++i) {
            p[i] = fma(h->t, r->direction[i], r->origin[i]);
            if (!isfinite(p[i])) return ZR_INVALID;
        }
        ++h->steps;
        double value = s->field(p, s->context);
        double d = fabs(value);
        if (!isfinite(d)) return ZR_INVALID;
        /* Disjoint clearance balls leave an unchecked gap. Retry conservatively. */
        if (h->t > safe && (signbit(value) != signbit(previous) ||
                            d <= (h->t - safe) * speed)) {
            h->t = safe;
            omega = 1;
            continue;
        }
        if (d <= s->epsilon)
            return normal(s, p, h->normal) ? ZR_HIT : ZR_INVALID;
        if (h->t == r->max_t) return ZR_MISS;
        previous = value;
        double step = d / speed;
        safe = h->t + step;
        if (safe > r->max_t) return ZR_MISS;
        if (safe <= h->t) return ZR_LIMIT;
        h->t = fmin(r->max_t, h->t + omega * step);
    }
    return ZR_LIMIT;
}

zr_result zr_march(const zr_trace *s, const zr_ray *r, zr_hit *out)
{
    if (!settings(s) || !valid(r, out) || overlap(s, sizeof *s, out, sizeof *out))
        return ZR_INVALID;
    zr_hit h = {0};
    zr_result result = march(s, r, &h);
    if (result != ZR_INVALID) *out = h;
    return result;
}

static uint64_t mix(uint64_t h, uint64_t v)
{
    for (int i = 0; i < 8; ++i) {
        h = (h ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
    return h;
}

static uint64_t bits(double x)
{
    uint64_t v;
    static_assert(sizeof v == sizeof x);
    memcpy(&v, &x, sizeof v);
    return x == 0 ? 0 : v;
}

uint64_t zr_digest(uint64_t seed, zr_result result, zr_hit hit)
{
    uint64_t h = mix(seed, (uint64_t)result);
    if (result != ZR_HIT) return h;
    h = mix(h, bits(hit.t));
    for (int i = 0; i < 3; ++i) {
        h = mix(h, hit.cell[i]);
        h = mix(h, bits(hit.normal[i]));
    }
    return h;
}
