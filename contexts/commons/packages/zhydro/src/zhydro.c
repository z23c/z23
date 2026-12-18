/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhydro/zhydro.h"
#include <math.h>
#include <float.h>
#include <stdint.h>
#include <string.h>

typedef zhydro_cell cell;
typedef zhydro_grid grid;

static bool span(uintptr_t p, size_t bytes)
{
    return p && p % _Alignof(cell) == 0 && p <= UINTPTR_MAX - bytes;
}

static bool storage(const grid *g, size_t n)
{
    if (g->capacity < n || g->work_capacity < 2*n) return false;
    uintptr_t a = (uintptr_t)g->cells, b = (uintptr_t)g->work;
    uintptr_t c = (uintptr_t)g;
    size_t bytes = n*sizeof(cell);
    if (!span(a, bytes) || !span(b, 2*bytes)) return false;
    if (a < b + 2*bytes && b < a + bytes) return false;
    if (c < a + bytes && a < c + sizeof *g) return false;
    return c >= b + 2*bytes || b >= c + sizeof *g;
}

static bool scale(double x)
{
    return x >= 1e-30 && x <= 1e30;
}

static bool valid(const grid *g)
{
    if (!g || !g->nx || !g->ny) return false;
    if (g->nx > SIZE_MAX / sizeof(cell) / 2 / g->ny) return false;
    if (!scale(g->dx) || !scale(g->dy) || !scale(g->gravity)) return false;
    if (!(g->manning >= 0 && g->manning <= 1e30)) return false;
    return storage(g, g->nx*g->ny);
}

static bool physical(cell a)
{
    if (!(a.h >= 0 && a.h <= 1e30 && fabs(a.bed) <= 1e30)) return false;
    return fabs(a.hu) <= 1e30*a.h && fabs(a.hv) <= 1e30*a.h;
}

static double velocity(double q, double h)
{
    return h > 0 ? q/h : 0;
}

static double limit(const grid *g, const cell *s, double dt)
{
    double rate = 0;
    for (size_t i = 0; i < g->nx*g->ny; ++i) {
        cell a = s[i];
        if (!physical(a)) return 0;
        double c = sqrt(g->gravity*a.h);
        double x = (fabs(velocity(a.hu,a.h)) + c)/g->dx;
        double y = (fabs(velocity(a.hv,a.h)) + c)/g->dy;
        rate = fmax(rate, fmax(x,y));
    }
    return rate > 0 ? fmin(dt, 0.4/rate) : dt;
}

typedef struct {
    double h, u, v, un;
} state;

static state reconstruct(cell a, double sill, bool y)
{
    double h = fmax(0, a.h - (sill - a.bed));
    if (!h) return (state){0};
    double u = a.hu/a.h, v = a.hv/a.h;
    return (state){h, u, v, y ? v : u};
}

static double flux(double l, double r, double ul, double ur, double speed)
{
    return 0.5*((l*ul + r*ur) - speed*(r-l));
}

/* Outward contribution in positive coordinate order. The cell's own
   hydrostatic pressure cancels between its two faces on each axis. */
static cell face(cell a, cell b, bool y, bool lower, double gravity)
{
    double sill = fmax(a.bed, b.bed);
    state l = reconstruct(lower ? b : a, sill, y);
    state r = reconstruct(lower ? a : b, sill, y);
    double scale_h = fmax(a.h, b.h);
    if (l.u == 0 && l.v == 0 && r.u == 0 && r.v == 0 &&
        fabs(r.h-l.h) <= 4*DBL_EPSILON*scale_h) return (cell){0};
    double speed = fmax(fabs(l.un) + sqrt(gravity*l.h),
                        fabs(r.un) + sqrt(gravity*r.h));
    double p = 0.25*gravity*(r.h-l.h)*(r.h+l.h);
    if (lower) p = -p;
    cell f = {
        flux(l.h, r.h, l.un, r.un, speed),
        flux(l.h*l.u, r.h*r.u, l.un, r.un, speed),
        flux(l.h*l.v, r.h*r.v, l.un, r.un, speed), 0
    };
    if (y) f.hv += p;
    else f.hu += p;
    return f;
}

static void axis(const grid *g, const cell *s, size_t i, bool y,
                 double dt, cell *out)
{
    size_t stride = y ? g->nx : 1;
    size_t count = y ? g->ny : g->nx;
    size_t pos = i/stride % count;
    cell wall = s[i];
    if (y) wall.hv = -wall.hv;
    else wall.hu = -wall.hu;
    cell left = face(s[i], pos ? s[i-stride] : wall, y, true, g->gravity);
    cell right = face(s[i], pos+1 < count ? s[i+stride] : wall, y, false, g->gravity);
    double w = dt/(y ? g->dy : g->dx);
    out->h += w*(left.h-right.h);
    out->hu += w*(left.hu-right.hu);
    out->hv += w*(left.hv-right.hv);
}

static void advance(const grid *g, const cell *s, cell *out, double dt)
{
    for (size_t i = 0; i < g->nx*g->ny; ++i) {
        cell a = s[i];
        axis(g, s, i, false, dt, &a);
        axis(g, s, i, true, dt, &a);
        if (a.h <= 1e-12) a.hu = a.hv = 0;
        out[i] = a;
    }
}

static bool finish(const grid *g, cell *out, double dt)
{
    for (size_t i = 0; i < g->nx*g->ny; ++i) {
        cell a = g->cells[i];
        cell *b = &out[i];
        b->h = 0.5*(a.h+b->h);
        b->hu = 0.5*(a.hu+b->hu);
        b->hv = 0.5*(a.hv+b->hv);
        if (b->h <= 1e-12) b->hu = b->hv = 0;
        else if (g->manning > 0) {
            double k = g->gravity*g->manning*g->manning;
            double drag = k*hypot(b->hu,b->hv)/pow(b->h, 7.0/3.0);
            b->hu /= 1 + dt*drag;
            b->hv /= 1 + dt*drag;
        }
        if (!physical(*b)) return false;
    }
    return true;
}

double zhydro_step(const grid *g, double max_dt)
{
    if (!valid(g) || !isfinite(max_dt) || max_dt <= 0) return 0;
    size_t n = g->nx*g->ny;
    cell *stage = g->work, *out = stage+n;
    double dt = limit(g, g->cells, max_dt);
    while (dt > 0) {
        advance(g, g->cells, stage, dt);
        double bound = limit(g, stage, dt);
        if (bound < dt) {
            dt = fmin(0.8*dt, bound);
            continue;
        }
        advance(g, stage, out, dt);
        if (!finish(g, out, dt)) return 0;
        memcpy(g->cells, out, n*sizeof(cell));
        return dt;
    }
    return 0;
}

static bool adjacent(const grid *g, size_t i, size_t j)
{
    size_t distance = i > j ? i-j : j-i;
    return distance == g->nx || (distance == 1 && i/g->nx == j/g->nx);
}

bool zhydro_wake(const grid *g, size_t i, size_t j, double depth, double u, double v)
{
    if (!valid(g) || i >= g->nx*g->ny || j >= g->nx*g->ny) return false;
    if (!adjacent(g, i, j)) return false;
    cell a = g->cells[i], b = g->cells[j];
    if (!physical(a) || !physical(b) || !(depth > 0 && depth <= a.h)) return false;
    if (!(fabs(u) <= 1e30 && fabs(v) <= 1e30)) return false;
    double ratio = (a.h-depth)/a.h;
    a.h -= depth;
    a.hu *= ratio;
    a.hv *= ratio;
    b.h += depth;
    b.hu += depth*u;
    b.hv += depth*v;
    if (!physical(a) || !physical(b)) return false;
    g->cells[i] = a;
    g->cells[j] = b;
    return true;
}
