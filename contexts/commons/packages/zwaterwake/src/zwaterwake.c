/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwaterwake/zwaterwake.h"
#include <math.h>
#include <stdint.h>

static bool scale_ok(double x)
{
    return x >= 1e-30 && x <= 1e30;
}

static bool shape_ok(zw_grid g)
{
    if (!g.cells || g.width < 2 || g.height < 2 ||
        g.width > SIZE_MAX / sizeof(zw_cell) / g.height) return false;
    size_t n = g.width * g.height;
    return n <= g.capacity && (uintptr_t)g.cells <= UINTPTR_MAX - n * sizeof(zw_cell)
        && g.sponge <= (g.width - 1) / 2 && g.sponge <= (g.height - 1) / 2
        && scale_ok(g.dx) && scale_ok(g.dt) && scale_ok(g.gravity);
}

static bool valid(zw_grid g)
{
    if (!shape_ok(g)) return false;
    double height = 0, flow = 0, depth = 0;
    for (size_t i = 0; i < g.width * g.height; ++i) {
        zw_cell c = g.cells[i];
        if (!scale_ok(c.depth) || !(fabs(c.eta) <= 1e60) ||
            !(fabs(c.qx) <= 1e100) || !(fabs(c.qy) <= 1e100)) return false;
        if (c.depth > depth) depth = c.depth;
        if (fabs(c.eta) > height) height = fabs(c.eta);
        if (fabs(c.qx) > flow) flow = fabs(c.qx);
        if (fabs(c.qy) > flow) flow = fabs(c.qy);
    }
    if (sqrt(g.gravity * depth) * g.dt / g.dx > 0x1.6a09e667f3bcdp-1)
        return false;
    /* Bound the next face flux and four-face divergence before writing. */
    double ratio = g.dt / g.dx;
    double next = flow + 2 * ratio * g.gravity * depth * height;
    return next < 1e100 && height + 4 * ratio * next < 1e60;
}

static double damping(zw_grid g, size_t x, size_t y)
{
    size_t d = x < y ? x : y;
    if (g.width - 1 - x < d) d = g.width - 1 - x;
    if (g.height - 1 - y < d) d = g.height - 1 - y;
    if (d >= g.sponge) return 1;
    double r = 1 - (double)d / g.sponge;
    double c = sqrt(g.gravity * g.cells[y * g.width + x].depth);
    return exp(-10 * r * r * c * g.dt / (g.dx * g.sponge));
}

static double flux(zw_cell a, zw_cell b, double q, double k)
{
    return q - k * (a.depth + b.depth) * (b.eta - a.eta);
}

bool zw_step(zw_grid g)
{
    if (!valid(g)) return false;
    double ratio = g.dt / g.dx;
    double k = 0.5 * g.gravity * ratio;
    for (size_t y = 0; y < g.height; ++y) {
        for (size_t x = 0; x < g.width; ++x) {
            zw_cell *p = g.cells + y * g.width + x;
            double a = damping(g, x, y);
            p->qx = x + 1 < g.width ? a * flux(*p, p[1], p->qx, k) : 0;
            p->qy = y + 1 < g.height ? a * flux(*p, p[g.width], p->qy, k) : 0;
        }
    }
    for (size_t y = 0; y < g.height; ++y) {
        for (size_t x = 0; x < g.width; ++x) {
            size_t i = y * g.width + x;
            zw_cell *p = g.cells + i;
            double div = (p->qx - (x ? p[-1].qx : 0))
                       + (p->qy - (y ? g.cells[i - g.width].qy : 0));
            p->eta = damping(g, x, y) * (p->eta - ratio * div);
        }
    }
    return true;
}

static bool hull_ok(zw_hull h)
{
    return isfinite(h.heading) && fabs(h.x) <= 1e60 && fabs(h.y) <= 1e60
        && h.speed >= 0 && h.speed <= 1e30;
}

typedef struct {
    zw_cell *a, *b;
    double u, v;
} patch;

static bool locate(zw_grid g, zw_hull h, patch *p)
{
    if (!shape_ok(g) || !hull_ok(h)) return false;
    double x = h.x / g.dx, y = h.y / g.dx;
    if (x < 0 || y < 0 || x > g.width - 1 || y > g.height - 1) return false;
    size_t i = (size_t)x, j = (size_t)y;
    if (i >= g.width - 1) i = g.width - 2;
    if (j >= g.height - 1) j = g.height - 2;
    zw_cell *a = g.cells + j * g.width + i;
    *p = (patch){a, a + g.width, x - i, y - j};
    return true;
}

static bool heights_ok(patch p)
{
    return fabs(p.a[0].eta) <= 1e60 && fabs(p.a[1].eta) <= 1e60 &&
           fabs(p.b[0].eta) <= 1e60 && fabs(p.b[1].eta) <= 1e60;
}

bool zw_stamp(zw_grid g, zw_hull h, double volume)
{
    patch p;
    if (!locate(g, h, &p) || !heights_ok(p) || !(fabs(volume) <= 1e30))
        return false;
    double z = volume / (g.dx * g.dx);
    double high = fmax(fabs(p.a[0].eta), fabs(p.a[1].eta));
    high = fmax(high, fmax(fabs(p.b[0].eta), fabs(p.b[1].eta)));
    if (high + fabs(z) >= 1e60) return false;
    p.a[0].eta += z * (1 - p.u) * (1 - p.v);
    p.a[1].eta += z * p.u * (1 - p.v);
    p.b[0].eta += z * (1 - p.u) * p.v;
    p.b[1].eta += z * p.u * p.v;
    return true;
}

static double mix(double a, double b, double t)
{
    return a + t * (b - a);
}

static bool sample_ok(zw_grid g, patch p, zw_sample *out)
{
    uintptr_t s = (uintptr_t)out, base = (uintptr_t)g.cells;
    if (s < base ? base - s < sizeof(*out) :
        s - base < g.width * g.height * sizeof(zw_cell)) return false;
    size_t i = (size_t)(p.a - g.cells);
    if (p.u == 0 && i % g.width &&
        !heights_ok((patch){p.a-1, p.b-1, 0, 0})) return false;
    if (p.v == 0 && i >= g.width &&
        !heights_ok((patch){p.a-g.width, p.a, 0, 0})) return false;
    return heights_ok(p);
}

bool zw_measure(zw_grid g, zw_hull h, double volume, double density, zw_sample *out)
{
    patch p;
    if (!out || !locate(g, h, &p) || !sample_ok(g, p, out) ||
        !(volume >= 0 && volume <= 1e30) || !scale_ok(density)) return false;
    double a = p.a[0].eta, b = p.a[1].eta, c = p.b[0].eta, d = p.b[1].eta;
    double sx = mix(b - a, d - c, p.v) / g.dx;
    double sy = mix(c - a, d - b, p.u) / g.dx;
    /* Average the two derivatives at interior interpolation knots. */
    size_t index = (size_t)(p.a - g.cells);
    if (p.u == 0 && index % g.width) {
        sx = mix(b - p.a[-1].eta, d - p.b[-1].eta, p.v) / (2 * g.dx);
    }
    if (p.v == 0 && index >= g.width) {
        zw_cell *prev = p.a - g.width;
        sy = mix(c - prev[0].eta, d - prev[1].eta, p.u) / (2 * g.dx);
    }
    double n = sqrt(1 + sx * sx + sy * sy);
    double cs = cos(h.heading), sn = sin(h.heading);
    double forward = cs * sx + sn * sy, port = cs * sy - sn * sx;
    double drag = h.speed > 0 ? density * volume * g.gravity * fmax(0, forward) : 0;
    *out = (zw_sample){mix(mix(a, b, p.u), mix(c, d, p.u), p.v),
                       sx, sy, -sx/n, -sy/n, 1/n, atan(forward), atan(port), drag};
    return true;
}

/* Stationary directions solve 2 r t^2 - t + r = 0, t = tan(theta). */
bool zw_kelvin(zw_hull h, double gravity, double amplitude,
               double x, double y, double *out)
{
    if (!out || !hull_ok(h) || !scale_ok(gravity) || !scale_ok(h.speed)
        || !(fabs(amplitude) <= 1e60) || !(fabs(x) <= 1e60)
        || !(fabs(y) <= 1e60)) return false;
    double cs = cos(h.heading), sn = sin(h.heading);
    double aft = (h.x - x) * cs + (h.y - y) * sn;
    double side = fabs((x - h.x) * sn - (y - h.y) * cs);
    if (aft <= 0 || side > aft / sqrt(8.0)) {
        *out = 0;
        return true;
    }
    double r = side / aft, w = sqrt(8.0) * r;
    double root = sqrt(fmax(0, 1 - w*w));
    double t = 2*r / (1 + root);
    double phase = gravity / (h.speed * h.speed) * aft;
    double transverse = cos(phase * sqrt(1 + t*t) * (1 - r*t));
    double divergent = 0;
    if (r > 1e-100) {
        double u = (1 + root) / (4*r);
        divergent = cos(phase * sqrt(1 + u*u) * (1 - r*u));
    }
    *out = amplitude * (transverse + w * divergent) / 2;
    return true;
}
