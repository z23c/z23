/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbiomegen/zbiomegen.h"
#include <math.h>
#include <stdint.h>

static bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!a || !b || n > UINTPTR_MAX - x || m > UINTPTR_MAX - y) return false;
    return x < y ? y - x >= n : x - y >= m;
}

static bool bounded(double x, double lo, double hi)
{
    return isfinite(x) && x >= lo && x <= hi;
}

static bool valid(zb_grid g, void *out, size_t cap, size_t stride, bool single)
{
    if (!g.width || !g.rows || g.rows > SIZE_MAX / g.width) return false;
    size_t n = g.rows * g.width;
    if (n > g.capacity || (!single && n > cap) || n > SIZE_MAX / stride ||
        n > SIZE_MAX / sizeof(double) || n > UINT32_MAX) return false;
    if (!separate(g.height, n * sizeof(double), out, single ? stride : n * stride)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!bounded(g.height[i], -1e12, 1e12)) return false;
    return true;
}

static void relax(zb_grid g, double *delta, size_t i, size_t j, double talus)
{
    double d = g.height[i] - g.height[j];
    double transfer = copysign(fmax(0, fabs(d) - talus) * 0.125, d);
    delta[i] -= transfer;
    delta[j] += transfer;
}

bool zb_thermal(zb_grid g, double talus, double *delta, size_t capacity)
{
    if (!valid(g, delta, capacity, sizeof *delta, false) || !bounded(talus, 0, 2e12))
        return false;
    size_t n = g.width * g.rows;
    for (size_t i = 0; i < n; ++i) delta[i] = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i % g.width) relax(g, delta, i, i - 1, talus);
        if (i >= g.width) relax(g, delta, i, i - g.width, talus);
    }
    for (size_t i = 0; i < n; ++i) g.height[i] += delta[i];
    return true;
}

typedef struct {
    size_t i;
    double u, v, height, dx, dy;
} sample;

static sample surface(zb_grid g, double x, double y)
{
    size_t i = (size_t)y * g.width + (size_t)x;
    double u = x - (size_t)x, v = y - (size_t)y;
    double *a = g.height + i, *b = a + g.width;
    double top = (1-u)*a[0] + u*a[1], bottom = (1-u)*b[0] + u*b[1];
    return (sample){i, u, v, (1-v)*top + v*bottom,
                    (1-v)*(a[1]-a[0]) + v*(b[1]-b[0]), bottom-top};
}

static bool exchange(zb_grid g, sample s, double mass)
{
    double *a = g.height + s.i, *b = a + g.width;
    double next[] = {a[0] + mass*(1-s.u)*(1-s.v), a[1] + mass*s.u*(1-s.v),
                     b[0] + mass*(1-s.u)*s.v, b[1] + mass*s.u*s.v};
    for (int i = 0; i < 4; ++i)
        if (!bounded(next[i], -1e12, 1e12)) return false;
    a[0] = next[0];
    a[1] = next[1];
    b[0] = next[2];
    b[1] = next[3];
    return true;
}

static bool inside(zb_grid g, double x, double y)
{
    return x >= 0 && y >= 0 && x < g.width-1 && y < g.rows-1;
}

static bool advance(zb_grid g, zb_drop *d, zb_rates r)
{
    sample s = surface(g, d->x, d->y);
    double slope = hypot(s.dx, s.dy);
    if (slope == 0 || d->water == 0) return false;
    double x = d->x - s.dx/slope, y = d->y - s.dy/slope;
    if (!inside(g, x, y)) return false;
    double fall = s.height - surface(g, x, y).height;
    double capacity = fmax(fall, r.min_slope) * d->speed * d->water * r.capacity;
    double mass = d->sediment - capacity;
    if (fall <= 0)
        mass = fmin(d->sediment, -fall);
    else if (mass > 0)
        mass *= r.deposition;
    else
        mass = -fmin(fall, -mass * r.erosion);
    double speed = sqrt(fmax(0, d->speed*d->speed + 2*fall));
    if (speed > 1e12 || d->sediment-mass > 1e12 || !exchange(g, s, mass))
        return false;
    d->sediment -= mass;
    d->speed = speed;
    d->water *= 1-r.evaporation;
    d->x = x;
    d->y = y;
    return true;
}

static bool rates_ok(zb_rates r)
{
    return bounded(r.min_slope, 0, 1e12) && bounded(r.capacity, 0, 1e12) &&
           bounded(r.erosion, 0, 1) && bounded(r.deposition, 0, 1) &&
           bounded(r.evaporation, 0, 1);
}

bool zb_hydraulic(zb_grid g, zb_drop *d, zb_rates r, size_t steps)
{
    if (!rates_ok(r) || steps > UINT32_MAX || !d) return false;
    if (!valid(g, d, 0, sizeof *d, true))
        return false;
    if (!inside(g, d->x, d->y) || !bounded(d->speed, 0, 1e12) ||
        !bounded(d->water, 0, 1e12) || !bounded(d->sediment, 0, 1e12))
        return false;
    for (size_t i = 0; i < steps; ++i)
        if (!advance(g, d, r)) break;
    return true;
}

static size_t receiver(zb_grid g, size_t i)
{
    size_t x = i % g.width, y = i / g.width, best = i;
    double steepest = 0;
    for (size_t row = y ? y-1 : 0; row <= y+1 && row < g.rows; ++row) {
        for (size_t col = x ? x-1 : 0; col <= x+1 && col < g.width; ++col) {
            size_t j = row*g.width + col;
            double slope = g.height[i] - g.height[j];
            if (row != y && col != x) slope *= 0.7071067811865475244;
            if (slope > steepest) {
                best = j;
                steepest = slope;
            }
        }
    }
    return best;
}

bool zb_drain(zb_grid g, zb_flow *f, size_t capacity, size_t threshold)
{
    if (!threshold || !valid(g, f, capacity, sizeof *f, false)) return false;
    size_t n = g.width*g.rows, tail = 0;
    for (size_t i = 0; i < n; ++i)
        f[i] = (zb_flow){.downstream = receiver(g, i), .flux = 1};
    for (size_t i = 0; i < n; ++i)
        if (f[i].downstream != i) ++f[f[i].downstream].pending;
    for (size_t i = 0; i < n; ++i)
        if (!f[i].pending) f[tail++].order = i;
    for (size_t k = 0; k < tail; ++k) {
        size_t i = f[k].order, j = f[i].downstream;
        f[i].river = f[i].flux >= threshold;
        if (i == j) continue;
        f[j].flux += f[i].flux;
        if (!--f[j].pending) f[tail++].order = j;
    }
    return tail == n;
}

static double blend(double lo, double hi, double x)
{
    double t = fmin(1, fmax(0, (x-lo)/(hi-lo)));
    return t*t*(3-2*t);
}

static zb_climate biome(double h, double t, double rain)
{
    zb_climate c = {.temperature = t, .precipitation = rain};
    double *w = c.weight;
    double land = blend(-1, 1, h), inland = blend(1, 8, h);
    double alpine = blend(2500, 3500, h);
    w[ZB_OCEAN] = 1-land;
    w[ZB_BEACH] = land*(1-inland);
    w[ZB_ALPINE] = land*inland*alpine;
    double low = land*inland*(1-alpine);
    double thaw = blend(-6, 0, t), mild = blend(3, 10, t);
    w[ZB_TUNDRA] = low*(1-thaw);
    w[ZB_TAIGA] = low*thaw*(1-mild);
    double warm = low*thaw*mild;
    double moist = blend(150, 400, rain), wet = blend(600, 1000, rain);
    double tropical = blend(18, 24, t)*blend(1500, 2200, rain);
    w[ZB_DESERT] = warm*(1-moist);
    w[ZB_GRASSLAND] = warm*moist*(1-wet);
    w[ZB_FOREST] = warm*moist*wet*(1-tropical);
    w[ZB_RAINFOREST] = warm*moist*wet*tropical;
    for (int i = 1; i < ZB_COUNT; ++i)
        if (w[i] > w[c.dominant]) c.dominant = (zb_biome)i;
    return c;
}

bool zb_classify(zb_grid g, zb_climate *out, size_t capacity,
                 double north, double south, double rainfall)
{
    if (!bounded(north, -90, 90) || !bounded(south, -90, north) ||
        !bounded(rainfall, 0, 1e12) || !valid(g, out, capacity, sizeof *out, false))
        return false;
    for (size_t y = 0; y < g.rows; ++y) {
        double lat = north;
        if (g.rows > 1) lat += (south-north)*y/(g.rows-1);
        double pole = fabs(lat)/90, ridge = 0;
        for (size_t x = 0; x < g.width; ++x) {
            size_t i = y*g.width+x;
            double h = g.height[i], z = fmax(0, h);
            double t = 30 - 48*pole*pole - 0.0065*z;
            double shadow = fmax(0, ridge-z);
            double rain = rainfall*(1-0.6*pole)/(1+shadow/500);
            out[i] = biome(h, t, rain);
            ridge = h < 0 ? 0 : fmax(z, ridge*0.9);
        }
    }
    return true;
}
