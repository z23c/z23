/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfire/zfire.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t v = (uint64_t)llround(x * 1e6);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (v & 255)) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static zfire_cell advance(zfire_grid g, zfire_cell c, double dt)
{
    zfire_cell out;
    assert(zfire_step(g, dt, &c, 1, &out, 1));
    return out;
}

static void box(void)
{
    zfire_grid g = zfire_defaults(1, 1, 1);
    g.cooling = g.gravity = 0;
    g.cp = 1024;
    g.heat = 33554432;
    for (int i = 0; i < 2; ++i) {
        zfire_cell c = {.temperature = 1500, .fuel = 0.0625,
                        .oxygen = i ? 0.25 : 0.09375};
        zfire_cell b = advance(g, c, 1);
        assert(b.fuel >= 0 && b.oxygen >= 0);
        assert(i ? b.fuel == 0 && b.oxygen > 0 : b.oxygen == 0 && b.fuel > 0);
        assert(fabs(g.cp * (b.temperature - c.temperature)
                    + g.heat * (b.fuel - c.fuel)) < 1e-10);
        assert(b.soot == g.soot_yield * (c.fuel - b.fuel));
        zfire_cell end = advance(g, b, 1);
        assert(end.temperature == b.temperature && end.soot == b.soot);
        assert(end.fuel == b.fuel && end.oxygen == b.oxygen);
        record(b.temperature);
    }
    zfire_cell c = {.temperature = 749, .fuel = 0.1, .oxygen = 0.2};
    assert(advance(g, c, 1).fuel == c.fuel);
    c.temperature = g.ignition;
    double expected = 0.001 * g.prefactor * 0.02 * exp(-80000 / (8.31446261815324 * 750));
    zfire_cell b = advance(g, c, 0.001);
    assert(fabs(c.fuel - b.fuel - expected) < 1e-15);
    assert(fabs(c.oxygen - b.oxygen - 3 * expected) < 1e-15);
}

static double integral(double t)
{
    double total = 0, step = log(1e8 / 10) / 4096;
    for (int i = 0; i < 4096; ++i) {
        double nm = 10 * exp((i + 0.5) * step);
        total += zfire_planck(t, nm) * nm * 1e-9 * step;
    }
    return total * 3.141592653589793;
}

static void spectrum(void)
{
    double last = 0, peak = INFINITY, ratio = 0, previous = -1;
    for (int t = 1000; t <= 4000; t *= 2) {
        double power = integral(t), nm = zfire_peak_nm(t);
        assert(fabs(power / zfire_exitance(t) - 1) < 2e-10);
        if (last > 0)
            assert(fabs(power / last - 16) < 1e-8);
        assert(nm < peak);
        assert(zfire_planck(t, nm) > zfire_planck(t, nm - 1));
        assert(zfire_planck(t, nm) > zfire_planck(t, nm + 1));
        double blue_red = zfire_planck(t, 450) / zfire_planck(t, 650);
        assert(blue_red > ratio);
        zfire_rgb rgb, half;
        assert(zfire_emission(t, 100, &rgb));
        assert(zfire_emission(t, log(2), &half));
        assert(rgb.red > 0 && fabs(half.red / rgb.red - 0.5) < 1e-14);
        assert(rgb.blue / rgb.red > previous);
        previous = rgb.blue / rgb.red;
        peak = nm;
        last = power;
        ratio = blue_red;
        record(rgb.red);
        record(rgb.blue);
    }
    zfire_rgb clear;
    assert(zfire_emission(3000, 0, &clear));
    assert(clear.red == 0 && clear.green == 0 && clear.blue == 0);
    assert(zfire_planck(1e6, 0.01893) > DBL_MIN);
}

static void chromaticity(void)
{
    zfire_rgb c;
    assert(zfire_emission(2856, 10, &c));
    double x = 0.4124564*c.red + 0.3575761*c.green + 0.1804375*c.blue;
    double y = 0.2126729*c.red + 0.7151522*c.green + 0.0721750*c.blue;
    double z = 0.0193339*c.red + 0.1191920*c.green + 0.9503041*c.blue;
    assert(fabs(x / (x+y+z) - 0.44757) < 0.0002);
    assert(fabs(y / (x+y+z) - 0.40745) < 0.0002);
}

static void plume(void)
{
    zfire_grid g = zfire_defaults(1, 1, 1);
    zfire_cell c = {.temperature = 1500};
    for (int i = 0; i < 50; ++i) {
        zfire_cell b = advance(g, c, 0.01);
        assert(b.temperature < c.temperature && b.temperature > g.ambient);
        double loss = 0.01 * g.cooling * (zfire_exitance(c.temperature)
                                          - zfire_exitance(g.ambient));
        assert(fabs(c.temperature - b.temperature - loss) < 1e-12);
        assert(b.velocity[1] > c.velocity[1]);
        assert(b.velocity[0] == 0 && b.velocity[2] == 0);
        c = b;
        record(c.temperature);
        record(c.velocity[1]);
    }
}

static void rise(void)
{
    zfire_grid g = zfire_defaults(3, 3, 1);
    zfire_cell a[9], b[9];
    for (int i = 0; i < 9; ++i)
        a[i] = (zfire_cell){.temperature = 300};
    a[4].temperature = 1200;
    assert(zfire_step(g, 0.01, a, 9, b, 9));
    assert(b[4].velocity[1] > 0);
    assert(zfire_step(g, 0.01, b, 9, a, 9));
    assert(a[7].temperature > a[1].temperature);
    assert(a[7].temperature > g.ambient);
}

static void transport(void)
{
    zfire_cell a[27], b[27];
    zfire_grid g = zfire_defaults(3, 3, 3);
    g.spacing = 1;
    g.gravity = g.cooling = 0;
    for (int i = 0; i < 27; ++i)
        a[i] = (zfire_cell){.temperature = 300, .velocity = {1, 1, 1}};
    a[0] = (zfire_cell){0.25, 0.5, 700, 0.125, {1, 1, 1}};
    assert(zfire_step(g, 0.5, a, 27, b, 27));
    assert(b[13].temperature == 350 && b[13].soot == 0.015625);
    assert(b[13].fuel == 0.03125 && b[13].oxygen == 0.0625);
    assert(b[1].velocity[0] > 1 && b[9].velocity[2] > 1);
    g.nz = 1;
    assert(zfire_step(g, 0.5, a, 9, b, 9));
    assert(b[4].temperature == 400);
    g.expansion = 0;
    for (int i = 0; i < 9; ++i)
        a[i].velocity[1] = i % 3 == 2 ? 3 : 0;
    assert(zfire_step(g, 0.1, a, 9, b, 9));
    assert(b[4].velocity[1] < 0);
    record(b[4].velocity[1]);
}

static void guards(void)
{
    zfire_grid g = zfire_defaults(2, 1, 1);
    zfire_cell a[4] = {{.temperature = 1200}, {.temperature = 300}};
    assert(!zfire_step(g, 1, NULL, 2, a, 2));
    assert(!zfire_step(g, 1, a, 2, NULL, 2));
    assert(!zfire_step(g, 1, a, 2, a, 2));
    assert(!zfire_step(g, 1, a, 2, a + 1, 2));
    assert(!zfire_step(g, 1, a, 1, a + 2, 2));
    assert(!zfire_step(g, 1, a, 2, a + 2, 1));
    assert(!zfire_step(g, NAN, a, 2, a + 2, 2));
    assert(!zfire_step(g, -1, a, 2, a + 2, 2));
    assert(zfire_step(g, 0, a, 2, a + 2, 2));
    assert(a[2].temperature == 1200 && a[3].temperature == 300);
    g.cp = NAN;
    assert(!zfire_step(g, 1, a, 2, a + 2, 2));
    g.cp = 1100;
    a[1].fuel = NAN;
    assert(!zfire_step(g, 1, a, 2, a + 2, 2));
    a[1].fuel = 0;
    a[1].temperature = DBL_MAX;
    assert(!zfire_step(g, 1, a, 2, a + 2, 2));
    g.nx = SIZE_MAX;
    assert(!zfire_step(g, 1, a, SIZE_MAX, a + 2, SIZE_MAX));
    g.ny = 2;
    assert(!zfire_step(g, 1, a, SIZE_MAX, a + 2, SIZE_MAX));
}

int main(void)
{
    box();
    spectrum();
    chromaticity();
    plume();
    rise();
    transport();
    guards();
    zfire_rgb out;
    assert(!zfire_emission(DBL_MAX, 1, &out));
    assert(!zfire_emission(3000, NAN, &out));
    assert(!zfire_emission(3000, 1, NULL));
    assert(isnan(zfire_planck(1000, 0)));
    assert(isnan(zfire_exitance(INFINITY)));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
