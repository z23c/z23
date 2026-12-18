/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zphotometry/zphotometry.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define PI ZPHOTOMETRY_PI

static uint64_t digest = UINT64_C(14695981039346656037);

static void check(double actual, double expected, double tolerance)
{
    assert(fabs(actual - expected) < tolerance);
    uint64_t bits = (uint64_t)llround(actual * 1e8);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void units(void)
{
    double r = 3.75, lm = 850;
    check(zphotometry_point_lux(lm, r), lm / (4 * PI * r * r), 1e-12);
    check(zphotometry_lux(1, 1), 1, 1e-15);
    check(zphotometry_received_lm(80, 3), 240, 1e-12);
    check(zphotometry_cone_sr(PI), 2 * PI, 1e-12);
    check(zphotometry_cone_sr(2 * PI), 4 * PI, 1e-12);
    double sr = zphotometry_cone_sr(2 * PI / 3);
    check(sr, PI, 1e-12);
    check(zphotometry_cd(100 * PI, sr), 100, 1e-12);
    check(zphotometry_lm(100, sr), 100 * PI, 1e-12);
    check(zphotometry_ray_lux(100, 2, 0.5), 12.5, 1e-12);
    check(zphotometry_directional_lux(800, 0.5), 400, 1e-12);
    check(zphotometry_nits(30 * PI, 3), 10, 1e-12);
    check(zphotometry_area_lm(10, 3), 30 * PI, 1e-12);
    check(zphotometry_area_cd(10, 3, 0.5), 15, 1e-12);
}

static void webs(void)
{
    double theta[] = {0, PI};
    double phi[] = {0, PI / 2};
    double cd[] = {1, 1, 1, 1};
    zphotometry_web w = {2, 2, 4, theta, phi, cd};
    check(zphotometry_flux(&w), 4 * PI, 1e-12);
    double ramp[] = {0, 2, 4, 6};
    w.cd = ramp;
    check(zphotometry_sample(&w, PI / 4, PI / 4), 2, 1e-12);
    check(zphotometry_sample(&w, PI / 4, -3 * PI / 4), 2, 1e-12);
    check(zphotometry_sample(&w, PI, 2 * PI), 4, 1e-12);
    check(zphotometry_flux(&w), 12 * PI, 1e-12);
    theta[1] = PI / 2;
    w.cols = 1;
    w.cd = ramp;
    check(zphotometry_flux(&w), 8, 1e-12);
    check(zphotometry_sample(&w, PI, 1), 0, 1e-12);
    enum { count = 513 };
    double angles[count], cosine[count];
    for (size_t i = 0; i < count; ++i) {
        angles[i] = PI * i / (2 * (count - 1));
        cosine[i] = cos(angles[i]);
    }
    w = (zphotometry_web){count, 1, count, angles, phi, cosine};
    check(zphotometry_flux(&w), PI, 1e-4);
    check(zphotometry_sample(&w, PI / 4, 3), sqrt(0.5), 1e-12);
}

static void camera(void)
{
    zphotometry_exposure e;
    assert(zphotometry_camera(16, 0.01, 100, 0.65, &e));
    check(e.ev100, log2(256 * 100), 1e-12);
    check(e.ev100, 14.643856, 1e-6);
    check(e.max_nits, 30720, 1e-9);
    check(e.multiplier, 1 / (1.2 * exp2(e.ev100)), 1e-16);
    check(0.18 * 30720 * e.multiplier, 0.18, 1e-14);
    assert(zphotometry_camera(8, 0.01, 200, 0.5, &e));
    check(e.max_nits, 78.0 / (0.5 * 200) * 6400, 1e-10);
    assert(!zphotometry_camera(16, 0, 100, 0.65, &e));
    assert(!zphotometry_camera(DBL_MAX, 1, 100, 0.65, &e));
    assert(!zphotometry_camera(1, 1, NAN, 0.65, &e));
    assert(!zphotometry_camera(1, 1, 100, 0, &e));
    assert(!zphotometry_camera(1, 1, 100, 1, NULL));
    check(e.max_nits, 4992, 1e-10);
}

static void colors(void)
{
    zphotometry_rgb c;
    assert(zphotometry_cct(6504, &c));
    check(c.r, 1, 1e-2);
    check(c.g, 1, 1e-2);
    check(c.b, 1, 1e-2);
    assert(zphotometry_cct(2700, &c));
    assert(c.r > c.g && c.g > c.b);
    assert(zphotometry_cct(10000, &c));
    assert(c.b > c.g && c.g > c.r);
    assert(zphotometry_cct(1667, &c));
    assert(zphotometry_cct(25000, &c));
    assert(!zphotometry_cct(1666, &c));
    assert(!zphotometry_cct(25001, &c));
    assert(!zphotometry_cct(NAN, &c));
    assert(!zphotometry_cct(6504, NULL));
}

static void guards(void)
{
    assert(isnan(zphotometry_lm(DBL_MAX, 2)));
    assert(isnan(zphotometry_cd(1, 0)));
    assert(isnan(zphotometry_cone_sr(INFINITY)));
    assert(isnan(zphotometry_point_lux(1, 0)));
    assert(isnan(zphotometry_directional_lux(1, NAN)));
    assert(isnan(zphotometry_nits(1, -1)));
    assert(isnan(zphotometry_flux(NULL)));
    assert(isnan(zphotometry_sample(NULL, 0, 0)));
    double shared[] = {0, 1};
    zphotometry_web w = {2, 1, 2, shared, shared, shared};
    check(zphotometry_sample(&w, 0.5, 0), 0.5, 1e-12);
    assert(shared[0] == 0 && shared[1] == 1);
    assert(isnan(zphotometry_sample(&w, NAN, 0)));
    assert(isnan(zphotometry_sample(&w, 0, INFINITY)));
    w.capacity = 1;
    assert(isnan(zphotometry_flux(&w)));
    assert(isnan(zphotometry_sample(&w, 0, 0)));
    w.capacity = 2;
    w.cd = (double[]){1, NAN};
    assert(isnan(zphotometry_flux(&w)));
    w.cd = (double[]){DBL_MAX, DBL_MAX};
    assert(isnan(zphotometry_flux(&w)));
    w.cd = NULL;
    assert(isnan(zphotometry_flux(&w)));
    w.cd = shared;
    w.rows = SIZE_MAX;
    assert(isnan(zphotometry_flux(&w)));
    w.rows = 2;
    shared[1] = 0;
    assert(isnan(zphotometry_flux(&w)));
}

int main(void)
{
    units();
    webs();
    camera();
    colors();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
