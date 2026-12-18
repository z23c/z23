/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspectral/zspectral.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t bits = (uint64_t)llround(x * 1e6);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void blackbody(void)
{
    for (int t = 2500; t <= 10000; t += 250) {
        int peak = 200;
        for (int nm = 201; nm <= 1400; ++nm)
            if (zs_planck(nm, t) > zs_planck(peak, t)) peak = nm;
        assert(fabs(peak * 1e-9 * t / 2.89777e-3 - 1) < .01);
        record(peak);
    }
    assert(fabs(zs_planck(500, 5000) / 1.210719059e13 - 1) < 1e-8);
}

static double square(double x)
{
    return x * x;
}

static void films(void)
{
    for (int i = 0; i <= 100; ++i) {
        double u = i / 100.;
        double v = sqrt(1 - (1 - u * u) / 2.25);
        double rs = square((u - 1.5 * v) / (u + 1.5 * v));
        double rp = square((1.5 * u - v) / (1.5 * u + v));
        assert(fabs(zs_film(550, 0, 1.33, 1.5, u) - .5 * (rs + rp)) < 1e-14);
        for (int nm = 380; nm <= 780; nm += 5) {
            double r = zs_film(nm, 310, 1.33, 1, u);
            assert(r >= 0 && r <= 1);
        }
    }
    double q = 550 / (4 * 1.5);
    double high = zs_film(550, q, 1.5, 1, 1);
    assert(fabs(high - square(1.25 / 3.25)) < 1e-14);
    assert(zs_film(550, 2 * q, 1.5, 1, 1) < 1e-28);
    assert(zs_film(550, q, 1.5, 2.25, 1) < 1e-28);
    for (int i = -1; i <= 1; i += 2) {
        assert(zs_film(550, q + i, 1.5, 1, 1) < high);
        assert(zs_film(550, q + i, 1.5, 2.25, 1) > 0);
    }
    record(high);
}

static void dispersion(void)
{
    const double ref[] = {1.51679844, 1.62003683, 2.41748087};
    for (int g = 0; g < 3; ++g) {
        assert(fabs(zs_sellmeier(587.6, g) - ref[g]) < 1e-8);
        for (int nm = 381; nm <= 780; ++nm) {
            double n = zs_sellmeier(nm, g);
            assert(n < zs_sellmeier(nm - 1, g));
            assert(zs_cauchy(nm, g) < zs_cauchy(nm - 1, g));
            assert(fabs(n - zs_cauchy(nm, g)) < .001);
            record(n);
        }
    }
}

static void colors(void)
{
    double xyz[3];
    assert(zs_cie(555, xyz) && fabs(xyz[1] - 1) < .005);
    for (int space = ZS_SRGB; space <= ZS_REC2020; ++space) {
        double white[] = {1, 1, 1};
        assert(zs_convert(space, ZS_XYZ, white, xyz));
        assert(fabs(xyz[0] - .3127 / .329) < 1e-13);
        assert(fabs(xyz[1] - 1) < 1e-13);
        assert(fabs(xyz[2] - .3583 / .329) < 1e-13);
    }
    for (int i = 0; i < 3; ++i) {
        double v[3] = {0};
        v[i] = 1;
        assert(zs_convert(ZS_XYZ, ZS_SRGB, v, v));
        record(v[0]);
        assert(zs_convert(ZS_SRGB, ZS_REC2020, v, v));
        assert(zs_convert(ZS_REC2020, ZS_XYZ, v, v));
        for (int j = 0; j < 3; ++j) assert(fabs(v[j] - (i == j)) < 1e-10);
    }
}

static void transport(void)
{
    for (int k = 0; k < 400; ++k) {
        double nm[4], v[] = {.1, .3, .5, .7};
        assert(zs_sample(k / 400., nm));
        for (int i = 0; i < 4; ++i)
            assert(fabs(nm[i] - (380 + (k + 100 * i) % 400)) < 1e-12);
        zs_space space = k % 2 ? ZS_SRGB : ZS_REC2020;
        assert(zs_encode(nm, v, space, v));
        assert(fabs(v[3] - 160) < 1e-12);
        record(v[1]);
        assert(zs_decode(nm, v, space, v));
        for (int i = 0; i < 4; ++i) assert(fabs(v[i] - (.1 + .2 * i)) < 1e-10);
        assert(fabs(100 * (v[0] + v[1] + v[2] + v[3]) - 160) < 1e-10);
    }
}

static void invalid(void)
{
    double v[] = {1, 2, 3, 4}, nm[4];
    assert(!zs_sample(0, NULL));
    assert(!zs_sample(NAN, v));
    assert(!zs_sample(1, v));
    assert(zs_sample(nextafter(1, 0), nm) && nm[0] < 780);
    assert(!zs_cie(500, NULL));
    assert(!zs_cie(NAN, v));
    assert(!zs_convert(ZS_XYZ, ZS_SRGB, NULL, v));
    assert(!zs_convert(ZS_XYZ, ZS_SRGB, v, NULL));
    assert(!zs_convert(99, ZS_XYZ, v, v));
    assert(!zs_encode(NULL, v, ZS_XYZ, v));
    assert(!zs_decode(nm, NULL, ZS_XYZ, v));
    double same[] = {500, 500, 500, 500};
    assert(!zs_decode(same, v, ZS_XYZ, v));
    v[2] = DBL_MAX;
    assert(!zs_convert(ZS_XYZ, ZS_SRGB, v, v));
    assert(!zs_encode(nm, v, ZS_XYZ, v));
    v[2] = NAN;
    assert(!zs_decode(nm, v, ZS_XYZ, v));
    assert(v[0] == 1 && v[1] == 2 && isnan(v[2]) && v[3] == 4);
    assert(isnan(zs_planck(500, DBL_MAX)));
    assert(isnan(zs_planck(NAN, 5000)));
    assert(isnan(zs_sellmeier(500, -1)));
    assert(isnan(zs_cauchy(INFINITY, ZS_CROWN)));
    assert(isnan(zs_film(550, DBL_MAX, 1.5, 1, 1)));
    assert(isnan(zs_film(550, 50, 1.5, 1, NAN)));
}

int main(void)
{
    blackbody();
    films();
    dispersion();
    colors();
    transport();
    invalid();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
