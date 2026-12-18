/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinsss/zskinsss.h"
#include <inttypes.h>
#include <stdio.h>

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>

static const double pi = 3.14159265358979323846;
static const zskinsss_rgb skin = {{1.2, 0.5, 0.2}};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t value = (uint64_t)llround(x * 1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void radial(double d)
{
    const double a = 0.73, dr = 60 * d / 24000;
    double area = 0;
    zskinsss_radial p;
    assert(zskinsss_eval(0, d, a, &p));
    assert(isinf(p.profile) && p.cdf == 0 && p.pdf == 0.5 / d);
    for (int i = 0; i < 24000; ++i) {
        double r = (i + 0.5) * dr;
        assert(zskinsss_eval(r, d, a, &p));
        area += 2 * pi * r * p.profile * dr;
    }
    assert(fabs(area - a) < 1e-5);
    record(area);
    for (int i = 0; i < 1000; ++i) {
        double u = i / 1000.0, r;
        assert(zskinsss_sample(u, d, &r));
        assert(zskinsss_eval(r, d, a, &p));
        assert(fabs(p.cdf - u) < 1e-14);
        double x = r / d;
        assert(fabs(p.pdf * d - (exp(-x) + exp(-x / 3)) / 4) < 1e-14);
        record(x);
    }
}

static void curve(void)
{
    zskinsss_rgb v;
    assert(zskinsss_lookup(0, 0.12, skin, &v));
    assert(v.c[0] > v.c[1] && v.c[1] > v.c[2] && v.c[2] > 0);
    for (int c = 0; c < 3; ++c) record(v.c[c]);
    for (int i = -10; i <= 10; ++i) {
        double nl = i / 10.0;
        assert(zskinsss_lookup(nl, 1e-10, skin, &v));
        for (int c = 0; c < 3; ++c)
            assert(fabs(v.c[c] - fmax(0, nl)) < 1e-9);
    }
}

static void filter(void)
{
    zskinsss_rgb w[13], src[25], tmp[25], dst[25];
    double z[25] = {0};
    assert(zskinsss_kernel(skin, 0.4, 13, w, 13));
    for (int c = 0; c < 3; ++c) {
        double sum = 0;
        for (int i = 0; i < 13; ++i) {
            assert(w[i].c[c] == w[12-i].c[c] && w[i].c[c] >= 0);
            sum += w[i].c[c];
            record(w[i].c[c]);
        }
        assert(fabs(sum - 1) < 1e-12);
    }
    for (int i = 0; i < 25; ++i) src[i] = (zskinsss_rgb){{0.77, 0.43, 0.23}};
    assert(zskinsss_blur(src, z, 5, 5, 25, w, 13, 0.1, tmp, dst));
    for (int i = 0; i < 25; ++i)
        for (int c = 0; c < 3; ++c) assert(src[i].c[c] == dst[i].c[c]);
    src[12] = (zskinsss_rgb){0};
    assert(zskinsss_blur(src, z, 5, 5, 25, w, 13, 0.1, tmp, dst));
    assert(dst[6].c[0] < src[6].c[0] && dst[12].c[0] > 0);
    z[12] = 1;
    assert(zskinsss_blur(src, z, 5, 5, 25, w, 13, 0.1, tmp, dst));
    assert(dst[6].c[0] == src[6].c[0] && dst[12].c[0] == 0);
}

static void energy(double nv, double weight)
{
    zskinsss_surface s = {0.12, 0.4, weight, 0.03};
    double sum = 0;
    for (int i = 0; i < 256; ++i) {
        double nl = (i + 0.5) / 256;
        for (int j = 0; j < 256; ++j) {
            zskinsss_brdf b;
            double cp = cos(pi * (j + 0.5) / 256);
            assert(zskinsss_shade(s, nv, nl, cp, 1, &b));
            assert(b.diffuse >= 0 && b.specular > 0);
            sum += (b.diffuse + b.specular) * nl;
        }
    }
    double reflected = 2 * pi * sum / (256 * 256);
    assert(reflected > 0 && reflected <= 1);
    record(reflected);
}

static void normal_incidence(void)
{
    zskinsss_surface s = {0.125, 0.5, 0.25, 0.04};
    zskinsss_brdf b;
    assert(zskinsss_shade(s, 1, 1, 0, 1, &b));
    double expected = s.f0 * (0.25 * 64 + 0.75 * 4) / (4 * pi);
    assert(fabs(b.specular - expected) < 1e-14);
    assert(b.diffuse > 0 && b.diffuse < 1 / pi);
    s.f0 = 1;
    assert(zskinsss_shade(s, 1, 1, 0, 1, &b) && b.diffuse == 0);
}

static void guards(void)
{
    double r, z[4] = {0};
    zskinsss_rgb w[3], src[5] = {0}, tmp[4], dst[4];
    zskinsss_radial p;
    zskinsss_brdf b;
    zskinsss_surface s = {0.1, 0.4, 0.3, 0.03};
    assert(!zskinsss_eval(1, 0, 1, &p));
    assert(!zskinsss_eval(1, 1, NAN, &p));
    assert(!zskinsss_eval(1, 1, 1, NULL));
    assert(!zskinsss_sample(1, 1, &r));
    assert(!zskinsss_sample(0.9, DBL_MAX, &r));
    assert(!zskinsss_lookup(0, DBL_MAX, skin, w));
    assert(!zskinsss_lookup(NAN, 0, skin, w));
    assert(!zskinsss_kernel(skin, 1, 3, w, 2));
    assert(!zskinsss_kernel(skin, 1, SIZE_MAX, w, SIZE_MAX));
    assert(!zskinsss_kernel(skin, 1, 2, w, 3));
    assert(!zskinsss_shade(s, NAN, 1, 1, 1, &b));
    assert(!zskinsss_shade(s, 1, 1, 1, 1, NULL));
    assert(zskinsss_kernel(skin, 1, 3, w, 3));
    assert(!zskinsss_blur(src, z, 2, 2, 3, w, 3, 0, tmp, dst));
    assert(!zskinsss_blur(src, z, 2, 2, 4, w, 3, 0, tmp, src + 1));
    assert(!zskinsss_blur(src, z, SIZE_MAX, 2, 4, w, 3, 0, tmp, dst));
    assert(!zskinsss_blur(src, NULL, 2, 2, 4, w, 3, 0, tmp, dst));
    z[3] = NAN;
    assert(!zskinsss_blur(src, z, 2, 2, 4, w, 3, 0, tmp, dst));
}

int main(void)
{
    radial(1e-90);
    radial(0.37);
    radial(1.8);
    radial(1e90);
    curve();
    filter();
    energy(0.1, 0);
    energy(0.6, 0.3);
    energy(1, 1);
    normal_incidence();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
