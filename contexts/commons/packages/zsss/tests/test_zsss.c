/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsss/zsss.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t v = (uint64_t)llround(value * 1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static void energy(void)
{
    assert(fabs(zsss_scale(0.8) - 1.1) < 1e-15);
    assert(fabs(zsss_scale(0.2) - 2.96) < 1e-15);
    for (int i = 10; i <= 99; ++i) {
        double a = i / 100.0, d = 1 / zsss_scale(a);
        double area = 0;
        /* r = d*t/(1-t) maps the entire radial domain onto a unit interval. */
        for (int j = 0; j < 4096; ++j) {
            double t = (j + 0.5) / 4096, r = d * t / (1 - t);
            double jacobian = d / ((1 - t) * (1 - t));
            area += 2 * acos(-1) * r * zsss_profile(a, r, d) * jacobian / 4096;
        }
        assert(fabs(area - a) < 1e-4);
        record(area);
    }
}

static void sampling(void)
{
    double last = 0;
    for (int i = 1; i <= 10000; ++i) {
        double u = i / 10001.0, d = 0.37, r = zsss_sample(u, d);
        double f = 1 - 0.25 * exp(-r / d) - 0.75 * exp(-r / (3 * d));
        assert(r > last);
        assert(fabs(f - u) < 1e-10);
        assert(fabs(zsss_cdf(r, d) - u) < 1e-10);
        last = r;
        record(r);
    }
    assert(fabs(zsss_sample(1e-20, 1) - 2e-20) < 1e-34);
    double tail = nextafter(1, 0);
    assert(fabs(zsss_cdf(zsss_sample(tail, 2), 2) - tail) < 1e-15);
    assert(zsss_sample(0, 1) == 0);
    assert(zsss_cdf(0, 1) == 0);
}

enum { radius = 6, taps = radius + 1, side = 4 * radius + 1, n = side * side };
static const zsss_rgb skin = {{2, 0.8, 0.35}};
static const zsss_rgb white = {{1, 1, 1}};

static void fields(void)
{
    zsss_rgb w[taps], in[n], tmp[n], out[n];
    assert(zsss_kernel(w, taps, radius, skin));
    for (int c = 0; c < 3; ++c) {
        double sum = w[0].c[c];
        for (int i = 1; i < taps; ++i) sum += 2 * w[i].c[c];
        assert(fabs(sum - 1) < 1e-12);
    }
    for (int i = 0; i < n; ++i) in[i] = white;
    assert(zsss_filter(out, tmp, in, NULL, n, side, side, w, taps, 1));
    for (int i = 0; i < n; ++i) {
        for (int c = 0; c < 3; ++c) assert(fabs(out[i].c[c] - 1) < 1e-12);
        in[i] = (zsss_rgb){{0}};
    }
    in[n / 2] = white;
    assert(zsss_filter(out, tmp, in, NULL, n, side, side, w, taps, 1));
    double moment[3] = {0};
    for (int i = 0; i < n; ++i) {
        int x = i % side - side / 2, y = i / side - side / 2;
        for (int c = 0; c < 3; ++c) {
            moment[c] += (x*x + y*y) * out[i].c[c];
            record(out[i].c[c]);
        }
    }
    assert(moment[0] > moment[1] && moment[1] > moment[2]);
    assert(out[n / 2 + side + 1].c[0] > 0);
}

static void edge(void)
{
    zsss_rgb w[taps], in[2] = {white, {{0}}}, tmp[2], out[2];
    double z[] = {1, 101};
    assert(zsss_kernel(w, taps, radius, skin));
    assert(zsss_filter(out, tmp, in, NULL, 2, 2, 1, w, taps, 1));
    double bleed = out[1].c[0];
    assert(bleed > 0);
    assert(zsss_filter(out, tmp, in, z, 2, 2, 1, w, taps, 1));
    assert(out[1].c[0] == 0 && out[0].c[0] == 1);
    z[1] = 2;
    assert(zsss_filter(out, tmp, in, z, 2, 2, 1, w, taps, 1));
    assert(out[1].c[0] > 0 && out[1].c[0] < bleed);
    record(out[1].c[0]);
}

static void guards(void)
{
    zsss_rgb w[2], in[3] = {white, white, white}, tmp[2], out[2];
    assert(!zsss_kernel(NULL, 2, 1, skin));
    assert(!zsss_kernel(w, 1, 1, skin));
    assert(!zsss_kernel(w, SIZE_MAX, SIZE_MAX - 1, skin));
    assert(!zsss_kernel(w, 2, 1, (zsss_rgb){{1, NAN, 1}}));
    assert(!zsss_kernel(w, 2, 1, (zsss_rgb){{1, 1, 0}}));
    assert(zsss_kernel(w, 2, 1, skin));
    assert(!zsss_filter(NULL, tmp, in, NULL, 2, 2, 1, w, 2, 1));
    assert(!zsss_filter(out, tmp, in, NULL, 1, 2, 1, w, 2, 1));
    assert(!zsss_filter(out, tmp, in, NULL, SIZE_MAX, SIZE_MAX, 2, w, 2, 1));
    assert(!zsss_filter(in + 1, tmp, in, NULL, 2, 2, 1, w, 2, 1));
    assert(!zsss_filter(tmp, tmp, in, NULL, 2, 2, 1, w, 2, 1));
    in[0].c[1] = NAN;
    assert(!zsss_filter(out, tmp, in, NULL, 2, 2, 1, w, 2, 1));
}

int main(void)
{
    energy();
    sampling();
    fields();
    edge();
    guards();
    assert(isnan(zsss_scale(NAN)));
    assert(isnan(zsss_profile(1, 0, 1)));
    assert(isnan(zsss_profile(1, 1, 0)));
    assert(isnan(zsss_profile(1, DBL_MIN, DBL_MIN)));
    assert(isnan(zsss_cdf(1, 0)));
    assert(isnan(zsss_sample(1, 1)));
    assert(isnan(zsss_sample(0.9, DBL_MAX)));
    assert(isnan(zsss_transmission(NAN, 0)));
    assert(zsss_transmission(DBL_MAX, DBL_MAX) == 0);
    assert(zsss_transmission(1, 0) == 1);
    assert(fabs(zsss_transmission(log(2), 2) - 0.25) < 1e-15);
    record(zsss_transmission(0.4, 0.8));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
