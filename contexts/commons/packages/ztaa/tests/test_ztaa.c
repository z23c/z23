/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztaa/ztaa.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static const ztaa_config config = {8, 8, 2, false, {0, 0}, 1.6f, .01f, .1f, .94f};

static void record(double value)
{
    uint32_t q = (uint32_t)(value * 10000 + .5);
    for (int i = 0; i < 4; ++i) {
        digest = (digest ^ (q & 255)) * UINT64_C(1099511628211);
        q >>= 8;
    }
}

static void constant(ztaa_config p)
{
    size_t n = ztaa_count(p);
    assert(n == 16*p.scale_half*p.scale_half);
    ztaa_pixel a[64], h[2][256];
    for (int i = 0; i < 64; ++i)
        a[i] = (ztaa_pixel){{2.125f, .37f, 19.7f}, .5f, {.17f, -.23f}};
    for (unsigned t = 0; t < 16; ++t) {
        p.jitter = ztaa_jitter(t);
        assert(ztaa_resolve(p, a, 64, t ? h[1-t%2] : NULL, h[t%2], n));
        for (size_t i = 0; i < n; ++i)
            for (int k = 0; k < 3; ++k)
                assert(fabs(h[t%2][i].rgb[k] - a[0].rgb[k]) < 1e-5);
    }
}

static double rmse(const ztaa_pixel *h, int w)
{
    double sum = 0;
    for (int i = 0; i < w*w; ++i) {
        int d = i%w - i/w;
        double exact = d == 0 ? .5 : d > 0;
        double error = h[i].rgb[0] - exact;
        sum += error*error;
    }
    return sqrt(sum/(w*w));
}

static void diagonal(ztaa_config p)
{
    int w = 4*p.scale_half;
    ztaa_pixel a[64] = {0}, h[2][256];
    double first = 0;
    for (unsigned t = 0; t < 128; ++t) {
        p.jitter = ztaa_jitter(t);
        for (int i = 0; i < 64; ++i)
            a[i].rgb[0] = i%8 + p.jitter.x > i/8 + p.jitter.y;
        assert(ztaa_resolve(p, a, 64, t ? h[1-t%2] : NULL, h[t%2], 256));
        if (!t) first = rmse(h[0], w);
    }
    double last = rmse(h[1], w);
    assert(last < first);
    for (int i = 0; i < w*w; ++i) record(h[1][i].rgb[0]);
}

static void moving(bool reversed)
{
    ztaa_config p = config;
    p.reversed_z = reversed;
    ztaa_pixel a[64], h[2][64];
    for (unsigned t = 0; t < 6; ++t) {
        for (unsigned i = 0; i < 64; ++i) {
            bool object = i%8 >= t && i%8 < t+2;
            a[i] = (ztaa_pixel){{object, !object, 0}, object == reversed ? .8f : .2f,
                                {object ? -1 : 0, 0}};
        }
        assert(ztaa_resolve(p, a, 64, t ? h[1-t%2] : NULL, h[t%2], 64));
        for (int i = 0; i < 64; ++i)
            for (int k = 0; k < 3; ++k)
                assert(fabs(h[t%2][i].rgb[k] - a[i].rgb[k]) < 1e-6);
    }
}

static void reprojection(bool reversed)
{
    ztaa_config p = config;
    p.reversed_z = reversed;
    p.history_weight = 1;
    p.gamma = 10;
    ztaa_pixel a[64], h[64], out[64];
    for (int i = 0; i < 64; ++i)
        a[i] = h[i] = (ztaa_pixel){{i%8, 0, 0}, .5f, {0, 0}};
    a[18].depth = reversed ? .9f : .1f;
    a[18].motion.x = .5f;
    assert(ztaa_resolve(p, a, 64, h, out, 64));
    assert(fabs(out[27].rgb[0] - 3.5) < 1e-6);
    h[28].motion.x = 1;
    assert(ztaa_resolve(p, a, 64, h, out, 64));
    assert(out[27].rgb[0] == 3);
    h[28].motion.x = 0;
    h[28].depth = .8f;
    assert(ztaa_resolve(p, a, 64, h, out, 64));
    assert(out[27].rgb[0] == 3);
    h[28].depth = .5f;
    for (int i = 0; i < 64; ++i) a[i].rgb[0] = 1;
    assert(ztaa_resolve(p, a, 64, h, out, 64));
    assert(out[27].rgb[0] == 1);
}

static void ringing(void)
{
    ztaa_config p = config;
    p.history_weight = 1;
    p.gamma = 10;
    ztaa_pixel a[64], h[64], out[64];
    for (int i = 0; i < 64; ++i) {
        a[i] = (ztaa_pixel){{i%8, 0, 0}, .5f, {.5f, .5f}};
        h[i] = (ztaa_pixel){{1, 0, 0}, .5f, {.5f, .5f}};
    }
    h[26].rgb[0] = h[34].rgb[0] = 20;
    assert(ztaa_resolve(p, a, 64, h, out, 64));
    /* At half phase the left tap weighs -1/14, giving -5/14 before rolloff. */
    assert(fabs(out[27].rgb[0] - 7.0/38) < 1e-6);
}

static void impulse(void)
{
    ztaa_pixel a[64] = {0}, h[64] = {0}, out[64];
    for (int k = 0; k < 3; ++k) a[27].rgb[k] = 1e8f;
    assert(ztaa_resolve(config, a, 64, h, out, 64));
    assert(out[27].rgb[0] > 0 && out[27].rgb[0] < .1);
    record(out[27].rgb[0]);
    a[27] = (ztaa_pixel){0};
    assert(ztaa_resolve(config, a, 64, out, h, 64));
    for (int i = 0; i < 64; ++i) assert(h[i].rgb[0] == 0);
}

static void guards(void)
{
    ztaa_config p = config;
    ztaa_pixel a[65] = {0}, h[64] = {0}, out[64] = {0};
    out[0].rgb[0] = 7;
    assert(!ztaa_resolve(p, NULL, 64, h, out, 64));
    assert(!ztaa_resolve(p, a, 64, h, NULL, 64));
    assert(!ztaa_resolve(p, a, 64, h, h, 64));
    assert(!ztaa_resolve(p, a, 64, h, a+1, 64));
    assert(!ztaa_resolve(p, a, 64, a, out, 64));
    assert(!ztaa_resolve(p, a, 63, h, out, 64));
    assert(!ztaa_resolve(p, a, 64, h, out, 63));
    p.width = SIZE_MAX;
    assert(!ztaa_resolve(p, a, 64, h, out, 64));
    p = config;
    p.gamma = NAN;
    assert(!ztaa_resolve(p, a, 64, h, out, 64));
    p = config;
    a[63].rgb[1] = NAN;
    assert(!ztaa_resolve(p, a, 64, h, out, 64));
    a[63].rgb[1] = 0;
    h[63].motion.y = NAN;
    assert(!ztaa_resolve(p, a, 64, h, out, 64));
    assert(out[0].rgb[0] == 7);
}

int main(void)
{
    assert(ztaa_jitter(0).x == 0 && fabs(ztaa_jitter(0).y + 1.0/6) < 1e-7);
    assert(ztaa_jitter(1).x == -.25 && fabs(ztaa_jitter(1).y - 1.0/6) < 1e-7);
    ztaa_config p = config;
    for (p.scale_half = 2; p.scale_half <= 4; ++p.scale_half) {
        constant(p);
        diagonal(p);
    }
    moving(false);
    moving(true);
    reprojection(false);
    reprojection(true);
    ringing();
    impulse();
    guards();
    assert(digest == UINT64_C(0xb51d6391ef03dbdd));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
