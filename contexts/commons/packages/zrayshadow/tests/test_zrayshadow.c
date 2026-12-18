/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrayshadow/zrayshadow.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t bits = (uint64_t)llround(fabs(value) * 1000000);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static zrayshadow_moments pair(double x, double y)
{
    double a = x*x, b = y*y;
    return (zrayshadow_moments){(x+y)/2, (a+b)/2, (a*x+b*y)/2, (a*a+b*b)/2};
}

static void moments(void)
{
    zrayshadow_moments m = pair(.2, .6);
    double v, variance = m.m2 - m.m1*m.m1;
    double vsm = variance / (variance + (.8-m.m1)*(.8-m.m1));
    assert(zrayshadow_msm4(&m, .8, .00003, &v));
    assert(v >= 0 && v < .001 && v < vsm / 100);
    record(v);
    assert(zrayshadow_msm4(&m, .1, .00003, &v) && v > .999);
    assert(zrayshadow_msm4(&m, .4, .00003, &v) && fabs(v-.5) < .001);
    record(v);
    /* Uniform depth at the middle node has lower mass 5/18. */
    assert(zrayshadow_msm4(&m, .5, 1, &v));
    assert(fabs(v - 13./18) < 1e-12);
    for (unsigned i = 0; i <= 16; ++i) {
        for (unsigned j = i; j <= 16; ++j) {
            m = pair(i/16., j/16.);
            for (unsigned k = 0; k <= 64; ++k) {
                assert(zrayshadow_msm4(&m, k/64., 1e-8, &v));
                assert(v >= 0 && v <= 1);
            }
        }
    }
    m = pair(.5, .5);
    assert(zrayshadow_msm4(&m, .9, .00003, &m.m1) && m.m1 < .001);
}

static void soft_edges(void)
{
    double depths[17];
    for (unsigned i = 0; i < 17; ++i)
        depths[i] = i < 8 ? 2 : 12;
    zrayshadow_map map = {depths, 17, 1};
    zrayshadow_point p = {7, 0};
    zrayshadow_result r;
    double previous = 0;
    for (unsigned i = 3; i <= 8; ++i) {
        assert(zrayshadow_pcss(&map, p, i, 4, 4, &r));
        assert(r.blocker == 2 && r.penumbra == 2*(i-2));
        assert(r.penumbra > previous);
        previous = r.penumbra;
        record(r.penumbra);
    }
    previous = 0;
    unsigned partial = 0;
    for (unsigned i = 0; i <= 128; ++i) {
        p.x = 3 + i / 16.;
        assert(zrayshadow_pcss(&map, p, 5, 4, 6, &r));
        assert(r.visibility >= previous && r.visibility - previous <= .062501);
        partial += r.visibility > 0 && r.visibility < 1;
        previous = r.visibility;
        record(previous);
    }
    assert(partial > 64 && previous == 1);
    assert(zrayshadow_pcss(&map, p, 1, 4, 6, &r));
    assert(r.visibility == 1 && r.penumbra == 0 && r.blocker == 0);
}

static void cascades(void)
{
    double d;
    assert(zrayshadow_split(1, 100, 2, 4, .5, &d) && fabs(d-30.25) < 1e-12);
    record(d);
    assert(zrayshadow_split(1, 100, 0, 4, .8, &d) && d == 1);
    assert(zrayshadow_split(1, 100, 4, 4, .8, &d) && d == 100);
    const double step = 37.1 / 1024;
    for (int i = -500; i <= 500; ++i) {
        zrayshadow_point p = {i * .1937, sin(i) * 90}, q;
        assert(zrayshadow_snap(&p, 37.1, 1024, &q));
        assert(fabs(q.x - p.x) <= step*.500001 && fabs(q.y - p.y) <= step*.500001);
        assert(fabs(remainder(q.x/step, 1)) < 1e-9);
        assert(fabs(remainder(q.y/step, 1)) < 1e-9);
        p = (zrayshadow_point){q.x + .49*step, q.y - .49*step};
        assert(zrayshadow_snap(&p, 37.1, 1024, &p));
        assert(p.x == q.x && p.y == q.y);
    }
}

static void guards(void)
{
    double d = 7;
    zrayshadow_moments m = pair(.5, .5);
    assert(!zrayshadow_msm4(NULL, .3, .1, &d));
    assert(!zrayshadow_msm4(&m, NAN, .1, &d));
    assert(!zrayshadow_msm4(&m, .3, 0, &d));
    m.m3 = NAN;
    assert(!zrayshadow_msm4(&m, .3, .1, &d));
    assert(!zrayshadow_split(1, 2, 1, 0, .5, &d));
    assert(!zrayshadow_split(1, INFINITY, 1, 2, .5, &d) && d == 7);
    zrayshadow_point p = {DBL_MAX, 0};
    assert(!zrayshadow_snap(&p, 1, 1024, &p) && p.x == DBL_MAX);
    assert(!zrayshadow_snap(NULL, 1, 1, &p));
    p.x = 0;
    zrayshadow_result r = {0, 0, .25};
    zrayshadow_map map = {&d, SIZE_MAX, 2};
    assert(!zrayshadow_pcss(&map, p, 4, 1, 2, &r));
    assert(!zrayshadow_pcss(NULL, p, 4, 1, 2, &r));
    map.width = map.height = 1;
    d = NAN;
    assert(!zrayshadow_pcss(&map, p, 4, 1, 2, &r));
    d = 1;
    assert(!zrayshadow_pcss(&map, p, 4, DBL_MAX, 2, &r));
    assert(r.visibility == .25);
    d = DBL_MIN;
    assert(zrayshadow_pcss(&map, p, 8, DBL_MIN, 2, &r));
    assert(r.penumbra == 8 && r.visibility == 0);
}

int main(void)
{
    moments();
    soft_edges();
    cascades();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
