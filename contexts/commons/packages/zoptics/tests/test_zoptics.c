// SPDX-License-Identifier: Apache-2.0
#include "zoptics/zoptics.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static void exposure(void)
{
    double ev, gain;
    assert(zopt_ev100(16, 0.01f, 100, &ev));
    assert(fabs(ev - 14.643856) < 1e-5);
    assert(zopt_multiplier(ev, &gain));
    assert(fabs(gain - 1.0 / 30720) < 1e-11);
    assert(zopt_ev100(16, 1.0f/125, 100, &ev));
    assert(fabs(ev - 14.965784) < 1e-5);
    assert(zopt_ev100(16, 1.0f/128, 200, &ev));
    assert(ev == 14);
}

static void meter(void)
{
    zopt_rgb frame[100];
    for (unsigned i = 0; i < 100; ++i)
        frame[i] = (zopt_rgb){{2,2,2}};
    frame[99] = (zopt_rgb){{10000,10000,10000}};
    zopt_settings s = {0,99,log(2),log(4)};
    zopt_meter m;
    assert(zopt_adapt(frame, 100, s, 0, 1, &m));
    assert(m.bins[34] == 99 && m.bins[58] == 1);
    assert(fabs(m.target_ev100 - 4) < 1e-12);
    assert(fabs(m.ev100 - 2) < 1e-12);
    frame[0] = (zopt_rgb){};
    s.low_pct = 1;
    assert(zopt_adapt(frame, 100, s, 8, 1, &m));
    assert(m.bins[0] == 1 && fabs(m.ev100 - 5) < 1e-12);
    assert(zopt_adapt(frame, 100, s, 8, 0, &m));
    assert(m.ev100 == 8);
    s.low_pct = 99;
    assert(!zopt_adapt(frame, 100, s, 0, 1, &m));
    frame[1].v[2] = NAN;
    s.low_pct = 0;
    assert(!zopt_adapt(frame, 100, s, 0, 1, &m));
}

static void bloom(void)
{
    enum { side = 17, count = side*side, center = count/2 };
    zopt_rgb frame[count] = {}, out[count], work[119];
    size_t need = zopt_workspace(side, side, 4);
    assert(need == 119);
    assert(!zopt_workspace(2, 2, 2));
    assert(!zopt_workspace(UINT32_MAX, UINT32_MAX, 1));
    assert(!zopt_bloom(frame, side, side, 4, work, need-1, out));
    assert(zopt_bloom(frame, side, side, 4, work, need, out));
    for (unsigned i = 0; i < count; ++i)
        for (unsigned c = 0; c < 3; ++c)
            assert(out[i].v[c] == 0);
    frame[center] = (zopt_rgb){{10000,5000,2500}};
    assert(zopt_bloom(frame, side, side, 4, work, need, out));
    assert(out[center+1].v[0] > 0 && out[center].v[0] < 1);
    for (unsigned c = 0; c < 3; ++c) {
        double total = 0;
        for (unsigned i = 0; i < count; ++i) {
            unsigned x = i % side, y = i / side;
            float v = out[i].v[c];
            assert(isfinite(v) && v >= 0);
            assert(fabs(v - out[y*side + side-1-x].v[c]) < 1e-7);
            assert(fabs(v - out[x*side + y].v[c]) < 1e-7);
            total += v;
        }
        assert(total > 0 && total <= frame[center].v[c]);
    }
}

static void bloom_edges(void)
{
    zopt_rgb frame[32], out[32], work[16];
    for (unsigned i = 0; i < 32; ++i)
        frame[i] = (zopt_rgb){{FLT_MAX,2,0}};
    assert(zopt_bloom(frame, 8, 4, 3, work, 16, out));
    for (unsigned i = 0; i < 32; ++i) {
        assert(out[i].v[0] == FLT_MAX);
        assert(out[i].v[1] == 2 && out[i].v[2] == 0);
        frame[i] = (zopt_rgb){};
    }
    frame[0].v[0] = 0.01f;
    assert(zopt_bloom(frame, 8, 4, 3, work, 16, out));
    double sum = 0;
    for (unsigned i = 0; i < 32; ++i)
        sum += out[i].v[0];
    assert(sum > 0 && sum <= frame[0].v[0]);
    frame[0].v[0] = INFINITY;
    assert(!zopt_bloom(frame, 8, 4, 3, work, 16, out));
}

static zopt_rgb transform(zopt_rgb color)
{
    float r = color.v[0], g = color.v[1], b = color.v[2];
    return (zopt_rgb){{0.6f*r + 0.2f*g + 0.1f, g - 0.3f*b, b + 0.4f*r - 0.2f}};
}

static void grade(bool affine)
{
    enum { n = 17, count = n*n*n };
    zopt_rgb cube[count];
    for (unsigned i = 0; i < count; ++i) {
        zopt_rgb p = {{(i%n)/16.0f, (i/n%n)/16.0f, (i/n/n)/16.0f}};
        cube[i] = affine ? transform(p) : p;
    }
    uint32_t state = 556;
    for (unsigned i = 0; i < 1000; ++i) {
        zopt_rgb p, out;
        for (unsigned c = 0; c < 3; ++c) {
            state = state * 1664525u + 1013904223u;
            p.v[c] = (state >> 8) * 0x1p-24f;
        }
        assert(zopt_grade(cube, count, n, p, &out));
        zopt_rgb expected = affine ? transform(p) : p;
        for (unsigned c = 0; c < 3; ++c)
            assert(fabs(expected.v[c] - out.v[c]) < 1e-6);
    }
}

static void simplex(void)
{
    zopt_rgb cube[8] = {}, out;
    cube[7].v[0] = 1;
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < 3; ++j) {
            if (i == j)
                continue;
            zopt_rgb p = {{0.25f,0.25f,0.25f}};
            p.v[i] = 0.75f;
            p.v[j] = 0.5f;
            assert(zopt_grade(cube, 8, 2, p, &out));
            assert(out.v[0] == 0.25f);
        }
    }
    zopt_rgb white = {{1,1,1}};
    assert(zopt_grade(cube, 8, 2, white, &out) && out.v[0] == 1);
    assert(!zopt_grade(cube, 7, 2, white, &out));
    assert(!zopt_grade(cube, 8, 34, white, &out));
    cube[7].v[1] = NAN;
    assert(!zopt_grade(cube, 8, 2, white, &out));
}

static void lens(void)
{
    double coc, previous = -INFINITY;
    const float depths[] = {0.5f, 1, 2, 4, 8};
    for (unsigned i = 0; i < 5; ++i) {
        assert(zopt_coc(50, 2, 2, depths[i], 36, 1920, &coc));
        assert(coc > previous);
        if (i == 2)
            assert(coc == 0);
        previous = coc;
    }
    assert(fabs(coc - 25.64102564102564) < 1e-12);
    assert(!zopt_coc(50, 2, 0.01f, 1, 36, 1920, &coc));
}

static void invalid(void)
{
    const float bad[] = {NAN, INFINITY, -INFINITY, -1, 0};
    double value = 42;
    for (unsigned i = 0; i < 5; ++i) {
        float x = bad[i];
        assert(!zopt_ev100(x, 1, 100, &value));
        assert(!zopt_ev100(2, x, 100, &value));
        assert(!zopt_ev100(2, 1, x, &value));
        assert(!zopt_coc(x, 2, 2, 1, 36, 1920, &value));
        assert(!zopt_coc(50, x, 2, 1, 36, 1920, &value));
        assert(!zopt_coc(50, 2, x, 1, 36, 1920, &value));
        assert(!zopt_coc(50, 2, 2, x, 36, 1920, &value));
        assert(!zopt_coc(50, 2, 2, 1, x, 1920, &value));
    }
    assert(!zopt_multiplier(NAN, &value));
    assert(value == 42);
}

int main(void)
{
    exposure();
    meter();
    bloom();
    bloom_edges();
    grade(false);
    grade(true);
    simplex();
    lens();
    invalid();
    uint64_t digest;
    assert(zopt_reference(&digest));
    assert(digest == UINT64_C(0x0bf81cf98ecbec16));
    printf("zopt_digest %016" PRIx64 "\n", digest);
    return 0;
}
