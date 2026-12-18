/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpathguide/zpathguide.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zpg_guide g;
static const zpg_vec origin = {0}, high = {4, 1, 1};
static const double area = 12.56637061435917295385;
static uint64_t state = 12345;

static double draw(void)
{
    state = state * UINT64_C(6364136223846793005) + 1;
    return (double)(state >> 11) * 0x1p-53;
}

static void normalized(void)
{
    enum { side = 1 << ZPG_DEPTH };
    double sum = 0;
    for (int i = 0; i < side; ++i) {
        for (int j = 0; j < side; ++j) {
            zpg_uv uv = {(i + 0.5) / side, (j + 0.5) / side};
            zpg_vec w = zpg_direction(uv);
            sum += zpg_pdf(&g, origin, w);
            zpg_sample_result s = zpg_sample(&g, origin, uv);
            assert(s.pdf > 0 && s.pdf == zpg_pdf(&g, origin, s.dir));
            assert(fabs(s.dir.x*s.dir.x + s.dir.y*s.dir.y + s.dir.z*s.dir.z - 1) < 1e-14);
        }
    }
    assert(fabs(sum * area / (side * side) - 1) < 1e-6);
}

static uint64_t train(void)
{
    assert(zpg_init(&g, origin, high, UINT64_MAX));
    for (unsigned k = 0; k < 32768; ++k) {
        unsigned i = k % 8, j = k / 8 % 8;
        zpg_uv uv = {0.625 + (i + 0.5)/256, 0.25 + (j + 0.5)/256};
        zpg_vec w = zpg_direction(uv);
        assert(zpg_splat(&g, origin, w, 1));
        assert(zpg_pdf(&g, origin, w) == 1 / area);
    }
    assert(zpg_commit(&g));
    return zpg_digest(&g);
}

static bool window(zpg_vec w)
{
    zpg_uv uv = zpg_coords(w);
    return uv.u >= 0.625 && uv.u < 0.65625 && uv.v >= 0.25 && uv.v < 0.28125;
}

static void benchmark(void)
{
    enum { samples = 262144 };
    double sum = 0, squares = 0, baseline = 0;
    unsigned hits = 0;
    for (unsigned i = 0; i < samples; ++i) {
        zpg_uv uv;
        uv.u = draw();
        uv.v = draw();
        zpg_sample_result s = zpg_sample(&g, origin, uv);
        assert(s.pdf == zpg_pdf(&g, origin, s.dir));
        if (window(s.dir)) {
            ++hits;
            sum += 1 / s.pdf;
            squares += 1 / (s.pdf * s.pdf);
        }
        if (window(zpg_direction(uv))) baseline += area;
    }
    double exact = area / 1024, mean = sum / samples;
    double variance = squares / samples - mean * mean;
    baseline /= samples;
    assert(hits > 0.8 * samples);
    assert(fabs(mean - exact) < 0.005 * exact);
    assert(variance * 5 < baseline * (area - baseline));
    assert(variance * 5 < exact * (area - exact));
}

static void rooms(void)
{
    zpg_vec a = {1, 0, 0}, b = {3, 0, 0}, w = {-1, 0, 0};
    assert(zpg_init(&g, origin, high, 2));
    for (int k = 0; k < 3; ++k) assert(zpg_splat(&g, a, a, 0));
    assert(zpg_commit(&g) && g.used == 3 && g.room[0].axis == 0);
    for (int k = 0; k < 512; ++k) {
        assert(zpg_splat(&g, a, a, 1));
        assert(zpg_splat(&g, b, w, 1));
    }
    assert(zpg_pdf(&g, a, a) == 1 / area);
    assert(zpg_commit(&g));
    assert(zpg_pdf(&g, a, a) > 100 * zpg_pdf(&g, a, w));
    assert(zpg_pdf(&g, b, w) > 100 * zpg_pdf(&g, b, a));
    for (int pass = 0; pass < 10; ++pass) {
        for (int i = 0; i < 3; ++i) assert(zpg_splat(&g, origin, a, 0));
        assert(zpg_commit(&g));
    }
    assert(g.used == ZPG_SPACE && zpg_pdf(&g, origin, w) == 1 / area);
}

static void bounds(void)
{
    assert(zpg_init(&g, origin, origin, 0));
    for (int k = 0; k < 8192; ++k) {
        zpg_uv uv = {(k % 32 + 0.5)/32, (k / 32 % 32 + 0.5)/32};
        assert(zpg_splat(&g, origin, zpg_direction(uv), 1));
    }
    assert(g.room[0].tree[1].used == ZPG_QUADS);
    assert(zpg_commit(&g) && g.used == 1);
    normalized();
    assert(zpg_init(&g, g.room[0].lo, high, 1));
    assert(zpg_splat(&g, g.room[0].lo, g.room[0].hi, DBL_MAX/4));
    uint64_t h = zpg_digest(&g);
    assert(!zpg_splat(&g, origin, high, DBL_MAX/4));
    assert(!zpg_splat(&g, origin, high, NAN));
    assert(!zpg_splat(&g, origin, origin, 1));
    assert(!zpg_splat(&g, origin, (zpg_vec){NAN, 0, 1}, 1));
    assert(!zpg_splat(&g, (zpg_vec){5, 0, 0}, high, 1));
    assert(!zpg_init(&g, high, origin, 0));
    assert(zpg_digest(&g) == h);
    g.room[0].count = UINT64_MAX;
    assert(!zpg_splat(&g, origin, high, 1));
}

static void invalid(void)
{
    assert(!zpg_init(NULL, origin, high, 0));
    assert(!zpg_commit(NULL) && !zpg_digest(NULL));
    assert(!zpg_splat(NULL, origin, high, 1));
    assert(!zpg_pdf(NULL, origin, high));
    assert(!zpg_sample(NULL, origin, (zpg_uv){0}).pdf);
    assert(!zpg_sample(&g, origin, (zpg_uv){0, NAN}).pdf);
    assert(!zpg_sample(&g, origin, (zpg_uv){1, 0}).pdf);
    assert(zpg_coords((zpg_vec){DBL_MAX, DBL_MAX, 0}).u == 0.5);
    assert(zpg_direction((zpg_uv){0, 1}).z == -1);
    assert(zpg_direction((zpg_uv){1, 0}).z == 1);
    assert(zpg_coords((zpg_vec){0, 0, -1}).v == 0);
}

static void mis(void)
{
    assert(zpg_select(0.25, 0.1) == ZPG_GUIDE);
    assert(zpg_select(0.25, 0.25) == ZPG_BSDF);
    assert(zpg_select(0.25, NAN) == ZPG_INVALID);
    assert(zpg_weight(ZPG_GUIDE, 0.25, 9, 1) == 0.75);
    assert(zpg_weight(ZPG_BSDF, 0.25, 9, 1) == 0.25);
    assert(zpg_weight(ZPG_GUIDE, 0.5, DBL_MAX, DBL_MAX) == 0.5);
    assert(zpg_weight(ZPG_GUIDE, 0.5, DBL_TRUE_MIN, DBL_TRUE_MIN) == 0.5);
    assert(zpg_weight(ZPG_BSDF, 0, DBL_MAX, DBL_TRUE_MIN) == 1);
    assert(!zpg_weight(ZPG_GUIDE, 0, 0, 0));
    assert(!zpg_weight(ZPG_BSDF, 0.5, NAN, 1));
}

int main(void)
{
    assert(zpg_init(&g, origin, high, 1));
    normalized();
    uint64_t digest = train();
    normalized();
    benchmark();
    assert(digest && digest == train());
    rooms();
    bounds();
    invalid();
    mis();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
