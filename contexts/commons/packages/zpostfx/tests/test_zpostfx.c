// SPDX-License-Identifier: Apache-2.0
#include "zpostfx/zpostfx.h"
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void geometry(void)
{
    float depth[289];
    float normal[289][3] = {0};
    normal[144][2] = 1;
    zpfx_view v = {depth, normal, 17, 17, 1, 128, 8};
    double a, b;
    for (int i = 0; i < 289; ++i)
        depth[i] = 10001;
    assert(zpfx_gtao(&v, 8, 8, &a) && fabs(a - 1) < 1e-4);
    for (int i = 0; i < 289; ++i)
        if (i % 17 > 8)
            depth[i] = 1;
    assert(zpfx_gtao(&v, 8, 8, &a) && fabs(a - 0.5) < 0.03);
    printf("corner %.8f\n", a);
    for (int i = 0; i < 289; ++i)
        depth[i] = 1;
    double last = 1;
    for (unsigned h = 1; h <= 1024; h *= 2) {
        depth[144] = 1 + h;
        assert(zpfx_gtao(&v, 8, 8, &a) && a > 0 && a < last);
        assert(zpfx_multibounce(a, 0.6, &b) && b >= a && b <= 1);
        last = a;
    }
    assert(last < 0.000002);
    /* Two axial rays, unit radius, unit wall height: sin²(pi/4). */
    depth[144] = 2;
    v.directions = 1;
    assert(zpfx_gtao(&v, 8, 8, &a) && fabs(a - 0.5) < 1e-12);
    assert(zpfx_multibounce(0.5, 0.5, &b) && fabs(b - 2.0 / 3) < 1e-14);
    assert(zpfx_multibounce(0, 1, &b) && b == 0);
    assert(!zpfx_multibounce(1, NAN, &b));
    depth[161] = NAN;
    assert(!zpfx_gtao(&v, 8, 8, &a));
    depth[161] = 1;
    normal[144][1] = INFINITY;
    assert(!zpfx_gtao(&v, 8, 8, &a));
    normal[144][1] = 0;
    assert(!zpfx_gtao(&v, 8, 8, &v.pitch));
    v.width = 0;
    assert(!zpfx_gtao(&v, 0, 0, &a));
}

static void transfer(void)
{
    double p, l, worst = 0;
    for (unsigned i = 1; i <= 100000; ++i) {
        double nits = i / 10.0;
        assert(zpfx_pq_encode(nits, &p) && p >= 0 && p <= 1);
        assert(zpfx_pq_decode(p, &l));
        worst = fmax(worst, fabs(l - nits));
    }
    printf("maximum PQ error %.10g nits\n", worst);
    assert(worst < 1e-5);
    assert(zpfx_pq_encode(100, &p) && fabs(p - 0.5080784215174) < 1e-12);
    assert(zpfx_pq_decode(0, &l) && l == 0);
    assert(!zpfx_pq_encode(INFINITY, &p) && !zpfx_pq_encode(-1, &p));
    assert(!zpfx_pq_decode(NAN, &l) && !zpfx_pq_decode(1.1, &l));
}

static double filmic_red(double x)
{
    zpfx_rgb out;
    assert(zpfx_tonemap((zpfx_rgb){x,0,0}, 1, 4, ZPFX_TONE_FILMIC, &out));
    return out.r;
}

static void filmic_join(double t)
{
    double x = exp2(16.5 * t - 12.47393);
    for (int i = 0; i < 10000; ++i)
        x = nextafter(x, 0);
    double first = filmic_red(x), last = first;
    for (int i = -10000; i < 10000; ++i) {
        x = nextafter(x, INFINITY);
        double y = filmic_red(x);
        /* Adjacent radiances can round to the same display value. */
        assert(y >= last);
        last = y;
    }
    assert(last > first);
}

static void tones(void)
{
    zpfx_rgb out;
    for (int op = 0; op <= ZPFX_TONE_REINHARD; ++op) {
        double last = 0;
        for (int i = 0; i <= 32000; ++i) {
            double x = i ? pow(10, i / 2000.0 - 10) : 0;
            assert(zpfx_tonemap((zpfx_rgb){x,x/2,x/4}, 1, 4, op, &out));
            assert(out.r >= last && out.r <= 1 && (i || out.r == 0));
            if (i && op == ZPFX_TONE_FILMIC)
                assert(out.r > last);
            assert(out.g == out.r / 2 && out.b == out.r / 4);
            last = out.r;
        }
        assert(last < 1 && last > 0.99);
        assert(zpfx_tonemap((zpfx_rgb){DBL_MAX,0,0}, 2, 4, op, &out));
        assert(out.r >= last && out.r <= 1);
    }
    double mid = exp2(0.5 * 16.5 - 12.47393);
    assert(zpfx_tonemap((zpfx_rgb){mid,0,0}, 1, 4, ZPFX_TONE_FILMIC, &out));
    assert(fabs(out.r - pow(0.2914925, 2.2)) < 1e-13);
    assert(zpfx_tonemap((zpfx_rgb){1,0,0}, 1, 4, ZPFX_TONE_REINHARD, &out));
    assert(out.r == 0.53125);
    assert(!zpfx_tonemap((zpfx_rgb){-1,0,0}, 1, 4, 0, &out));
    assert(!zpfx_tonemap((zpfx_rgb){NAN,0,0}, 1, 4, 0, &out));
    assert(!zpfx_tonemap((zpfx_rgb){0}, -1, 4, 0, &out));
    assert(!zpfx_tonemap((zpfx_rgb){0}, 1, 0, 0, &out));
    assert(!zpfx_tonemap((zpfx_rgb){0}, 1, 4, 99, &out));
}

static void sharpening(void)
{
    float a[64], b[64];
    for (int i = 0; i < 64; ++i)
        a[i] = 0.31f;
    assert(zpfx_sharpen_adaptive(a, b, 8, 8, 1));
    assert(memcmp(a, b, sizeof a) == 0);
    for (int i = 0; i < 64; ++i)
        a[i] = ((i * 37) % 61) / 60.0f;
    assert(zpfx_sharpen_adaptive(a, b, 8, 8, 1));
    assert(memcmp(a, b, sizeof a) != 0);
    for (int i = 0; i < 64; ++i) {
        float lo = 1, hi = 0;
        for (int j = 0; j < 64; ++j)
            if (abs(i / 8 - j / 8) <= 1 && abs(i % 8 - j % 8) <= 1) {
                lo = fminf(lo, a[j]);
                hi = fmaxf(hi, a[j]);
            }
        assert(b[i] >= lo && b[i] <= hi);
    }
    assert(!zpfx_sharpen_adaptive(a, a + 1, 7, 8, 1));
    assert(!zpfx_sharpen_adaptive(a, b, 0, 8, 1));
    assert(!zpfx_sharpen_adaptive(a, b, SIZE_MAX, 8, 1));
    a[63] = NAN;
    b[0] = -1;
    assert(!zpfx_sharpen_adaptive(a, b, 8, 8, 1) && b[0] == -1);
}

static void output(void)
{
    zpfx_rgb src[] = {{0,0.5,1}, {1,1,1}, {1,0,0}}, dst[3];
    uint64_t hash;
    assert(zpfx_digest(src, 1, &hash) && hash == UINT64_C(0x7a922c293bc723d5));
    assert(zpfx_output(src, dst, 3, ZPFX_SRGB, 100));
    assert(dst[0].r == 0 && fabs(dst[0].g - 0.73535698305245) < 1e-12);
    assert(zpfx_output(src, dst, 3, ZPFX_HDR10, 1000));
    double n;
    assert(zpfx_pq_decode(dst[1].b, &n) && fabs(n - 1000) < 1e-6);
    assert(zpfx_pq_decode(dst[2].r, &n) && fabs(n - 627.403896) < 1e-6);
    assert(!zpfx_output(src, src + 1, 2, ZPFX_SRGB, 100));
    assert(!zpfx_output(src, dst, 0, ZPFX_SRGB, 100));
    src[2].g = INFINITY;
    assert(!zpfx_output(src, dst, 3, ZPFX_HDR10, 100));
    assert(!zpfx_digest(src, 3, &hash));
}

int main(void)
{
    geometry();
    transfer();
    tones();
    filmic_join(0.1);
    filmic_join(0.5);
    filmic_join(0.9);
    assert(filmic_red(DBL_TRUE_MIN) > 0);
    assert(filmic_red(1e-160) > 0);
    sharpening();
    output();
    puts("zpostfx PASS");
    return 0;
}
