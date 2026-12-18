/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbiomegen/zbiomegen.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(uint64_t value)
{
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static double sum(zb_grid g)
{
    double total = 0;
    for (size_t i = 0; i < g.width*g.rows; ++i) total += g.height[i];
    return total;
}

static double steepest(zb_grid g)
{
    double peak = 0;
    for (size_t i = 0; i < g.width*g.rows; ++i) {
        if (i % g.width) peak = fmax(peak, fabs(g.height[i]-g.height[i-1]));
        if (i >= g.width) peak = fmax(peak, fabs(g.height[i]-g.height[i-g.width]));
    }
    return peak;
}

static void cliff(void)
{
    double h[45], delta[45];
    zb_grid g = {h, 9, 5, 45};
    for (size_t i = 0; i < 45; ++i) h[i] = i%9 < 4 ? 10 : 0;
    double initial = sum(g), peak = steepest(g);
    for (int step = 0; step < 1500; ++step) {
        assert(zb_thermal(g, 0.5, delta, 45));
        assert(fabs(sum(g)-initial) < 1e-11);
        double next = steepest(g);
        assert(next <= peak + 1e-14);
        peak = next;
    }
    assert(fabs(peak-0.5) < 1e-8);
    record(llround(h[0]*1e6));
}

static const zb_rates rates = {0.01, 0.25, 0.5, 0.5, 0.125};

static void droplet(void)
{
    double h[192];
    zb_grid g = {h, 16, 12, 192};
    for (int i = 0; i < 192; ++i) h[i] = 100 - 3*(i%16) - 4*(i/16);
    zb_drop d = {1.25, 1.5, 1, 1, 0};
    double initial = sum(g);
    assert(zb_hydraulic(g, &d, rates, 1));
    assert(fabs(d.x-1.85) < 1e-12 && fabs(d.y-2.3) < 1e-12);
    assert(fabs(d.sediment-0.625) < 1e-12 && d.water == 0.875);
    assert(fabs(h[17]-(93-0.625*0.375)) < 1e-12);
    assert(zb_hydraulic(g, &d, rates, 8));
    assert(d.x > 6 && d.y > 8 && d.y < 11);
    assert(fabs(sum(g)+d.sediment-initial) < 1e-10);
    record(llround(d.sediment*1e6));
    double carried = d.sediment;
    zb_rates settle = rates;
    settle.capacity = 0;
    assert(zb_hydraulic(g, &d, settle, 1));
    assert(d.sediment == carried*0.5);
    assert(fabs(sum(g)+d.sediment-initial) < 1e-10);
}

static void valley(void)
{
    double h[63];
    zb_flow f[63];
    zb_grid g = {h, 7, 9, 63};
    for (int i = 0; i < 63; ++i) h[i] = 8-i/7 + 4*fabs(i%7-3.0);
    assert(zb_drain(g, f, 63, 7));
    for (size_t i = 0; i < 63; ++i) {
        size_t x = i%7, y = i/7;
        assert(f[i].river == (x == 3));
        if (x == 3) assert(f[i].flux == 7*(y+1));
        else assert(f[i].flux == (x < 3 ? x+1 : 7-x));
        record(f[i].flux);
    }
    assert(f[59].flux == 63 && f[59].downstream == 59);
    double diagonal[] = {10, 6, 7, 4};
    assert(zb_drain((zb_grid){diagonal, 2, 2, 4}, f, 4, 1));
    assert(f[0].downstream == 3);
    diagonal[3] = 5;
    assert(zb_drain((zb_grid){diagonal, 2, 2, 4}, f, 4, 1));
    assert(f[0].downstream == 1);
}

static void climate(void)
{
    double h[91];
    zb_grid g = {h, 7, 13, 91};
    zb_climate c[91];
    const double profile[] = {-5, 0, 3, 100, 3100, 100, 100};
    for (int i = 0; i < 91; ++i) h[i] = profile[i%7];
    unsigned seen = 0;
    for (int rain = 0; rain <= 3000; rain += 125) {
        assert(zb_classify(g, c, 91, 90, 0, rain));
        for (int i = 0; i < 91; ++i) {
            double total = 0;
            for (int b = 0; b < ZB_COUNT; ++b) {
                double w = c[i].weight[b];
                assert(w >= 0 && w <= c[i].weight[c[i].dominant]);
                total += w;
                record(llround(w*1e6));
            }
            assert(fabs(total-1) < 1e-12);
            seen |= 1u << c[i].dominant;
        }
    }
    assert(seen == (1u << ZB_COUNT)-1);
    assert(c[1].weight[ZB_OCEAN] == 0.5);
    assert(c[3].dominant == ZB_TUNDRA && c[87].dominant == ZB_RAINFOREST);
    assert(c[89].precipitation < c[87].precipitation);
    assert(c[89].precipitation < c[90].precipitation);
}

static void guards(void)
{
    double h[9] = {1e12, 0, 0, 1e12}, delta[9];
    zb_grid g = {h, 3, 3, 9};
    zb_flow f[9];
    zb_climate c[9];
    zb_drop d = {0, 0, 0, 1, 1e12};
    assert(zb_hydraulic(g, &d, rates, 1));
    assert(d.x == 0 && d.sediment == 1e12 && h[0] == 1e12);
    assert(!zb_thermal(g, 1, h+1, 9));
    assert(!zb_thermal(g, NAN, delta, 9));
    assert(!zb_drain(g, f, 8, 1));
    assert(!zb_drain(g, NULL, 9, 1));
    assert(!zb_classify(g, c, 0, 0, 0, 1));
    assert(!zb_classify(g, c, 9, NAN, 0, 1));
    assert(!zb_hydraulic(g, NULL, rates, 1));
    d.x = NAN;
    assert(!zb_hydraulic(g, &d, rates, 1));
    h[8] = NAN;
    assert(!zb_drain(g, f, 9, 1));
    g.width = SIZE_MAX/3+1;
    assert(!zb_thermal(g, 1, delta, 9));
    g = (zb_grid){NULL, 3, 3, 9};
    assert(!zb_classify(g, c, 9, 0, 0, 1));
}

int main(void)
{
    cliff();
    droplet();
    valley();
    climate();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
