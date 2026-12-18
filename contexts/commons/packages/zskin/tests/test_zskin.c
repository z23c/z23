// SPDX-License-Identifier: Apache-2.0
#include "zskin/zskin.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;

static void skin(void)
{
    for (int k = 0; k < 3; ++k) {
        double d = 0.25 * pow(4, k), dr = d / 1000, mass = 0;
        for (int j = 0; j < 60000; ++j) {
            double r = (j + 0.5) * dr;
            mass += 2 * pi * r * zskn_profile(r, d, 0.73) * dr;
        }
        assert(fabs(mass - 0.73) < 1e-4);
    }
    zskn_rgb taps[65];
    assert(zskn_kernel((zskn_rgb){2, 1, 0.5}, 0.5, 32, taps));
    double red = 0, green = 0, blue = 0, spread = 0;
    for (int i = 0; i < 65; ++i) {
        zskn_rgb w = taps[i];
        assert(w.r == taps[64 - i].r && w.g >= 0 && w.b >= 0);
        red += w.r;
        green += w.g;
        blue += w.b;
        spread += (w.r - w.b) * (i - 32) * (i - 32);
    }
    assert(fabs(red - 1) < 1e-12 && fabs(green - 1) < 1e-12);
    assert(fabs(blue - 1) < 1e-12 && spread > 0);
    assert(fabs(taps[32].g - (1 - 0.25 * exp(-0.25) - 0.75 * exp(-0.25 / 3))) < 1e-14);
    assert(!zskn_kernel((zskn_rgb){1, 0, 1}, 1, 0, taps));
    assert(isnan(zskn_profile(0, 1, 1)));
    double tiny = 1e-320;
    assert(fabs(zskn_profile(tiny, 1e308, 1) * (tiny * 1e308) * 4 * pi - 1) < 1e-12);
    assert(fabs(zskn_specular(1, 1) / zskn_specular(0, 1) - 0.028) < 1e-14);
}

static double sample(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return (double)*state / UINT32_MAX - 0.5;
}

static void check(double x, double y)
{
    assert(isfinite(x) && x >= 0 && fabs(x - y) < 1e-12);
}

static void reciprocal(zskn_fiber f)
{
    uint32_t seed = 587;
    for (int i = 0; i < 1000; ++i) {
        zskn_direction a = {pi * sample(&seed), 2 * pi * sample(&seed)};
        zskn_direction b = {pi * sample(&seed), 2 * pi * sample(&seed)};
        zskn_lobes h, g;
        assert(zskn_hair(f, a, b, &h) && zskn_hair(f, b, a, &g));
        check(h.r, g.r);
        check(h.tt.r, g.tt.r);
        check(h.tt.g, g.tt.g);
        check(h.tt.b, g.tt.b);
        check(h.trt.r, g.trt.r);
        check(h.trt.g, g.trt.g);
        check(h.trt.b, g.trt.b);
    }
}

static void hair(void)
{
    zskn_fiber f = {0.08, 0.2, {0.2, 0.5, 1}};
    zskn_direction zero = {0, 0};
    zskn_lobes front, back, root, tip;
    assert(zskn_hair(f, zero, zero, &front));
    assert(zskn_hair(f, zero, (zskn_direction){0, pi}, &back));
    assert(back.tt.r > front.tt.r && back.tt.r > back.tt.b);
    assert(zskn_hair(f, zero, (zskn_direction){-0.16, 0}, &root));
    assert(zskn_hair(f, zero, (zskn_direction){0.32, 0}, &tip));
    assert(root.r > front.r && tip.trt.r > front.trt.r && tip.trt.r > tip.trt.b);
    reciprocal(f);
    f.absorption = (zskn_rgb){0};
    double energy = 0;
    for (int i = -500; i < 500; ++i) {
        double theta = (i + 0.5) * pi / 1000;
        for (int j = -32; j < 32; ++j) {
            zskn_lobes h;
            zskn_direction v = {theta, j * pi / 32};
            assert(zskn_hair(f, zero, v, &h));
            energy += (h.r + h.tt.r + h.trt.r) * cos(theta) * pi * pi / 32000;
        }
    }
    assert(energy > 0.97 && energy <= 1);
}

static void foliage(void)
{
    zskn_vec up = {0, 1, 0}, down = {0, -1, 0}, prev = up;
    double value = -1, flipped;
    assert(!zskn_leaf(0.8, 0.3, up, up, up, &value) && value == -1);
    assert(zskn_leaf(0.6, 0.4, up, down, up, &value) && value > 0);
    assert(zskn_leaf(0.6, 0.4, down, down, up, &flipped) && flipped == value);
    assert(zskn_leaf(0.6, 0.4, up, up, up, &value) && value > 0);
    assert(zskn_leaf(1, 0, up, (zskn_vec){1, 0, 0}, up, &value) && value == 0);
    double energy = 0;
    for (int i = -1000; i < 1000; ++i) {
        double y = (i + 0.5) / 1000;
        zskn_vec view = {sqrt(1 - y * y), y, 0};
        assert(zskn_leaf(0.6, 0.4, up, up, view, &value));
        energy += value * fabs(y) * 2 * pi / 1000;
    }
    assert(energy > 0.9 && energy <= 1);
    for (int i = 0; i <= 10000; ++i) {
        zskn_vec v;
        assert(zskn_bend(up, 1, 1, i * 0.001, 0, &v));
        assert(fabs(hypot(hypot(v.x, v.y), v.z) - 1) < 1e-12);
        assert(hypot(hypot(v.x - prev.x, v.y - prev.y), v.z - prev.z) < 0.001);
        assert(v.y >= cos(0.42));
        if (i == 1000)
            assert(fabs(v.x) > 0.2);
        prev = v;
    }
}

int main(void)
{
    skin();
    hair();
    foliage();
    assert(zskn_digest() == UINT64_C(0x1d5f0b40c8636146));
    puts("zskin passed");
    return 0;
}
