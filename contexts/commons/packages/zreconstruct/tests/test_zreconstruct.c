// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zreconstruct/zreconstruct.h"
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { W = 64, H = 32, N = W * H };
static zrec_rgb rgb[N], history[N], result[N];
static float depth[N], prev[N];
static zrec_vec2 motion[N];
static zrec_normal normals[N];
static const zrec_frame frame = {W, H, rgb, depth};
static const zrec_output out = {result, N};

static float noise(void)
{
    static uint32_t seed = 325;
    seed = seed * 1664525u + 1013904223u;
    return (float)(seed >> 16) / 65536 - 0.5f;
}

static void jitter_test(void)
{
    double x = 0, y = 0;
    zrec_vec2 j;
    for (unsigned i = 0; i < 16; ++i) {
        assert(zrec_halton_jitter(i, &j));
        assert(fabs(j.x) < 0.5 && fabs(j.y) < 0.5);
        if (!i) assert(j.x == 0 && fabs(j.y + 1.0 / 6) < 1e-7);
        x += j.x;
        y += j.y;
    }
    printf("mean jitter %.5f %.5f\n", x / 16, y / 16);
    assert(fabs(x / 16) < 0.05 && fabs(y / 16) < 0.05);
    assert(zrec_halton_jitter(UINT32_MAX, &j));
    assert(!zrec_halton_jitter(0, NULL));
}

static double square(double x)
{
    return x * x;
}

static bool taa(zrec_frame f, float alpha, float tol)
{
    return zrec_taa_resolve(f, motion, history, prev, alpha, tol, out);
}

static void stationary_test(void)
{
    double before = 0, after = 0;
    for (int t = 0; t < 16; ++t) {
        for (int i = 0; i < N; ++i) {
            float v = 0.5f + 0.25f * noise();
            rgb[i] = (zrec_rgb){v, v, v};
            depth[i] = prev[i] = 10;
            if (!t) history[i] = rgb[i];
        }
        assert(taa(frame, 0.1f, 0));
        memcpy(history, result, sizeof history);
    }
    for (int i = 0; i < N; ++i) {
        before += square(rgb[i].r - 0.5);
        after += square(result[i].r - 0.5);
    }
    assert(after > 0 && before > 6.25 * after);
    printf("RMS reduction %.3fx\n", sqrt(before / after));
}

static void reprojection_test(void)
{
    zrec_frame f = {3, 3, rgb, depth};
    for (int i = 0; i < 9; ++i) {
        history[i] = (zrec_rgb){0};
        rgb[i] = (zrec_rgb){i % 2, 0, 0};
    }
    rgb[4].r = 1;
    depth[4] = 2;
    assert(taa(f, 0.1f, 1));
    assert(result[4].r == 1 && result[4].g == 0 && result[4].b == 0);
    depth[4] = 10;
    motion[4] = (zrec_vec2){0.5f, -0.5f};
    history[2].r = 1;
    prev[2] = 6;
    assert(taa(f, 0.5f, 1) && result[4].r == 0.625f);
    assert(taa(f, 0.5f, 0.99f) && result[4].r == 1);
    motion[4].x = FLT_MAX;
    assert(taa(f, 0, 1) && result[4].r == 1);
    motion[4] = (zrec_vec2){0};
    prev[2] = 10;
    for (int i = 0; i < 9; ++i) rgb[i].r = 0;
    rgb[0].r = 1;
    history[4] = (zrec_rgb){10, -1, 1};
    assert(taa(f, 0, 0));
    assert(fabs(result[4].r - (1 + 2 * sqrt(8)) / 9) < 1e-6);
    assert(result[4].g == 0 && result[4].b == 0);
}

static double variance(const zrec_rgb *pixels)
{
    double sum = 0, squares = 0;
    int n = 0;
    for (int i = 0; i < N; ++i) {
        if (i % W >= W / 2 - 2) continue;
        sum += pixels[i].r;
        squares += square(pixels[i].r);
        ++n;
    }
    return squares / n - square(sum / n);
}

static void spatial_test(void)
{
    for (int i = 0; i < N; ++i) {
        float v = (i % W >= W / 2 ? 1.0f : 0.0f) + 0.1f * noise();
        rgb[i] = (zrec_rgb){v, v, v};
        normals[i] = (zrec_normal){0, 0, 1};
    }
    for (unsigned step = 1; step <= 4; step *= 2) {
        assert(zrec_atrous_denoise(frame, normals, step, 0.15f, 1, 1, out));
        double contrast = 0;
        for (int i = W / 2; i < N; i += W)
            contrast += result[i].r - result[i - 1].r;
        assert(variance(result) > 0);
        double ratio = variance(rgb) / variance(result);
        printf("step %u variance reduction %.3fx contrast %.4f\n", step, ratio, contrast / H);
        assert(ratio > 3 && contrast / H > 0.85);
    }
}

static void guide_test(void)
{
    zrec_frame f = {17, 1, rgb, depth};
    for (int i = 0; i < 17; ++i) rgb[i] = (zrec_rgb){i == 8, 0, 0};
    for (unsigned step = 1; step <= 4; step *= 2) {
        assert(zrec_atrous_denoise(f, normals, step, FLT_MAX, 1, 1, out));
        assert(result[8].r == 6.0f / 16 && result[8 + step].r == 0.25f);
    }
    normals[8].z = -1;
    assert(zrec_atrous_denoise(f, normals, 1, 10, 0.01f, 1, out));
    assert(result[8].r == 1);
    normals[8].z = 1;
    depth[8] = 2;
    assert(zrec_atrous_denoise(f, normals, 1, 10, 1, 0.1f, out));
    assert(result[8].r == 1);
}

static void cleared(bool success)
{
    assert(!success);
    for (int i = 0; i < N; ++i) {
        assert(result[i].r == 0 && result[i].g == 0 && result[i].b == 0);
        result[i] = (zrec_rgb){1, 1, 1};
    }
}

static void invalid_test(void)
{
    zrec_frame f = frame;
    f.width = 0;
    cleared(taa(f, 1, 0));
    f.width = f.height = UINT32_MAX;
    cleared(zrec_atrous_denoise(f, normals, 1, 1, 1, 1, out));
    const float bad[] = {-0.1f, 1.1f, NAN, INFINITY};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i)
        cleared(taa(frame, bad[i], 1));
    cleared(taa(frame, 1, -1));
    cleared(zrec_atrous_denoise(frame, normals, 0, 1, 1, 1, out));
    cleared(zrec_atrous_denoise(frame, normals, 3, 1, 1, 1, out));
    cleared(zrec_atrous_denoise(frame, normals, 4, NAN, 1, 1, out));
    cleared(zrec_atrous_denoise(frame, normals, 1, 1, 0, 1, out));
    cleared(zrec_atrous_denoise(frame, normals, 1, 1, 1, INFINITY, out));
    history[N - 1].b = INFINITY;
    cleared(taa(frame, 1, 1));
    history[N - 1].b = 0;
    prev[N - 1] = NAN;
    cleared(taa(frame, 1, 1));
    prev[N - 1] = 10;
    motion[N - 1].y = NAN;
    cleared(taa(frame, 1, 1));
    normals[0].x = INFINITY;
    cleared(zrec_atrous_denoise(frame, normals, 1, 1, 1, 1, out));
    normals[0].x = 0;
    rgb[0].g = NAN;
    cleared(zrec_atrous_denoise(frame, normals, 1, 1, 1, 1, out));
}

int main(void)
{
    jitter_test();
    stationary_test();
    reprojection_test();
    spatial_test();
    guide_test();
    invalid_test();
    return 0;
}
