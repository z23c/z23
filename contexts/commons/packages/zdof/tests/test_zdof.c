/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "scene.h"

static struct zdof_lens base_lens(void)
{
    struct zdof_lens lens = {
        50.0, 2.8, 5.0, 24.0, 64.0, 0
    };
    return lens;
}

static void keep_out(double *out)
{
    *out = 42.0;
}

static void test_coc_formula(void)
{
    struct zdof_lens lens = base_lens();
    double coc = 0.0;
    assert(zdof_coc_px(&lens, 1000, 10.0, &coc));
    assert(fabs(coc - 3.7578162578) < 1e-8);
    assert(zdof_coc_px(&lens, 1000, 2.5, &coc));
    assert(fabs(coc - (-7.5156325156)) < 1e-8);
    assert(zdof_coc_px(&lens, 1000, 5.0, &coc));
    assert(coc == 0.0);
    double small = 0.0;
    double large = 0.0;
    assert(zdof_coc_px(&lens, 10, 10.0, &small));
    assert(zdof_coc_px(&lens, 20, 10.0, &large));
    assert(fabs(large - 2.0 * small) < 1e-12);
}

static void test_coc_clamp(void)
{
    struct zdof_lens lens = base_lens();
    lens.max_coc_px = 1.0;
    double coc = 0.0;
    assert(zdof_coc_px(&lens, 1000, 10.0, &coc));
    assert(coc == 1.0);
    assert(zdof_coc_px(&lens, 1000, 2.5, &coc));
    assert(coc == -1.0);
}

static void test_coc_reject(void)
{
    struct zdof_lens lens = base_lens();
    double coc = 0.0;
    keep_out(&coc);
    assert(!zdof_coc_px(NULL, 100, 5.0, &coc));
    assert(coc == 42.0);
    assert(!zdof_coc_px(&lens, 100, 5.0, NULL));
    lens.focal_length_mm = 1.0;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    assert(coc == 42.0);
    lens = base_lens();
    lens.focal_length_mm = 2000.1;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens = base_lens();
    lens.aperture_fstop = 0.69;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens = base_lens();
    lens.aperture_fstop = 64.1;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens = base_lens();
    lens.focus_distance_m = lens.focal_length_mm / 1000.0;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens = base_lens();
    lens.sensor_height_mm = 1.0;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens = base_lens();
    lens.max_coc_px = 0.0;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens = base_lens();
    lens.blades = 4;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens.blades = 10;
    assert(!zdof_coc_px(&lens, 100, 5.0, &coc));
    lens = base_lens();
    assert(!zdof_coc_px(&lens, 0, 5.0, &coc));
    assert(!zdof_coc_px(&lens, 100, 0.0, &coc));
    assert(!zdof_coc_px(&lens, 100, -1.0, &coc));
    assert(!zdof_coc_px(&lens, 100, nan(""), &coc));
    assert(!zdof_coc_px(&lens, 100, INFINITY, &coc));
    assert(coc == 42.0);
    lens = base_lens();
    double saved = lens.focal_length_mm;
    assert(!zdof_coc_px(&lens, 100, 5.0, &lens.focal_length_mm));
    assert(lens.focal_length_mm == saved);
    lens = base_lens();
    lens.blades = 5;
    assert(zdof_coc_px(&lens, 100, 5.0, &coc));
    lens.blades = 9;
    assert(zdof_coc_px(&lens, 100, 5.0, &coc));
}

static void test_map(void)
{
    struct zdof_lens lens = base_lens();
    lens.sensor_height_mm = 4.0;
    enum { H = 80, W = 1 };
    float depth[H];
    float coc[H];
    for (int i = 0; i < H; i++)
        depth[i] = 5.0f;
    depth[0] = 2.5f;
    depth[40] = 10.0f;
    struct zdof_stats stats;
    assert(zdof_build_coc_map(&lens, W, H, depth, coc, &stats));
    assert(coc[10] == 0.0f);
    assert(coc[0] <= -0.5f);
    assert(coc[40] >= 0.5f);
    assert(stats.near_pixels + stats.in_focus_pixels + stats.far_pixels == H);
    assert(stats.near_pixels >= 1u);
    assert(stats.far_pixels >= 1u);
    assert(stats.min_coc_px == coc[0]);
    assert(stats.max_coc_px == coc[40]);
}

static void test_map_reject(void)
{
    struct zdof_lens lens = base_lens();
    float depth[4] = {1, 2, 3, 4};
    float coc[4];
    struct zdof_stats stats;
    memset(coc, 0x5A, sizeof coc);
    memset(&stats, 0x5A, sizeof stats);
    unsigned char coc_before[sizeof coc];
    unsigned char stats_before[sizeof stats];
    memcpy(coc_before, coc, sizeof coc);
    memcpy(stats_before, &stats, sizeof stats);
    assert(!zdof_build_coc_map(NULL, 2, 2, depth, coc, &stats));
    assert(!zdof_build_coc_map(&lens, 0, 2, depth, coc, &stats));
    assert(!zdof_build_coc_map(&lens, 2, 257, depth, coc, &stats));
    assert(!zdof_build_coc_map(&lens, 2, 2, NULL, coc, &stats));
    depth[2] = nanf("");
    assert(!zdof_build_coc_map(&lens, 2, 2, depth, coc, &stats));
    depth[2] = -1.0f;
    assert(!zdof_build_coc_map(&lens, 2, 2, depth, coc, &stats));
    assert(memcmp(coc, coc_before, sizeof coc) == 0);
    assert(memcmp(&stats, stats_before, sizeof stats) == 0);
    float shared[5];
    for (int i = 0; i < 4; i++)
        shared[i] = 3.0f;
    unsigned char shared_before[sizeof shared];
    memcpy(shared_before, shared, sizeof shared);
    assert(!zdof_build_coc_map(&lens, 2, 2, shared, shared + 1, &stats));
    assert(memcmp(shared, shared_before, sizeof shared) == 0);
}

static void test_uniform(void)
{
    enum { W = 12, H = 9, N = W * H };
    struct zdof_lens lens = base_lens();
    lens.aperture_fstop = 1.4;
    lens.sensor_height_mm = 8.0;
    lens.blades = 5;
    float src[N * 3];
    float depth[N];
    float coc[N];
    float dst[N * 3];
    for (int i = 0; i < N; i++) {
        src[i * 3] = 0.25f;
        src[i * 3 + 1] = 0.5f;
        src[i * 3 + 2] = 0.75f;
        depth[i] = (i % 3 == 0) ? 2.0f : (i % 3 == 1) ? 5.0f : 18.0f;
    }
    assert(zdof_apply(&lens, W, H, src, depth, coc, dst));
    for (int i = 0; i < N * 3; i++)
        assert(fabsf(dst[i] - src[i]) < 1e-5f);
}

static void test_sharp_and_overlay(void)
{
    enum { W = 24, H = 16, N = W * H };
    struct zdof_lens lens = base_lens();
    lens.aperture_fstop = 0.8;
    lens.focus_distance_m = 2.5;
    lens.sensor_height_mm = 4.0;
    float src[N * 3];
    float depth[N];
    float coc[N];
    float dst[N * 3];
    memset(src, 0, sizeof src);
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < W; x++) {
            int i = y * W + x;
            int foreground = x < 12;
            depth[i] = foreground ? 2.5f : 20.0f;
            src[i * 3] = foreground ? 1.0f : 0.0f;
            src[i * 3 + 2] = foreground ? 0.0f : 1.0f;
        }
    }
    assert(zdof_apply(&lens, W, H, src, depth, coc, dst));
    assert(coc[0] == 0.0f);
    assert(coc[W - 1] > 2.0f);
    for (int y = 0; y < H; y++) {
        for (int x = 0; x < 12; x++) {
            int i = (y * W + x) * 3;
            assert(dst[i] == 1.0f);
            assert(dst[i + 2] == 0.0f);
        }
        int edge = (y * W + 12) * 3;
        assert(dst[edge] == 0.0f);
    }
    lens.focus_distance_m = 6.0;
    for (int i = 0; i < N; i++)
        depth[i] = (i % W) < 8 ? 2.0f : 16.0f;
    assert(zdof_apply(&lens, W, H, src, depth, coc, dst));
    int bleed = (8) * 3;
    assert(dst[bleed] > 0.0f);
}

static void sum_channel(const float *dst, uint32_t n, int ch, double *sum,
                        float *lo, float *hi, int *lit)
{
    for (uint32_t i = 0; i < n; i++) {
        float v = dst[i * 3u + (uint32_t)ch];
        *sum += (double)v;
        if (v > 1.0e-4f) {
            (*lit)++;
            if (v < *lo)
                *lo = v;
            if (v > *hi)
                *hi = v;
        }
    }
}

static void test_point(void)
{
    enum { W = 48, H = 48, N = W * H, C = 24 };
    struct zdof_lens lens = base_lens();
    lens.aperture_fstop = 1.2;
    lens.focus_distance_m = 3.0;
    lens.sensor_height_mm = 4.0;
    lens.max_coc_px = 16.0;
    double coc = 0.0;
    assert(zdof_coc_px(&lens, H, 12.0, &coc));
    assert(coc > 3.0 && coc < 10.0);
    float src[N * 3];
    float depth[N];
    float scratch[N];
    float dst[N * 3];
    memset(src, 0, sizeof src);
    for (int i = 0; i < N; i++)
        depth[i] = 12.0f;
    uint32_t p = C * W + C;
    src[p * 3] = 30.0f;
    src[p * 3 + 1] = 10.0f;
    src[p * 3 + 2] = 4.0f;
    assert(zdof_apply(&lens, W, H, src, depth, scratch, dst));
    double sum_r = 0.0;
    float lo = 1.0e9f;
    float hi = 0.0f;
    int lit = 0;
    sum_channel(dst, N, 0, &sum_r, &lo, &hi, &lit);
    assert(lit > 20);
    assert(hi == lo);
    assert(fabs(sum_r - 30.0) / 30.0 < 0.05);
    double sum_g = 0.0;
    double sum_b = 0.0;
    float ignore_lo = 1.0e9f;
    float ignore_hi = 0.0f;
    int ignore_lit = 0;
    sum_channel(dst, N, 1, &sum_g, &ignore_lo, &ignore_hi, &ignore_lit);
    sum_channel(dst, N, 2, &sum_b, &ignore_lo, &ignore_hi, &ignore_lit);
    assert(fabs(sum_g - 10.0) / 10.0 < 0.05);
    assert(fabs(sum_b - 4.0) / 4.0 < 0.05);
    lens.blades = 6;
    float hex[N * 3];
    assert(zdof_apply(&lens, W, H, src, depth, scratch, hex));
    double hex_sum = 0.0;
    float hex_lo = 1.0e9f;
    float hex_hi = 0.0f;
    int hex_lit = 0;
    sum_channel(hex, N, 0, &hex_sum, &hex_lo, &hex_hi, &hex_lit);
    assert(hex_lit > 10);
    assert(hex_lit < lit);
    assert(hex_hi == hex_lo);
    assert(fabs(hex_sum - 30.0) / 30.0 < 0.05);
    assert(zdof_image_digest(dst, W, H) != zdof_image_digest(hex, W, H));
}

static void test_apply_reject(void)
{
    enum { W = 4, H = 4, N = W * H };
    struct zdof_lens lens = base_lens();
    float src[N * 3];
    float depth[N];
    float coc[N];
    float dst[N * 3];
    for (int i = 0; i < N * 3; i++)
        src[i] = 0.2f;
    for (int i = 0; i < N; i++)
        depth[i] = 4.0f;
    memset(dst, 0x5A, sizeof dst);
    memset(coc, 0x5A, sizeof coc);
    unsigned char dst_before[sizeof dst];
    unsigned char coc_before[sizeof coc];
    unsigned char src_before[sizeof src];
    memcpy(dst_before, dst, sizeof dst);
    memcpy(coc_before, coc, sizeof coc);
    memcpy(src_before, src, sizeof src);
    src[3] = -0.1f;
    assert(!zdof_apply(&lens, W, H, src, depth, coc, dst));
    src[3] = nanf("");
    assert(!zdof_apply(&lens, W, H, src, depth, coc, dst));
    src[3] = INFINITY;
    assert(!zdof_apply(&lens, W, H, src, depth, coc, dst));
    src[3] = 0.2f;
    depth[1] = 0.0f;
    assert(!zdof_apply(&lens, W, H, src, depth, coc, dst));
    depth[1] = 4.0f;
    lens.blades = 1;
    assert(!zdof_apply(&lens, W, H, src, depth, coc, dst));
    lens.blades = 0;
    assert(!zdof_apply(&lens, W, H, src, depth, coc, src));
    assert(memcmp(src, src_before, sizeof src) == 0);
    assert(memcmp(dst, dst_before, sizeof dst) == 0);
    assert(memcmp(coc, coc_before, sizeof coc) == 0);
    float rgb[N * 3 + 1];
    memcpy(rgb, src, sizeof src);
    rgb[N * 3] = 0.2f;
    unsigned char rgb_before[sizeof rgb];
    memcpy(rgb_before, rgb, sizeof rgb);
    assert(!zdof_apply(&lens, W, H, rgb, depth, coc, rgb + 1));
    assert(memcmp(rgb, rgb_before, sizeof rgb) == 0);
}

static void test_digest_zero(void)
{
    float z[3] = {0.0f, 0.0f, 0.0f};
    float n[3] = {-0.0f, -0.0f, -0.0f};
    assert(zdof_image_digest(z, 1, 1) == zdof_image_digest(n, 1, 1));
    assert(zdof_image_digest(z, 1, 1) != 0);
    assert(zdof_image_digest(NULL, 1, 1) == 0);
    assert(zdof_image_digest(z, 0, 1) == 0);
    assert(zdof_image_digest(z, 1, 257) == 0);
}

int main(void)
{
    test_coc_formula();
    test_coc_clamp();
    test_coc_reject();
    test_map();
    test_map_reject();
    test_uniform();
    test_sharp_and_overlay();
    test_point();
    test_apply_reject();
    test_digest_zero();
    uint64_t digest = zdof_scene_digest();
    assert(digest == UINT64_C(0x6afa9cca01e22f6d));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
