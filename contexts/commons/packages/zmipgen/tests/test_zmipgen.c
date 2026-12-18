/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zmipgen/zmipgen.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(unsigned v)
{
    digest ^= v;
    digest *= UINT64_C(1099511628211);
}

static struct zmip_params parm(int filter, int transfer, float cutoff, float beta)
{
    struct zmip_params p;
    p.filter = filter;
    p.transfer = transfer;
    p.alpha_cutoff = cutoff;
    p.kaiser_beta = beta;
    return p;
}

static void run_down(const struct zmip_view *src, struct zmip_view *dst,
                     const struct zmip_params *params)
{
    float scratch[4096];
    size_t need = zmip_scratch_bytes(src->width, src->height,
                                     dst->width, dst->height);
    assert(need > 0);
    assert(need <= sizeof scratch);
    assert(zmip_downsample(src, dst, params, scratch, need));
}

static void test_transfer(void)
{
    float lut[256];
    float encoded;
    int i;
    assert(zmip_srgb_to_linear(0.f) == 0.f);
    assert(zmip_srgb_to_linear(1.f) == 1.f);
    assert(zmip_linear_to_srgb(0.f) == 0.f);
    assert(zmip_linear_to_srgb(1.f) == 1.f);
    assert(zmip_srgb8_to_linear(0) == 0.f);
    assert(zmip_srgb8_to_linear(255) == 1.f);
    encoded = zmip_linear_to_srgb(0.5f);
    assert(encoded > 0.73f);
    assert(encoded < 0.74f);
    assert(fabsf(zmip_srgb_to_linear(encoded) - 0.5f) < 1e-5f);
    assert(zmip_linear_to_srgb8(0.5f) == 188);
    assert(zmip_linear_to_srgb8(0.f) == 0);
    assert(zmip_linear_to_srgb8(1.f) == 255);
    zmip_srgb8_lut(lut);
    for (i = 0; i < 256; i++) {
        assert(lut[i] == zmip_srgb8_to_linear((uint8_t)i));
        assert(zmip_linear_to_srgb8(lut[i]) == (uint8_t)i);
    }
    for (i = 0; i < 255; i++) assert(lut[i] < lut[i + 1]);
    mix(188);
}

static void test_gamma_image(void)
{
    uint8_t src[16] = {
        0, 0, 0, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 0, 0, 0, 255
    };
    uint8_t srgb[4], linear[4];
    struct zmip_view in, out_s, out_l;
    struct zmip_params ps, pl;
    in.width = 2;
    in.height = 2;
    in.format = ZMIP_FORMAT_RGBA8;
    in.texels = src;
    out_s = in;
    out_s.width = 1;
    out_s.height = 1;
    out_s.texels = srgb;
    out_l = out_s;
    out_l.texels = linear;
    ps = parm(ZMIP_FILTER_BOX, ZMIP_TRANSFER_SRGB, 0.f, 0.f);
    pl = parm(ZMIP_FILTER_BOX, ZMIP_TRANSFER_LINEAR, 0.f, 0.f);
    run_down(&in, &out_s, &ps);
    run_down(&in, &out_l, &pl);
    assert(srgb[0] == 188);
    assert(srgb[1] == 188);
    assert(srgb[2] == 188);
    assert(srgb[3] == 255);
    assert(linear[0] == 128);
    assert(linear[1] == 128);
    assert(linear[2] == 128);
    assert(srgb[0] != linear[0]);
    mix(srgb[0]);
    mix(linear[0]);
}

static double mean_r(const float *px, uint32_t n)
{
    double s = 0.0;
    uint32_t i;
    for (i = 0; i < n; i++) s += px[i * 4u];
    return s / (double)n;
}

static void fill_const(float *px, uint32_t n, float v, float a)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        px[i * 4u] = v;
        px[i * 4u + 1u] = v;
        px[i * 4u + 2u] = v;
        px[i * 4u + 3u] = a;
    }
}

static void test_energy(void)
{
    float src[6 * 4];
    float dst[4 * 4];
    float big[16 * 4];
    float small[4 * 4];
    struct zmip_view in, out;
    struct zmip_params p;
    uint32_t i;
    double src_mean, dst_mean;
    for (i = 0; i < 6; i++) {
        src[i * 4u] = (float)(i + 1u);
        src[i * 4u + 1u] = 0.f;
        src[i * 4u + 2u] = 0.f;
        src[i * 4u + 3u] = 1.f;
    }
    in.width = 3;
    in.height = 2;
    in.format = ZMIP_FORMAT_RGBA32F;
    in.texels = src;
    out = in;
    out.width = 1;
    out.height = 1;
    out.texels = dst;
    p = parm(ZMIP_FILTER_BOX, ZMIP_TRANSFER_LINEAR, 0.f, 0.f);
    run_down(&in, &out, &p);
    assert(fabsf(dst[0] - 3.5f) < 1e-5f);
    out.width = 2;
    out.height = 2;
    run_down(&in, &out, &p);
    src_mean = mean_r(src, 6);
    dst_mean = mean_r(dst, 4);
    assert(fabs(dst_mean - src_mean) < 1e-5);
    for (i = 0; i < 16; i++) {
        int on = (i % 4u) < 2u && i < 8u;
        big[i * 4u] = on ? 1.f : 0.f;
        big[i * 4u + 1u] = 0.f;
        big[i * 4u + 2u] = 0.f;
        big[i * 4u + 3u] = 1.f;
    }
    in.width = 4;
    in.height = 4;
    in.texels = big;
    out.width = 2;
    out.height = 2;
    out.texels = small;
    run_down(&in, &out, &p);
    assert(fabsf(small[0] - 1.f) < 1e-6f);
    assert(fabsf(small[4] - 0.f) < 1e-6f);
    assert(fabsf(small[8] - 0.f) < 1e-6f);
    assert(fabsf(small[12] - 0.f) < 1e-6f);
    src_mean = mean_r(big, 16);
    dst_mean = mean_r(small, 4);
    assert(fabs(dst_mean - src_mean) < 1e-5);
    mix(1);
}

static void test_constant_kernel(void)
{
    float src[15 * 4];
    float dst[4 * 4];
    struct zmip_view in, out;
    struct zmip_params p;
    int f, i;
    fill_const(src, 15, 0.25f, 1.f);
    in.width = 5;
    in.height = 3;
    in.format = ZMIP_FORMAT_RGBA32F;
    in.texels = src;
    out = in;
    out.width = 2;
    out.height = 2;
    out.texels = dst;
    for (f = ZMIP_FILTER_BOX; f <= ZMIP_FILTER_KAISER; f++) {
        p = parm(f, ZMIP_TRANSFER_LINEAR, 0.f, 4.f);
        run_down(&in, &out, &p);
        for (i = 0; i < 4; i++) {
            assert(fabsf(dst[i * 4] - 0.25f) < 1e-4f);
            assert(fabsf(dst[i * 4 + 3] - 1.f) < 1e-4f);
        }
    }
    p = parm(ZMIP_FILTER_KAISER, ZMIP_TRANSFER_LINEAR, 0.f, 0.f);
    run_down(&in, &out, &p);
    assert(fabsf(dst[0] - 0.25f) < 1e-4f);
    mix(2);
}

static float len3(float x, float y, float z)
{
    return sqrtf(x * x + y * y + z * z);
}

static void put_n(float *px, uint32_t i, float x, float y, float z, float r)
{
    px[i * 4u] = x;
    px[i * 4u + 1u] = y;
    px[i * 4u + 2u] = z;
    px[i * 4u + 3u] = r;
}

static void test_normal(void)
{
    float x0 = 1.f, y0 = 0.f, z0 = 1.f;
    float x1 = -1.f, y1 = 0.f, z1 = 1.f;
    float src[8], dst[4];
    float ax, ay, az, ln, rough;
    struct zmip_view in, out;
    struct zmip_params p;
    assert(zmip_renormalize(&x0, &y0, &z0));
    assert(zmip_renormalize(&x1, &y1, &z1));
    put_n(src, 0, x0, y0, z0, 0.25f);
    put_n(src, 1, x1, y1, z1, 0.25f);
    in.width = 2;
    in.height = 1;
    in.format = ZMIP_FORMAT_RGBA32F;
    in.texels = src;
    out = in;
    out.width = 1;
    out.texels = dst;
    p = parm(ZMIP_FILTER_BOX, ZMIP_TRANSFER_NORMAL, 0.f, 0.f);
    run_down(&in, &out, &p);
    ax = 0.5f * (x0 + x1);
    ay = 0.5f * (y0 + y1);
    az = 0.5f * (z0 + z1);
    ln = len3(ax, ay, az);
    rough = zmip_toksvig_roughness(0.25f, ln);
    assert(zmip_renormalize(&ax, &ay, &az));
    assert(fabsf(len3(dst[0], dst[1], dst[2]) - 1.f) < 1e-5f);
    assert(fabsf(dst[0] - ax) < 1e-5f);
    assert(fabsf(dst[1] - ay) < 1e-5f);
    assert(fabsf(dst[2] - az) < 1e-5f);
    assert(fabsf(dst[3] - rough) < 1e-5f);
    assert(dst[3] > 0.25f);
    put_n(src, 0, 1.f, 0.f, 0.f, 0.f);
    put_n(src, 1, -1.f, 0.f, 0.f, 0.f);
    run_down(&in, &out, &p);
    assert(fabsf(len3(dst[0], dst[1], dst[2]) - 1.f) < 1e-5f);
    assert(fabsf(dst[0]) < 1e-5f);
    assert(fabsf(dst[1]) < 1e-5f);
    assert(fabsf(dst[2] - 1.f) < 1e-5f);
    assert(fabsf(dst[3] - 1.f) < 1e-5f);
    mix(3);
}

static void test_toksvig(void)
{
    float v_half = zmip_toksvig_variance(0.5f);
    float rough = zmip_toksvig_roughness(0.f, 0.5f);
    float kept = zmip_toksvig_roughness(0.25f, 1.f);
    assert(zmip_toksvig_variance(1.f) == 0.f);
    assert(v_half == 1.f);
    assert(zmip_toksvig_variance(0.f) == 1.f);
    assert(rough == 1.f);
    assert(fabsf(kept - 0.25f) < 1e-6f);
    assert(zmip_toksvig_roughness(0.f, 1.f) == 0.f);
    assert(!zmip_renormalize(NULL, &kept, &kept));
    mix(4);
}

static int hits_at(const float *a, uint32_t n, float cutoff)
{
    uint32_t i, hit = 0;
    for (i = 0; i < n; i++) {
        if (a[i] >= cutoff) hit++;
    }
    return (int)hit;
}

static void test_alpha(void)
{
    float samples[4] = {0.2f, 0.4f, 0.8f, 1.f};
    float scaled[4];
    float image[4 * 4] = {0};
    float mip[4 * 4];
    struct zmip_view in, out;
    struct zmip_params p;
    float scale, cov;
    int i, hot;
    assert(zmip_alpha_coverage(samples, 4, 0.5f) == 0.5f);
    scale = zmip_alpha_coverage_scale(samples, 4, 0.5f, 0.75f);
    for (i = 0; i < 4; i++) scaled[i] = samples[i] * scale;
    assert(hits_at(scaled, 4, 0.5f) == 3);
    cov = zmip_alpha_coverage(scaled, 4, 0.5f);
    assert(fabsf(cov - 0.75f) < 1e-6f);
    for (i = 0; i < 4; i++) image[i * 4 + 3] = samples[i];
    in.width = 4;
    in.height = 1;
    in.format = ZMIP_FORMAT_RGBA32F;
    in.texels = image;
    out = in;
    out.texels = mip;
    p = parm(ZMIP_FILTER_BOX, ZMIP_TRANSFER_LINEAR, 0.5f, 0.f);
    run_down(&in, &out, &p);
    hot = 0;
    for (i = 0; i < 4; i++) {
        if (mip[i * 4 + 3] >= 0.5f) hot++;
    }
    assert(hot == 2);
    hot = 0;
    for (i = 0; i < 4; i++) {
        if (mip[i * 4 + 3] > 0.7f) hot++;
    }
    assert(hot == 2);
    mix((unsigned)hot);
}

static void test_reject(void)
{
    struct zmip_view src, dst;
    struct zmip_params p = parm(ZMIP_FILTER_BOX, ZMIP_TRANSFER_LINEAR, 0.f, 0.f);
    float tex[16] = {0};
    float scratch[64];
    src.width = 2;
    src.height = 2;
    src.format = ZMIP_FORMAT_RGBA32F;
    src.texels = tex;
    dst = src;
    dst.width = 1;
    dst.height = 1;
    assert(!zmip_downsample(NULL, &dst, &p, scratch, sizeof scratch));
    assert(zmip_image_bytes(2, 2, ZMIP_FORMAT_RGBA8) == 16u);
    assert(zmip_image_bytes(2, 2, ZMIP_FORMAT_RGBA32F) == 64u);
    assert(zmip_image_bytes(0, 2, ZMIP_FORMAT_RGBA8) == 0u);
    assert(zmip_scratch_bytes(2, 2, 1, 1) == 12u * sizeof(float));
    assert(!zmip_downsample(&src, &dst, &p, scratch, 4));
    mix(5);
}
int main(void)
{
    test_transfer();
    test_gamma_image();
    test_energy();
    test_constant_kernel();
    test_normal();
    test_toksvig();
    test_alpha();
    test_reject();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
