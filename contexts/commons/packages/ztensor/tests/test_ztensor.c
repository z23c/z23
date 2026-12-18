/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ztensor known answers, fail-closed paths, and benches. */
#define _POSIX_C_SOURCE 200809L

#include "ztensor/ztensor.h"

#include <float.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fail;

static void fail(const char *msg)
{
    fprintf(stderr, "fail %s\n", msg);
    g_fail++;
}

static float f_bits(uint32_t u)
{
    float f;
    memcpy(&f, &u, sizeof f);
    return f;
}

static int span_same(const float *a, const float *b, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static int near_f(float got, double expect, double tolerance)
{
    return (double)got >= expect - tolerance
           && (double)got <= expect + tolerance;
}

static int test_numel(void)
{
    uint32_t shape[4] = {19u, 37u, 1u, 1u};
    uint32_t big[4] = {65536u, 65536u, 65536u, 65536u};
    uint32_t zero[4] = {2u, 0u, 1u, 1u};
    size_t n = 0;
    if (!ztensor_numel(shape, 2u, &n) || n != 19u * 37u)
        return 1;
    if (ztensor_numel(shape, 0u, &n) || ztensor_numel(shape, 5u, &n))
        return 1;
    if (ztensor_numel(zero, 2u, &n) || ztensor_numel(big, 4u, &n))
        return 1;
    if (ztensor_numel(NULL, 1u, &n) || ztensor_numel(shape, 1u, NULL))
        return 1;
    return 0;
}

static int test_view(void)
{
    float data[6] = {1, 2, 3, 4, 5, 6};
    uint32_t shape[4] = {2u, 3u, 9u, 9u};
    struct ztensor_view v;
    struct ztensor_cview c;
    if (!ztensor_view_bind(&v, data, shape, 2u))
        return 1;
    if (v.rank != 2u || v.shape[0] != 2u || v.shape[1] != 3u || v.shape[2] != 0u)
        return 1;
    if (!ztensor_cview_bind(&c, data, shape, 2u) || c.data[5] != 6.0f)
        return 1;
    if (ztensor_view_bind(&v, data, shape, 0u))
        return 1;
    return 0;
}

static void gemm_oracle(double *c, const float *a, const float *b,
                        uint32_t m, uint32_t n, uint32_t k,
                        double alpha, double beta)
{
    uint32_t i, j, p;
    for (i = 0; i < m; i++) {
        for (j = 0; j < n; j++) {
            double acc = 0.0;
            for (p = 0; p < k; p++)
                acc += (double)a[(size_t)i * k + p] * (double)b[(size_t)p * n + j];
            c[(size_t)i * n + j] = alpha * acc + beta * c[(size_t)i * n + j];
        }
    }
}

static int test_gemm_oracle(void)
{
    enum { M = 37, N = 37, K = 37 };
    float a[M * K], b[K * N], c[M * N];
    double exp[M * N];
    uint32_t i, j;
    for (i = 0; i < M * K; i++)
        a[i] = (float)((int)(i % 5u) - 2);
    for (i = 0; i < K * N; i++)
        b[i] = (float)((int)(i % 3u) - 1);
    for (i = 0; i < M * N; i++) {
        c[i] = 2.0f;
        exp[i] = 2.0;
    }
    gemm_oracle(exp, a, b, M, N, K, 1.0, 1.0);
    if (!ztensor_gemm_f32(c, a, b, M, N, K, 1.0f, 1.0f))
        return 1;
    for (i = 0; i < M; i++) {
        for (j = 0; j < N; j++) {
            if (c[(size_t)i * N + j] != (float)exp[(size_t)i * N + j])
                return 1;
        }
    }
    return 0;
}

static int test_gemm_beta0(void)
{
    float a[4] = {1, 2, 3, 4};
    float b[4] = {1, 0, 0, 1};
    float c[4];
    c[0] = f_bits(0x7fc00000u);
    c[1] = f_bits(0x7f800000u);
    c[2] = f_bits(0xff800000u);
    c[3] = f_bits(0x7fc00000u);
    if (!ztensor_gemm_f32(c, a, b, 2, 2, 2, 1.0f, 0.0f))
        return 1;
    if (c[0] != 1.0f || c[1] != 2.0f || c[2] != 3.0f || c[3] != 4.0f)
        return 1;
    return 0;
}

static int test_gemm_closed(void)
{
    float a[4] = {1, 2, 3, 4};
    float b[4] = {5, 6, 7, 8};
    float c[4] = {9, 9, 9, 9};
    float keep[4];
    float nan = f_bits(0x7fc00000u);
    float inf = f_bits(0x7f800000u);
    memcpy(keep, c, sizeof c);
    if (ztensor_gemm_f32(c, a, b, 2, 2, 2, nan, 1.0f))
        return 1;
    if (!span_same(c, keep, 4))
        return 1;
    b[0] = inf;
    if (ztensor_gemm_f32(c, a, b, 2, 2, 2, 1.0f, 1.0f))
        return 1;
    if (!span_same(c, keep, 4))
        return 1;
    b[0] = 5;
    if (ztensor_gemm_f32(a, a, b, 2, 2, 2, 1.0f, 1.0f))
        return 1;
    if (a[0] != 1.0f || a[3] != 4.0f)
        return 1;
    c[0] = nan;
    if (ztensor_gemm_f32(c, a, b, 2, 2, 2, 1.0f, 1.0f))
        return 1;
    if (c[1] != 9.0f || c[2] != 9.0f || c[3] != 9.0f)
        return 1;
    if (memcmp(&c[0], &nan, sizeof nan) != 0)
        return 1;
    return 0;
}

static int test_quant_roundtrip(void)
{
    float x[64];
    int8_t q[64];
    float scale = 42.0f;
    float peak = 100.0f;
    float worst = 0.0f;
    uint32_t i;
    int8_t poison[64];
    for (i = 0; i < 64u; i++)
        x[i] = (float)((int)i - 20);
    x[10] = 100.0f;
    x[11] = -80.0f;
    memset(poison, 7, sizeof poison);
    x[0] = f_bits(0x7fc00000u);
    if (ztensor_quantize_i8_row(poison, &scale, x, 64u))
        return 1;
    if (scale != 42.0f || poison[3] != 7)
        return 1;
    x[0] = -20.0f;
    if (!ztensor_quantize_i8_row(q, &scale, x, 64u))
        return 1;
    for (i = 0; i < 64u; i++) {
        float back = scale * (float)q[i];
        float err = back - x[i];
        if (err < 0.0f)
            err = -err;
        if (err > worst)
            worst = err;
    }
    if (!(worst / peak < 0.01f))
        return 1;
    return 0;
}

static int test_quant_zero(void)
{
    float x[4] = {0, 0, 0, 0};
    int8_t q[4] = {3, 3, 3, 3};
    float scale = 5.0f;
    if (!ztensor_quantize_i8_row(q, &scale, x, 4u))
        return 1;
    if (scale != 0.0f || q[0] != 0 || q[3] != 0)
        return 1;
    return 0;
}

static int test_q8_ref(void)
{
    float row[4] = {1.0f, -2.0f, 0.5f, 4.0f};
    float xv[4] = {0.5f, -1.0f, 2.0f, 0.25f};
    int8_t w[4], xq[4];
    float ws, xs, y, ref;
    uint32_t j;
    if (!ztensor_quantize_i8_row(w, &ws, row, 4u))
        return 1;
    if (!ztensor_quantize_i8_row(xq, &xs, xv, 4u))
        return 1;
    if (!ztensor_q8_matvec(&y, w, &ws, xq, xs, 1u, 4u))
        return 1;
    ref = 0.0f;
    for (j = 0; j < 4u; j++)
        ref += row[j] * xv[j];
    {
        float err = y - ref;
        float den = ref < 0.0f ? -ref : ref;
        if (den < 1.0f)
            den = 1.0f;
        if (err < 0.0f)
            err = -err;
        if (err > den * 0.02f)
            return 1;
    }
    if (ztensor_q8_matvec(&y, w, &ws, xq, f_bits(0x7f800000u), 1u, 4u))
        return 1;
    return 0;
}

static int test_rmsnorm(void)
{
    float x[2] = {3.0f, 4.0f};
    float w[2] = {2.0f, 0.5f};
    float out[2];
    double inv = 1.0 / 3.53553390593;
    float z[2] = {0, 0};
    float wz[2] = {1, 1};
    if (!ztensor_rmsnorm(out, x, w, 2u, 1.0e-6f))
        return 1;
    if (!near_f(out[0], 6.0 * inv, 1.0e-4))
        return 1;
    if (!near_f(out[1], 2.0 * inv, 1.0e-4))
        return 1;
    if (!ztensor_rmsnorm(out, z, wz, 2u, 1.0f))
        return 1;
    if (out[0] != 0.0f || out[1] != 0.0f)
        return 1;
    if (ztensor_rmsnorm(out, x, w, 2u, 0.0f))
        return 1;
    {
        float edge_x[2] = {0.0f, 1.0f};
        float edge_w[2] = {1.0f, FLT_MAX};
        float keep[2] = {17.0f, -23.0f};
        memcpy(out, keep, sizeof out);
        if (ztensor_rmsnorm(out, edge_x, edge_w, 2u, 0.25f))
            return 1;
        if (memcmp(out, keep, sizeof out) != 0)
            return 1;
    }
    return 0;
}

static int test_softmax(void)
{
    float x[3] = {1, 1, 1};
    float out[3];
    float ext[2] = {-1000.0f, 1000.0f};
    float eout[2];
    double sum = 0.0;
    uint32_t i;
    if (!ztensor_softmax(out, x, 3u))
        return 1;
    for (i = 0; i < 3u; i++) {
        if (!((out[i] > 0.30f) && (out[i] < 0.37f)))
            return 1;
        sum += (double)out[i];
    }
    if (sum < 0.999999 || sum > 1.000001)
        return 1;
    if (!ztensor_softmax(eout, ext, 2u))
        return 1;
    if (eout[0] != 0.0f || eout[1] != 1.0f)
        return 1;
    ext[0] = f_bits(0x7fc00000u);
    if (ztensor_softmax(eout, ext, 2u))
        return 1;
    return 0;
}

static int test_silu(void)
{
    float gate[2] = {0.0f, 2.0f};
    float up[2] = {4.0f, 1.0f};
    float out[2];
    float expect = 1.76159415596f;
    if (!ztensor_silu_mul(out, gate, up, 2u))
        return 1;
    if (out[0] != 0.0f)
        return 1;
    if (!near_f(out[1], expect, 1.0e-5))
        return 1;
    gate[0] = f_bits(0x7f800000u);
    if (ztensor_silu_mul(out, gate, up, 2u))
        return 1;
    {
        float edge_gate[2] = {-61.0f, FLT_MAX};
        float edge_up[2] = {1.0e30f, FLT_MAX};
        float keep[2] = {19.0f, -29.0f};
        if (!ztensor_silu_mul(out, edge_gate, edge_up, 1u))
            return 1;
        if (!near_f(out[0], -196502.0, 1.0))
            return 1;
        memcpy(out, keep, sizeof out);
        if (ztensor_silu_mul(out, edge_gate, edge_up, 2u))
            return 1;
        if (memcmp(out, keep, sizeof out) != 0)
            return 1;
    }
    return 0;
}

static double norm2(const float *v, uint32_t n)
{
    double s = 0.0;
    uint32_t i;
    for (i = 0; i < n; i++)
        s += (double)v[i] * (double)v[i];
    return s;
}

static int test_rope(void)
{
    float v[4] = {1.0f, -2.0f, 0.5f, 3.0f};
    float copy[4];
    double n0, n1, d;
    memcpy(copy, v, sizeof v);
    if (!ztensor_rope_apply(v, 4u, 0u, 10000.0f))
        return 1;
    if (!span_same(v, copy, 4u))
        return 1;
    n0 = norm2(v, 4u);
    if (!ztensor_rope_apply(v, 4u, 5u, 10000.0f))
        return 1;
    n1 = norm2(v, 4u);
    d = n1 - n0;
    if (d < 0.0)
        d = -d;
    if (d > 1.0e-5)
        return 1;
    if (ztensor_rope_apply(v, 3u, 1u, 10000.0f))
        return 1;
    if (ztensor_rope_apply(v, 4u, 1u, 1.0f))
        return 1;
    return 0;
}

static int test_attn(void)
{
    float q[2] = {1.0f, 0.0f};
    float k[4] = {1.0f, 0.0f, 1.0f, 0.0f};
    float v[4] = {1.0f, 0.0f, 3.0f, 0.0f};
    float scores[2];
    float out[2] = {9.0f, 9.0f};
    if (!ztensor_causal_attention_head(out, q, k, v, 2u, 2u, scores))
        return 1;
    if (out[0] != 2.0f || out[1] != 0.0f)
        return 1;
    if (ztensor_causal_attention_head(out, q, k, v, 0u, 2u, scores))
        return 1;
    q[0] = f_bits(0x7fc00000u);
    out[0] = 4.0f;
    if (ztensor_causal_attention_head(out, q, k, v, 2u, 2u, scores))
        return 1;
    if (out[0] != 4.0f)
        return 1;
    {
        float precise_q[2] = {1.0f, 1.0f};
        float precise_k[4] = {134217728.0f, 0.0f, 134217728.0f, 3.0f};
        float precise_v[4] = {0.0f, 0.0f, 2.0f, 0.0f};
        float precise_scores[2];
        float precise_out[2] = {9.0f, 9.0f};
        if (!ztensor_causal_attention_head(precise_out, precise_q, precise_k,
                                           precise_v, 2u, 2u, precise_scores))
            return 1;
        if (!near_f(precise_out[0], 1.785916, 1.0e-4)
            || precise_out[1] != 0.0f)
            return 1;
    }
    {
        float large_q[1] = {1.0f};
        float large_k[2] = {1.0f, 1.0f};
        float large_v[2] = {FLT_MAX, FLT_MAX};
        float large_scores[2];
        float large_out = 0.0f;
        if (!ztensor_causal_attention_head(&large_out, large_q, large_k, large_v,
                                           2u, 1u, large_scores))
            return 1;
        if (large_out != FLT_MAX)
            return 1;
    }
    return 0;
}

static int in_u(unsigned got, unsigned lo, unsigned hi)
{
    return got >= lo && got <= hi;
}

static int test_color(uint8_t r, uint8_t g, uint8_t b,
                      unsigned ylo, unsigned yhi,
                      unsigned ulo, unsigned uhi,
                      unsigned vlo, unsigned vhi)
{
    enum { W = 8, H = 8 };
    uint8_t rgba[W * H * 4];
    uint8_t back[W * H * 4];
    uint8_t y[W * H], u[W * H / 4], v[W * H / 4];
    uint32_t i;
    for (i = 0; i < W * H; i++) {
        rgba[i * 4u] = r;
        rgba[i * 4u + 1u] = g;
        rgba[i * 4u + 2u] = b;
        rgba[i * 4u + 3u] = 200;
    }
    if (!zmedia_rgba_to_yuv420p(y, u, v, sizeof y, sizeof u, sizeof v,
                                rgba, sizeof rgba, W, H))
        return 1;
    if (!in_u(y[0], ylo, yhi) || !in_u(u[0], ulo, uhi) || !in_u(v[0], vlo, vhi))
        return 1;
    if (!zmedia_yuv420p_to_rgba(back, sizeof back, y, u, v,
                                sizeof y, sizeof u, sizeof v, W, H))
        return 1;
    if (!in_u(back[0], r > 8 ? r - 8 : 0, r + 8u))
        return 1;
    if (!in_u(back[1], g > 8 ? g - 8 : 0, g + 8u))
        return 1;
    if (!in_u(back[2], b > 8 ? b - 8 : 0, b + 8u))
        return 1;
    if (back[3] != 255)
        return 1;
    return 0;
}

static int test_colors(void)
{
    if (test_color(255, 0, 0, 40, 80, 70, 140, 220, 255))
        return 1;
    if (test_color(0, 255, 0, 160, 210, 0, 80, 0, 80))
        return 1;
    if (test_color(0, 0, 255, 5, 40, 200, 255, 80, 160))
        return 1;
    if (test_color(255, 255, 255, 250, 255, 120, 136, 120, 136))
        return 1;
    if (test_color(0, 0, 0, 0, 2, 120, 136, 120, 136))
        return 1;
    return 0;
}

static int test_media_closed(void)
{
    uint8_t y[8], u[4], v[4], rgba[16];
    memset(y, 0x5a, sizeof y);
    memset(u, 0x5a, sizeof u);
    memset(v, 0x5a, sizeof v);
    memset(rgba, 0x11, sizeof rgba);
    if (zmedia_rgba_to_yuv420p(y, u, v, sizeof y, sizeof u, sizeof v,
                               rgba, sizeof rgba, 3u, 2u))
        return 1;
    if (y[0] != 0x5a || u[0] != 0x5a)
        return 1;
    if (zmedia_rgba_to_yuv420p(y, u, v, 3u, sizeof u, sizeof v,
                               rgba, sizeof rgba, 2u, 2u))
        return 1;
    if (y[0] != 0x5a)
        return 1;
    if (zmedia_yuv420p_to_rgba(rgba, 7u, y, u, v, sizeof y, sizeof u, sizeof v,
                               2u, 2u))
        return 1;
    if (rgba[0] != 0x11)
        return 1;
    return 0;
}

static int test_media_alias(void)
{
    uint8_t y[8], u[4], v[4], rgba[16];
    memset(y, 0x5a, sizeof y);
    memset(u, 0x5a, sizeof u);
    memset(v, 0x5a, sizeof v);
    memset(rgba, 0x11, sizeof rgba);
    if (zmedia_rgba_to_yuv420p(y, u, u, sizeof y, sizeof u, sizeof u,
                               rgba, sizeof rgba, 2u, 2u))
        return 1;
    if (zmedia_yuv420p_to_rgba(rgba, sizeof rgba, y, u, u,
                               sizeof y, sizeof u, sizeof u, 2u, 2u))
        return 1;
    if (zmedia_rgba_to_yuv420p(rgba, u, v, sizeof rgba, sizeof u, sizeof v,
                               rgba, sizeof rgba, 2u, 2u))
        return 1;
    if (zmedia_yuv420p_to_rgba(rgba, sizeof rgba, rgba, u, v,
                               sizeof rgba, sizeof u, sizeof v, 2u, 2u))
        return 1;
    if (y[0] != 0x5a || u[0] != 0x5a || v[0] != 0x5a || rgba[0] != 0x11)
        return 1;
    return 0;
}

static struct zmedia_frame frame_of(int64_t pts, uint8_t key)
{
    struct zmedia_frame f;
    f.pts_us = pts;
    f.width = 16;
    f.height = 16;
    f.format = ZMEDIA_FMT_YUV420P;
    f.keyframe = key;
    return f;
}

static int test_ring_order(struct zmedia_frame_ring *ring)
{
    struct zmedia_frame ring_src;
    struct zmedia_frame out;
    if (!zmedia_ring_pop(ring, &out) || out.pts_us != 10 || out.keyframe != 1)
        return 1;
    ring_src = frame_of(40, 0);
    if (!zmedia_ring_push(ring, &ring_src))
        return 1;
    if (!zmedia_ring_pop(ring, &out) || out.pts_us != 20)
        return 1;
    if (!zmedia_ring_pop(ring, &out) || out.pts_us != 40)
        return 1;
    if (zmedia_ring_pop(ring, &out))
        return 1;
    return 0;
}

static int test_ring(void)
{
    struct zmedia_frame slots[2];
    struct zmedia_frame ring_src;
    struct zmedia_frame_ring ring;
    if (!zmedia_ring_init(&ring, slots, 2u))
        return 1;
    ring_src = frame_of(10, 1);
    if (!zmedia_ring_push(&ring, &ring_src))
        return 1;
    ring_src = frame_of(10, 0);
    if (zmedia_ring_push(&ring, &ring_src))
        return 1;
    if (zmedia_ring_drops(&ring) != 0 || zmedia_ring_count(&ring) != 1u)
        return 1;
    ring_src = frame_of(20, 0);
    if (!zmedia_ring_push(&ring, &ring_src))
        return 1;
    ring_src = frame_of(30, 0);
    if (zmedia_ring_push(&ring, &ring_src))
        return 1;
    if (zmedia_ring_drops(&ring) != 1 || zmedia_ring_count(&ring) != 2u)
        return 1;
    return test_ring_order(&ring);
}

static int test_ring_alias(void)
{
    union {
        struct zmedia_frame slots[2];
        struct zmedia_frame_ring ring;
    } overlap;
    if (zmedia_ring_init(&overlap.ring, overlap.slots, 2u))
        return 1;
    return 0;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void print_fixed(const char *label, double v)
{
    uint64_t u;
    if (!(v >= 0.0) || v > 1.0e12)
        v = 0.0;
    u = (uint64_t)(v * 1000.0 + 0.5);
    printf("%s %llu.%03u\n", label,
           (unsigned long long)(u / 1000ull), (unsigned)(u % 1000ull));
}

static int bench_gemm(void)
{
    static float a[128 * 128], b[128 * 128], c[128 * 128];
    uint32_t i, reps = 0;
    uint64_t t0, t1;
    double sec, ms, gflops;
    for (i = 0; i < 128u * 128u; i++) {
        a[i] = (float)((int)(i % 9u) - 4) * 0.01f;
        b[i] = (float)((int)(i % 7u) - 3) * 0.02f;
    }
    t0 = now_ns();
    do {
        if (!ztensor_gemm_f32(c, a, b, 128, 128, 128, 1.0f, 0.0f))
            return 1;
        reps++;
        t1 = now_ns();
    } while (reps < 4u || (t1 > t0 && t1 - t0 < 20000000ull && reps < 80u));
    if (t1 <= t0)
        return 1;
    sec = (double)(t1 - t0) / 1.0e9;
    ms = sec / (double)reps * 1000.0;
    gflops = (2.0 * 128.0 * 128.0 * 128.0 * (double)reps) / sec / 1.0e9;
    print_fixed("bench gemm_128_ms", ms);
    print_fixed("bench gemm_128_gflops", gflops);
    return 0;
}

static int bench_q8(void)
{
    static int8_t w[512 * 512];
    static float ws[512];
    static int8_t x[512];
    static float y[512];
    uint32_t i, reps = 0;
    uint64_t t0, t1;
    double sec, us, gops;
    for (i = 0; i < 512u * 512u; i++)
        w[i] = (int8_t)((int)(i % 17u) - 8);
    for (i = 0; i < 512u; i++) {
        ws[i] = 0.02f;
        x[i] = (int8_t)((int)(i % 9u) - 4);
    }
    t0 = now_ns();
    do {
        if (!ztensor_q8_matvec(y, w, ws, x, 0.03f, 512u, 512u))
            return 1;
        reps++;
        t1 = now_ns();
    } while (reps < 4u || (t1 > t0 && t1 - t0 < 20000000ull && reps < 200u));
    if (t1 <= t0)
        return 1;
    sec = (double)(t1 - t0) / 1.0e9;
    us = sec / (double)reps * 1.0e6;
    gops = (2.0 * 512.0 * 512.0 * (double)reps) / sec / 1.0e9;
    print_fixed("bench q8_512_us", us);
    print_fixed("bench q8_512_gops", gops);
    return 0;
}

static int bench_media(void)
{
    enum { W = 640, H = 360 };
    static uint8_t rgba[W * H * 4];
    static uint8_t y[W * H];
    static uint8_t u[W * H / 4];
    static uint8_t v[W * H / 4];
    uint32_t i, reps = 0;
    uint64_t t0, t1;
    double sec, ms, fps;
    for (i = 0; i < W * H; i++) {
        rgba[i * 4u] = (uint8_t)(i * 3u);
        rgba[i * 4u + 1u] = (uint8_t)(i * 5u);
        rgba[i * 4u + 2u] = (uint8_t)(i * 7u);
        rgba[i * 4u + 3u] = 255;
    }
    t0 = now_ns();
    do {
        if (!zmedia_rgba_to_yuv420p(y, u, v, sizeof y, sizeof u, sizeof v,
                                    rgba, sizeof rgba, W, H))
            return 1;
        reps++;
        t1 = now_ns();
    } while (reps < 2u || (t1 > t0 && t1 - t0 < 20000000ull && reps < 60u));
    if (t1 <= t0)
        return 1;
    sec = (double)(t1 - t0) / 1.0e9;
    ms = sec / (double)reps * 1000.0;
    fps = (double)reps / sec;
    print_fixed("bench yuv_640x360_ms", ms);
    print_fixed("bench yuv_640x360_fps", fps);
    return 0;
}

static int run_named(int (*fn)(void), const char *name)
{
    if (fn()) {
        fail(name);
        return 1;
    }
    return 0;
}

int main(void)
{
    run_named(test_numel, "numel");
    run_named(test_view, "view");
    run_named(test_gemm_oracle, "gemm oracle");
    run_named(test_gemm_beta0, "gemm beta0");
    run_named(test_gemm_closed, "gemm closed");
    run_named(test_quant_roundtrip, "quant");
    run_named(test_quant_zero, "quant zero");
    run_named(test_q8_ref, "q8");
    run_named(test_rmsnorm, "rmsnorm");
    run_named(test_softmax, "softmax");
    run_named(test_silu, "silu");
    run_named(test_rope, "rope");
    run_named(test_attn, "attn");
    run_named(test_colors, "colors");
    run_named(test_media_closed, "media");
    run_named(test_media_alias, "media alias");
    run_named(test_ring, "ring");
    run_named(test_ring_alias, "ring alias");
    if (g_fail)
        return 1;
    if (bench_gemm() || bench_q8() || bench_media()) {
        fail("bench");
        return 1;
    }
    puts("ztensor tests passed");
    return 0;
}
