/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: ztensor selftest and the three package benchmarks. */
#define _POSIX_C_SOURCE 200809L

#include "ztensor/ztensor.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static float f_bits(uint32_t u)
{
    float f;
    memcpy(&f, &u, sizeof f);
    return f;
}

static int self_math(void)
{
    float a[4] = {1, 0, 0, 1};
    float b[4] = {2, 3, 4, 5};
    float c[4] = {0, 0, 0, 0};
    float row[4] = {10, -10, 5, 0};
    float xv[4] = {1, 2, 3, 4};
    int8_t q[4], xq[4];
    float scale = -1.0f, xs = -1.0f, y = 0.0f;
    if (!ztensor_gemm_f32(c, a, b, 2, 2, 2, 1.0f, 0.0f))
        return 1;
    if (c[0] != 2.0f || c[1] != 3.0f || c[2] != 4.0f || c[3] != 5.0f)
        return 1;
    c[0] = f_bits(0x7fc00000u);
    if (ztensor_gemm_f32(a, a, b, 2, 2, 2, 1.0f, 1.0f))
        return 1;
    if (!ztensor_quantize_i8_row(q, &scale, row, 4u))
        return 1;
    if (!(scale > 0.0f))
        return 1;
    if (!ztensor_quantize_i8_row(xq, &xs, xv, 4u))
        return 1;
    if (!ztensor_q8_matvec(&y, q, &scale, xq, xs, 1u, 4u))
        return 1;
    return 0;
}

static int self_ml(void)
{
    float x[2] = {3, 4};
    float w[2] = {1, 1};
    float out[2];
    float ext[2] = {-1000.0f, 1000.0f};
    float gate[1] = {0};
    float up[1] = {3};
    float rope[4] = {1, 2, 3, 4};
    float q[2] = {1, 0};
    float k[4] = {1, 0, 1, 0};
    float v[4] = {1, 0, 3, 0};
    float scores[2];
    double n0 = 0, n1 = 0;
    uint32_t i;
    if (!ztensor_rmsnorm(out, x, w, 2u, 1.0e-6f))
        return 1;
    if (!ztensor_softmax(out, ext, 2u))
        return 1;
    if (out[0] != 0.0f || out[1] != 1.0f)
        return 1;
    if (!ztensor_silu_mul(out, gate, up, 1u) || out[0] != 0.0f)
        return 1;
    for (i = 0; i < 4u; i++)
        n0 += (double)rope[i] * (double)rope[i];
    if (!ztensor_rope_apply(rope, 4u, 3u, 10000.0f))
        return 1;
    for (i = 0; i < 4u; i++)
        n1 += (double)rope[i] * (double)rope[i];
    if (n1 - n0 > 1.0e-4 || n0 - n1 > 1.0e-4)
        return 1;
    if (!ztensor_causal_attention_head(out, q, k, v, 2u, 2u, scores))
        return 1;
    if (out[0] != 2.0f || out[1] != 0.0f)
        return 1;
    return 0;
}

static int self_color(void)
{
    uint8_t rgba[8 * 8 * 4];
    uint8_t back[8 * 8 * 4];
    uint8_t y[64], u[16], v[16];
    uint32_t i;
    memset(rgba, 0, sizeof rgba);
    for (i = 0; i < 64u; i++)
        rgba[i * 4u] = 255;
    if (!zmedia_rgba_to_yuv420p(y, u, v, sizeof y, sizeof u, sizeof v,
                                rgba, sizeof rgba, 8u, 8u))
        return 1;
    if (y[0] < 40u || v[0] < 200u)
        return 1;
    if (!zmedia_yuv420p_to_rgba(back, sizeof back, y, u, v,
                                sizeof y, sizeof u, sizeof v, 8u, 8u))
        return 1;
    if (back[0] < 240u || back[3] != 255)
        return 1;
    if (zmedia_rgba_to_yuv420p(y, u, v, sizeof y, sizeof u, sizeof v,
                               rgba, sizeof rgba, 3u, 2u))
        return 1;
    return 0;
}

static int self_ring(void)
{
    struct zmedia_frame slots[2];
    struct zmedia_frame fr, out;
    struct zmedia_frame_ring ring;
    if (!zmedia_ring_init(&ring, slots, 2u))
        return 1;
    fr.pts_us = 1;
    fr.width = 8;
    fr.height = 8;
    fr.format = ZMEDIA_FMT_RGBA8;
    fr.keyframe = 1;
    if (!zmedia_ring_push(&ring, &fr))
        return 1;
    fr.pts_us = 2;
    fr.keyframe = 0;
    if (!zmedia_ring_push(&ring, &fr))
        return 1;
    fr.pts_us = 3;
    if (zmedia_ring_push(&ring, &fr) || zmedia_ring_drops(&ring) != 1)
        return 1;
    if (!zmedia_ring_pop(&ring, &out) || out.pts_us != 1)
        return 1;
    fr.pts_us = 4;
    if (!zmedia_ring_push(&ring, &fr))
        return 1;
    if (!zmedia_ring_pop(&ring, &out) || out.pts_us != 2)
        return 1;
    if (!zmedia_ring_pop(&ring, &out) || out.pts_us != 4)
        return 1;
    return 0;
}

static int self_media(void)
{
    if (self_color())
        return 1;
    return self_ring();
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
        a[i] = 0.01f;
        b[i] = 0.02f;
    }
    t0 = now_ns();
    do {
        if (!ztensor_gemm_f32(c, a, b, 128, 128, 128, 1.0f, 0.0f))
            return 1;
        reps++;
        t1 = now_ns();
    } while (reps < 4u || (t1 > t0 && t1 - t0 < 20000000ull && reps < 80u));
    sec = (double)(t1 - t0) / 1.0e9;
    ms = sec / (double)reps * 1000.0;
    gflops = (2.0 * 128.0 * 128.0 * 128.0 * (double)reps) / sec / 1.0e9;
    print_fixed("bench gemm_128_ms", ms);
    print_fixed("bench gemm_128_gflops", gflops);
    return t1 > t0 ? 0 : 1;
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
        w[i] = 3;
    for (i = 0; i < 512u; i++) {
        ws[i] = 0.02f;
        x[i] = 1;
    }
    t0 = now_ns();
    do {
        if (!ztensor_q8_matvec(y, w, ws, x, 0.03f, 512u, 512u))
            return 1;
        reps++;
        t1 = now_ns();
    } while (reps < 4u || (t1 > t0 && t1 - t0 < 20000000ull && reps < 200u));
    sec = (double)(t1 - t0) / 1.0e9;
    us = sec / (double)reps * 1.0e6;
    gops = (2.0 * 512.0 * 512.0 * (double)reps) / sec / 1.0e9;
    print_fixed("bench q8_512_us", us);
    print_fixed("bench q8_512_gops", gops);
    return t1 > t0 ? 0 : 1;
}

static int bench_media(void)
{
    enum { W = 640, H = 360 };
    static uint8_t rgba[W * H * 4];
    static uint8_t y[W * H], u[W * H / 4], v[W * H / 4];
    uint32_t reps = 0;
    uint64_t t0, t1;
    double sec, ms, fps;
    memset(rgba, 40, sizeof rgba);
    t0 = now_ns();
    do {
        if (!zmedia_rgba_to_yuv420p(y, u, v, sizeof y, sizeof u, sizeof v,
                                    rgba, sizeof rgba, W, H))
            return 1;
        reps++;
        t1 = now_ns();
    } while (reps < 2u || (t1 > t0 && t1 - t0 < 20000000ull && reps < 60u));
    sec = (double)(t1 - t0) / 1.0e9;
    ms = sec / (double)reps * 1000.0;
    fps = (double)reps / sec;
    print_fixed("bench yuv_640x360_ms", ms);
    print_fixed("bench yuv_640x360_fps", fps);
    return t1 > t0 ? 0 : 1;
}

static int selftest(void)
{
    if (self_math()) {
        fprintf(stderr, "ztensor: math selftest failed\n");
        return 1;
    }
    if (self_ml()) {
        fprintf(stderr, "ztensor: ml selftest failed\n");
        return 1;
    }
    if (self_media()) {
        fprintf(stderr, "ztensor: media selftest failed\n");
        return 1;
    }
    if (bench_gemm() || bench_q8() || bench_media()) {
        fprintf(stderr, "ztensor: bench failed\n");
        return 1;
    }
    puts("ztensor selftest ok");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: ztensor selftest\n");
    return 2;
}
