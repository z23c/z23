/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztexcook/ztexcook.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { ZTC_N = 128, ZTC_PIX = ZTC_N * ZTC_N };

static uint8_t g_albedo[ZTC_PIX * 4];
static uint8_t g_rough[ZTC_PIX];
static uint8_t g_nrm[ZTC_PIX * 4];
static uint8_t g_xy[ZTC_PIX * 2];
static uint8_t g_cooked[256 * 1024];
static uint8_t g_scratch[ZTC_PIX * 4];
static uint8_t g_decoded[ZTC_PIX * 4];

static uint8_t sat_u8(int v)
{
    if (v < 0)
        return 0;
    if (v > 255)
        return 255;
    return (uint8_t)v;
}

static uint8_t unorm_sn(float v)
{
    int q = (int)((v * 0.5f + 0.5f) * 255.0f + 0.5f);

    if (q < 0)
        return 0;
    if (q > 255)
        return 255;
    return (uint8_t)q;
}

static void fill_albedo(void)
{
    int y;
    int rad = ZTC_N / 5;

    for (y = 0; y < ZTC_N; y++) {
        int x;
        for (x = 0; x < ZTC_N; x++) {
            int dx = x - ZTC_N / 2;
            int dy = y - ZTC_N / 3;
            int disc = (dx * dx + dy * dy) < (rad * rad) ? 36 : 0;
            uint8_t *px = g_albedo + ((size_t)y * ZTC_N + (size_t)x) * 4u;
            px[0] = sat_u8(32 + (x * 160) / (ZTC_N - 1) + disc);
            px[1] = sat_u8(24 + (y * 150) / (ZTC_N - 1));
            px[2] = sat_u8(40 + ((x + y) * 80) / (2 * ZTC_N - 2));
            px[3] = 255;
        }
    }
}

static void fill_rough(void)
{
    int y;

    for (y = 0; y < ZTC_N; y++) {
        int x;
        for (x = 0; x < ZTC_N; x++) {
            int v = 48 + (x * 40) / (ZTC_N - 1) + (y * 24) / (ZTC_N - 1);
            g_rough[(size_t)y * ZTC_N + (size_t)x] = sat_u8(v);
        }
    }
}

static void fill_normal(void)
{
    int y;

    for (y = 0; y < ZTC_N; y++) {
        int x;
        for (x = 0; x < ZTC_N; x++) {
            float fx = (float)(x - ZTC_N / 2);
            float fy = (float)(y - ZTC_N / 2);
            float nx = -fx;
            float ny = -fy;
            float nz = (float)ZTC_N * 0.45f;
            float inv = 1.0f / sqrtf(nx * nx + ny * ny + nz * nz);
            uint8_t *p = g_nrm + ((size_t)y * ZTC_N + (size_t)x) * 4u;
            uint8_t *q = g_xy + ((size_t)y * ZTC_N + (size_t)x) * 2u;
            p[0] = unorm_sn(nx * inv);
            p[1] = unorm_sn(ny * inv);
            p[2] = unorm_sn(nz * inv);
            p[3] = 255;
            q[0] = p[0];
            q[1] = p[1];
        }
    }
}

static int decode_base(int format, size_t cooked_n, uint32_t ch)
{
    const uint8_t *pay = g_cooked + ZTC_HEADER_BYTES;
    size_t pay_n = cooked_n - ZTC_HEADER_BYTES;
    size_t raw = (size_t)ZTC_PIX * ch;

    if (format == ZTC_BC1)
        return ztc_bc1_decode(pay, pay_n, ZTC_N, ZTC_N, g_decoded, raw);
    if (format == ZTC_BC4)
        return ztc_bc4_decode(pay, pay_n, ZTC_N, ZTC_N, g_decoded, raw);
    if (format == ZTC_BC5)
        return ztc_bc5_decode(pay, pay_n, ZTC_N, ZTC_N, g_decoded, raw);
    if (format == ZTC_BC7)
        return ztc_bc7_decode(pay, pay_n, ZTC_N, ZTC_N, g_decoded, raw);
    return ZTC_ERR_FORMAT;
}

static int report(const char *name, double psnr, double min_psnr, size_t raw,
                  size_t cooked_n)
{
    uint64_t dig = ztc_fnv1a64(g_cooked, cooked_n);

    if (psnr < min_psnr) {
        fprintf(stderr, "ztexcook %s psnr %.3f below %.3f\n", name, psnr, min_psnr);
        return 1;
    }
    printf("ztexcook %s psnr=%.2f ratio=%.3f bytes=%zu digest=%016" PRIx64 "\n",
           name, psnr, (double)raw / (double)cooked_n, cooked_n, dig);
    return 0;
}

static int run_one(const char *name, int format, const uint8_t *src, uint32_t ch,
                   int space, double min_psnr)
{
    size_t out_n = 0;
    size_t raw = (size_t)ZTC_PIX * ch;
    size_t sn = ztc_cook_scratch_bytes(ZTC_N, ZTC_N, ch);
    struct ztc_header hdr;
    int rc;
    double psnr;

    rc = ztc_cook_texture(format, src, raw, ZTC_N, ZTC_N, space, ZTC_FILTER_BOX,
                          g_cooked, sizeof g_cooked, &out_n, g_scratch, sn);
    if (rc != ZTC_OK) {
        fprintf(stderr, "ztexcook %s cook %s\n", name, ztc_status_str(rc));
        return 1;
    }
    rc = ztc_parse_header(g_cooked, out_n, &hdr);
    if (rc != ZTC_OK || hdr.mip_count != ztc_mip_count(ZTC_N, ZTC_N)) {
        fprintf(stderr, "ztexcook %s header %s\n", name, ztc_status_str(rc));
        return 1;
    }
    rc = decode_base(format, out_n, ch);
    if (rc != ZTC_OK) {
        fprintf(stderr, "ztexcook %s decode %s\n", name, ztc_status_str(rc));
        return 1;
    }
    psnr = ztc_psnr(src, g_decoded, raw);
    return report(name, psnr, min_psnr, raw, out_n);
}

int main(void)
{
    int rc;

    fill_albedo();
    fill_rough();
    fill_normal();
    rc = run_one("bc1", ZTC_BC1, g_albedo, 4, ZTC_SPACE_SRGB, 34.0);
    rc |= run_one("bc4", ZTC_BC4, g_rough, 1, ZTC_SPACE_LINEAR, 42.0);
    rc |= run_one("bc5", ZTC_BC5, g_xy, 2, ZTC_SPACE_NORMAL, 42.0);
    rc |= run_one("bc7", ZTC_BC7, g_albedo, 4, ZTC_SPACE_SRGB, 38.0);
    if (rc != 0)
        return 1;
    printf("ztexcook ok\n");
    return 0;
}
