/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztexcook/ztexcook.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fail;

static void expect_eq(int got, int want, const char *msg)
{
    if (got == want)
        return;
    fprintf(stderr, "FAIL %s got %d want %d\n", msg, got, want);
    g_fail = 1;
}

static void expect_true(int cond, const char *msg)
{
    if (cond)
        return;
    fprintf(stderr, "FAIL %s\n", msg);
    g_fail = 1;
}

static void test_layout(void)
{
    uint32_t w = 0;
    uint32_t h = 0;

    expect_eq((int)ztc_mip_count(0, 4), 0, "mip count zero");
    expect_eq((int)ztc_mip_count(1, 1), 1, "mip count 1");
    expect_eq((int)ztc_mip_count(128, 64), 8, "mip count 128");
    expect_eq((int)ztc_mip_offset(4, 4, 0, 4), 0, "offset 0");
    expect_eq((int)ztc_mip_offset(4, 4, 1, 4), 64, "offset 1");
    expect_eq((int)ztc_mip_offset(4, 4, 2, 4), 80, "offset 2");
    expect_eq(ztc_mip_dim(8, 4, 2, &w, &h), ZTC_OK, "dim ok");
    expect_eq((int)w, 2, "dim w");
    expect_eq((int)h, 1, "dim h");
    expect_eq((int)ztc_mip_bytes(4, 4, 3, 4), 84, "pyramid bytes");
}

static void test_srgb_box(void)
{
    uint8_t src[16] = {
        0, 0, 0, 255, 255, 255, 255, 255,
        0, 0, 0, 255, 255, 255, 255, 255
    };
    uint8_t dst[4];
    uint32_t w = 0;
    uint32_t h = 0;
    int rc = ztc_mip_down(src, 2, 2, dst, sizeof dst, ZTC_SPACE_SRGB,
                          ZTC_FILTER_BOX, 4, &w, &h);

    expect_eq(rc, ZTC_OK, "srgb down");
    expect_eq((int)w, 1, "srgb w");
    expect_eq((int)h, 1, "srgb h");
    expect_true(dst[0] >= 180 && dst[0] <= 196, "srgb linear average");
    expect_eq(dst[0], dst[1], "srgb channels");
    expect_eq(dst[2], dst[0], "srgb blue");
    expect_eq(dst[3], 255, "srgb alpha");
    expect_true(dst[0] > 160, "srgb not gamma mean");
}

static void test_triangle_constant(void)
{
    uint8_t src[16];
    uint8_t dst[4];
    uint32_t w = 0;
    uint32_t h = 0;
    int i;
    int rc;

    for (i = 0; i < 4; i++) {
        src[i * 4 + 0] = 40;
        src[i * 4 + 1] = 90;
        src[i * 4 + 2] = 200;
        src[i * 4 + 3] = 255;
    }
    rc = ztc_mip_down(src, 2, 2, dst, sizeof dst, ZTC_SPACE_LINEAR,
                      ZTC_FILTER_TRIANGLE, 4, &w, &h);
    expect_eq(rc, ZTC_OK, "tri down");
    expect_eq(dst[0], 40, "tri r");
    expect_eq(dst[1], 90, "tri g");
    expect_eq(dst[2], 200, "tri b");
}

static int near1(uint8_t r, uint8_t g, uint8_t b)
{
    float x = (float)r / 255.0f * 2.0f - 1.0f;
    float y = (float)g / 255.0f * 2.0f - 1.0f;
    float z = (float)b / 255.0f * 2.0f - 1.0f;
    float len = sqrtf(x * x + y * y + z * z);

    return len > 0.94f && len < 1.06f;
}

static void test_normal_len(void)
{
    enum { N = 8 };
    uint8_t src[N * N * 4];
    uint8_t dst[4 * 4 * 4];
    uint32_t w = 0;
    uint32_t h = 0;
    int y;
    int rc;

    for (y = 0; y < N; y++) {
        int x;
        for (x = 0; x < N; x++) {
            float fx = ((float)x - 3.5f) / 3.5f;
            float fy = ((float)y - 3.5f) / 3.5f;
            float nx = fx * 0.55f;
            float ny = fy * 0.55f;
            float nz = sqrtf(1.0f - nx * nx - ny * ny);
            uint8_t *p = src + ((size_t)y * N + (size_t)x) * 4u;
            p[0] = (uint8_t)((nx * 0.5f + 0.5f) * 255.0f + 0.5f);
            p[1] = (uint8_t)((ny * 0.5f + 0.5f) * 255.0f + 0.5f);
            p[2] = (uint8_t)((nz * 0.5f + 0.5f) * 255.0f + 0.5f);
            p[3] = 255;
        }
    }
    rc = ztc_mip_down(src, N, N, dst, sizeof dst, ZTC_SPACE_NORMAL,
                      ZTC_FILTER_BOX, 4, &w, &h);
    expect_eq(rc, ZTC_OK, "normal down");
    expect_eq((int)w, 4, "normal w");
    for (y = 0; y < 16; y++)
        expect_true(near1(dst[y * 4], dst[y * 4 + 1], dst[y * 4 + 2]),
                    "unit normal");
}

static void fill_gradient(uint8_t *p, int n, int ch)
{
    int y;

    for (y = 0; y < n; y++) {
        int x;
        for (x = 0; x < n; x++) {
            int i;
            uint8_t *px = p + ((size_t)y * (size_t)n + (size_t)x) * (size_t)ch;
            for (i = 0; i < ch; i++) {
                int v = 20 + ((x * (80 + i * 25)) + (y * (30 + i * 15))) / (n - 1);
                px[i] = (uint8_t)(v > 255 ? 255 : v);
            }
            if (ch == 4)
                px[3] = 255;
        }
    }
}

static void test_roundtrip(int format, int ch, double min_psnr, const char *name)
{
    enum { N = 32 };
    static uint8_t src[N * N * 4];
    static uint8_t packed[N * N * 4];
    static uint8_t dec[N * N * 4];
    size_t raw = (size_t)N * N * (size_t)ch;
    size_t need;
    int rc;
    double psnr;

    fill_gradient(src, N, ch);
    need = ztc_compressed_bytes(format, N, N);
    if (format == ZTC_BC1)
        rc = ztc_bc1_encode(src, N, N, packed, need);
    else if (format == ZTC_BC4)
        rc = ztc_bc4_encode(src, N, N, packed, need);
    else if (format == ZTC_BC5)
        rc = ztc_bc5_encode(src, N, N, packed, need);
    else
        rc = ztc_bc7_encode(src, N, N, packed, need);
    expect_eq(rc, ZTC_OK, name);
    if (format == ZTC_BC1)
        rc = ztc_bc1_decode(packed, need, N, N, dec, raw);
    else if (format == ZTC_BC4)
        rc = ztc_bc4_decode(packed, need, N, N, dec, raw);
    else if (format == ZTC_BC5)
        rc = ztc_bc5_decode(packed, need, N, N, dec, raw);
    else
        rc = ztc_bc7_decode(packed, need, N, N, dec, raw);
    expect_eq(rc, ZTC_OK, name);
    psnr = ztc_psnr(src, dec, raw);
    if (psnr < min_psnr) {
        fprintf(stderr, "FAIL %s psnr %.3f < %.3f\n", name, psnr, min_psnr);
        g_fail = 1;
    }
}

static void test_spec_blocks(void)
{
    uint8_t bc1[8] = {0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint8_t bc4[8] = {0xff, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint8_t rgba[64];
    uint8_t ch[16];
    uint8_t rg[32];
    uint8_t bc5[16];

    expect_eq(ztc_bc1_decode_block(bc1, rgba), ZTC_OK, "bc1 spec");
    expect_eq(rgba[0], 255, "bc1 r");
    expect_eq(rgba[1], 255, "bc1 g");
    expect_eq(rgba[2], 255, "bc1 b");
    expect_eq(rgba[3], 255, "bc1 a");
    expect_eq(ztc_bc4_decode_block(bc4, ch), ZTC_OK, "bc4 spec");
    expect_eq(ch[0], (6 * 255) / 7, "bc4 interp");
    expect_eq(ch[1], 255, "bc4 end");
    memset(bc5, 0, sizeof bc5);
    bc5[0] = 255;
    bc5[1] = 0;
    bc5[8] = 0;
    bc5[9] = 255;
    expect_eq(ztc_bc5_decode_block(bc5, rg), ZTC_OK, "bc5 spec");
    expect_eq(rg[0], 255, "bc5 x");
    expect_eq(rg[1], 0, "bc5 y");
}

static void test_edge_clamp(void)
{
    enum { W = 6, H = 4 };
    uint8_t src[W * H * 4];
    uint8_t packed[2 * 2 * 16];
    uint8_t dec[W * H * 4];
    int i;
    int rc;
    size_t need = ztc_compressed_bytes(ZTC_BC1, W, H);

    memset(src, 0, sizeof src);
    for (i = 0; i < H; i++) {
        uint8_t *a = src + ((size_t)i * W + 4u) * 4u;
        uint8_t *b = src + ((size_t)i * W + 5u) * 4u;
        a[0] = 200;
        a[3] = 255;
        b[0] = 100;
        b[1] = 180;
        b[3] = 255;
    }
    rc = ztc_bc1_encode(src, W, H, packed, need);
    expect_eq(rc, ZTC_OK, "edge encode");
    expect_eq((int)need, 16, "edge blocks");
    rc = ztc_bc1_decode(packed, need, W, H, dec, sizeof dec);
    expect_eq(rc, ZTC_OK, "edge decode");
    expect_true(dec[(0 * W + 4) * 4] > 180, "clamped high");
    expect_true(dec[(0 * W + 5) * 4] > 80 && dec[(0 * W + 5) * 4] < 120,
                "clamped mid");
    rc = ztc_bc7_encode(src, W, H, packed, ztc_compressed_bytes(ZTC_BC7, W, H));
    expect_eq(rc, ZTC_OK, "edge bc7");
    rc = ztc_bc7_decode(packed, ztc_compressed_bytes(ZTC_BC7, W, H), W, H, dec,
                        sizeof dec);
    expect_eq(rc, ZTC_OK, "edge bc7 dec");
    expect_true(dec[(0 * W + 5) * 4] > 80 && dec[(0 * W + 5) * 4] < 120,
                "bc7 clamp");
}

static void test_punch(void)
{
    uint8_t src[64];
    uint8_t block[8];
    uint8_t dec[64];
    int i;

    for (i = 0; i < 16; i++) {
        src[i * 4 + 0] = 240;
        src[i * 4 + 1] = 240;
        src[i * 4 + 2] = 240;
        src[i * 4 + 3] = 255;
    }
    src[3] = 0;
    expect_eq(ztc_bc1_encode_block(src, block), ZTC_OK, "punch enc");
    expect_eq(ztc_bc1_decode_block(block, dec), ZTC_OK, "punch dec");
    expect_eq(dec[3], 0, "punch alpha");
    expect_eq(dec[7], 255, "opaque alpha");
}

static void test_container(void)
{
    enum { N = 8 };
    static uint8_t src[N * N * 4];
    static uint8_t dst[4096];
    static uint8_t again[4096];
    static uint8_t scratch[N * N * 4];
    struct ztc_header hdr;
    struct ztc_header junk;
    size_t n = 0;
    size_t n2 = 0;
    size_t sn = ztc_cook_scratch_bytes(N, N, 4);
    int rc;

    fill_gradient(src, N, 4);
    memset(dst, 0x5a, sizeof dst);
    rc = ztc_cook_texture(ZTC_BC7, src, sizeof src, N, N, ZTC_SPACE_SRGB,
                          ZTC_FILTER_BOX, dst, 8, &n, scratch, sn);
    expect_eq(rc, ZTC_ERR_SMALL, "small cook");
    expect_eq(dst[0], 0x5a, "small unchanged");
    rc = ztc_cook_texture(ZTC_BC7, src, sizeof src, N, N, ZTC_SPACE_SRGB,
                          ZTC_FILTER_TRIANGLE, dst, sizeof dst, &n, scratch, sn);
    expect_eq(rc, ZTC_OK, "cook");
    rc = ztc_parse_header(dst, n, &hdr);
    expect_eq(rc, ZTC_OK, "parse");
    expect_eq((int)hdr.format, ZTC_BC7, "fmt");
    expect_eq((int)hdr.width, N, "w");
    expect_eq((int)hdr.height, N, "h");
    expect_eq((int)hdr.mip_count, (int)ztc_mip_count(N, N), "mips");
    expect_true((hdr.flags & ZTC_FLAG_SRGB) != 0, "srgb flag");
    expect_true((hdr.flags & ZTC_FLAG_TRIANGLE) != 0, "tri flag");
    rc = ztc_cook_texture(ZTC_BC7, src, sizeof src, N, N, ZTC_SPACE_SRGB,
                          ZTC_FILTER_TRIANGLE, again, sizeof again, &n2, scratch, sn);
    expect_eq(rc, ZTC_OK, "cook 2");
    expect_true(n == n2 && memcmp(dst, again, n) == 0, "deterministic");
    junk = hdr;
    dst[ZTC_HEADER_BYTES] ^= 0x01;
    rc = ztc_parse_header(dst, n, &junk);
    expect_eq(rc, ZTC_ERR_TAMPER, "tamper payload");
    expect_eq((int)junk.format, (int)hdr.format, "tamper keeps out");
    dst[ZTC_HEADER_BYTES] ^= 0x01;
    dst[0] = (uint8_t)'X';
    expect_eq(ztc_parse_header(dst, n, &junk), ZTC_ERR_FORMAT, "bad magic");
    dst[0] = (uint8_t)'Z';
    expect_eq(ztc_parse_header(dst, n - 1, &junk), ZTC_ERR_TRUNC, "trunc");
    expect_eq(ztc_parse_header(dst, n + 1, &junk), ZTC_ERR_TAMPER, "trailing");
    expect_eq(ztc_parse_header(NULL, n, &junk), ZTC_ERR_NULL, "null");
    expect_eq(ztc_cook_texture(ZTC_BC1, NULL, 0, N, N, ZTC_SPACE_LINEAR,
                               ZTC_FILTER_BOX, dst, sizeof dst, &n, scratch, sn),
              ZTC_ERR_NULL, "null src");
}

static void test_status(void)
{
    expect_true(strcmp(ztc_status_str(ZTC_OK), "ok") == 0, "status ok");
    expect_true(strcmp(ztc_status_str(99), "unknown") == 0, "status unk");
    expect_true(ztc_psnr(NULL, NULL, 4) == 0.0, "psnr null");
}

int main(void)
{
    test_layout();
    test_srgb_box();
    test_triangle_constant();
    test_normal_len();
    test_roundtrip(ZTC_BC1, 4, 34.0, "bc1");
    test_roundtrip(ZTC_BC4, 1, 42.0, "bc4");
    test_roundtrip(ZTC_BC5, 2, 42.0, "bc5");
    test_roundtrip(ZTC_BC7, 4, 38.0, "bc7");
    test_spec_blocks();
    test_edge_clamp();
    test_punch();
    test_container();
    test_status();
    if (g_fail) {
        fprintf(stderr, "ztexcook tests failed\n");
        return 1;
    }
    printf("ztexcook tests ok\n");
    return 0;
}
