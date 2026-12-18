/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "zbcdecode/zbcdecode.h"
static uint8_t bag[768];
static size_t bag_n;
static void bag_add(const void *p, size_t n)
{
    assert(bag_n + n <= sizeof bag);
    memcpy(bag + bag_n, p, n);
    bag_n += n;
}
static int hexv(unsigned c)
{
    if (c >= '0' && c <= '9')
        return (int)(c - '0');
    return (int)(c - 'a' + 10u);
}
static void unhex(const char *s, uint8_t *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        out[i] = (uint8_t)((hexv((unsigned)s[i * 2u]) << 4) |
                            hexv((unsigned)s[i * 2u + 1u]));
}
static void cmp_mem(int st, const void *got, const char *hex, size_t n)
{
    uint8_t want[64];
    assert(n <= sizeof want);
    assert(st == ZBCDECODE_OK);
    unhex(hex, want, n);
    assert(memcmp(got, want, n) == 0);
    bag_add(got, n);
}
static void assert_lt(double v, double lim)
{
    if (!(v < lim))
        fprintf(stderr, "rmse %g limit %g\n", v, lim);
    assert(v < lim);
}

static void test_bc1(void)
{
    static const uint8_t opaque[8] = {
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t punch[8] = {
        0x1f, 0x00, 0x00, 0xf8, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t same[8] = {
        0x20, 0x08, 0x20, 0x08, 0xe4, 0x00, 0x00, 0x00
    };
    uint8_t got[64];
    cmp_mem(zbcdecode_decode_bc1_block(opaque, got), got,
            "080400ff000000ff050200ff020100ff"
            "080400ff080400ff080400ff080400ff"
            "080400ff080400ff080400ff080400ff"
            "080400ff080400ff080400ff080400ff", 64);
    cmp_mem(zbcdecode_decode_bc1_block(punch, got), got,
            "0000ffffff0000ff7f007fff00000000"
            "0000ffff0000ffff0000ffff0000ffff"
            "0000ffff0000ffff0000ffff0000ffff"
            "0000ffff0000ffff0000ffff0000ffff", 64);
    cmp_mem(zbcdecode_decode_bc1_block(same, got), got,
            "080400ff080400ff080400ff00000000"
            "080400ff080400ff080400ff080400ff"
            "080400ff080400ff080400ff080400ff"
            "080400ff080400ff080400ff080400ff", 64);
}

static void test_bc3(void)
{
    static const uint8_t eight[16] = {
        255, 0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x1f, 0x00, 0x00, 0xf8, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t six[16] = {
        10, 200, 0x88, 0xc6, 0xfa, 0x00, 0x00, 0x00,
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    uint8_t got[64];
    cmp_mem(zbcdecode_decode_bc3_block(eight, got), got,
            "0000ff00ff0000ff5500aaffaa0055ff"
            "0000ffff0000ffff0000ffff0000ffff"
            "0000ffff0000ffff0000ffff0000ffff"
            "0000ffff0000ffff0000ffff0000ffff", 64);
    cmp_mem(zbcdecode_decode_bc3_block(six, got), got,
            "0804000a000000c80502003002010056"
            "0804007c080400a208040000080400ff"
            "0804000a0804000a0804000a0804000a"
            "0804000a0804000a0804000a0804000a", 64);
}

static void test_bc4(void)
{
    static const uint8_t eight[8] = {200, 50, 0x88, 0xc6, 0xfa, 0, 0, 0};
    static const uint8_t six[8] = {10, 200, 0x88, 0xc6, 0xfa, 0, 0, 0};
    static const uint8_t sn8[8] = {100, 0xce, 0x88, 0xc6, 0xfa, 0, 0, 0};
    static const uint8_t sn6[8] = {0xec, 40, 0x88, 0xc6, 0xfa, 0, 0, 0};
    static const uint8_t snc[8] = {0x80, 0x00, 0x88, 0xc6, 0xfa, 0, 0, 0};
    uint8_t got[16];
    int8_t sgn[16];
    cmp_mem(zbcdecode_decode_bc4_block(eight, got), got,
            "c832b29d87725c47c8c8c8c8c8c8c8c8", 16);
    cmp_mem(zbcdecode_decode_bc4_block(six, got), got,
            "0ac830567ca200ff0a0a0a0a0a0a0a0a", 16);
    cmp_mem(zbcdecode_decode_bc4_snorm_block(sn8, sgn), sgn,
            "64ce4e39230ef9e46464646464646464", 16);
    cmp_mem(zbcdecode_decode_bc4_snorm_block(sn6, sgn), sgn,
            "ec28f804101c817fecececececececec", 16);
    cmp_mem(zbcdecode_decode_bc4_snorm_block(snc, sgn), sgn,
            "81009bb4cee7817f8181818181818181", 16);
}

static void test_bc5_len(const uint8_t *blk, double x, double y)
{
    float xyz[48];
    unsigned i;
    assert(zbcdecode_decode_bc5_block(blk, xyz) == ZBCDECODE_OK);
    assert(fabs((double)xyz[0] - x) < 1e-6);
    assert(fabs((double)xyz[1] - y) < 1e-6);
    for (i = 0; i < 16u; i++) {
        double len = sqrt((double)xyz[i * 3u] * xyz[i * 3u] +
                           (double)xyz[i * 3u + 1u] * xyz[i * 3u + 1u] +
                           (double)xyz[i * 3u + 2u] * xyz[i * 3u + 2u]);
        assert(fabs(len - 1.0) < 1e-6);
        assert(xyz[i * 3u + 2u] >= 0.0f);
    }
}

static void test_bc5(void)
{
    static const uint8_t mid[16] = {
        128, 128, 0, 0, 0, 0, 0, 0, 128, 128, 0, 0, 0, 0, 0, 0
    };
    static const uint8_t tilt[16] = {
        160, 160, 0, 0, 0, 0, 0, 0, 96, 96, 0, 0, 0, 0, 0, 0
    };
    static const uint8_t rim[16] = {
        255, 255, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0
    };
    float xyz[48];
    test_bc5_len(mid, 1.0 / 255.0, 1.0 / 255.0);
    test_bc5_len(tilt, 65.0 / 255.0, -63.0 / 255.0);
    assert(zbcdecode_decode_bc5_block(rim, xyz) == ZBCDECODE_OK);
    assert(fabs((double)xyz[2]) < 1e-6);
}
static double rmse_rgb(const uint8_t *a, const uint8_t *b, size_t n)
{
    double acc = 0.0;
    size_t i;
    for (i = 0; i < n; i++) {
        double dr = (double)a[i * 4u] - (double)b[i * 4u];
        double dg = (double)a[i * 4u + 1u] - (double)b[i * 4u + 1u];
        double db = (double)a[i * 4u + 2u] - (double)b[i * 4u + 2u];
        acc += dr * dr + dg * dg + db * db;
    }
    return sqrt(acc / (double)(n * 3u));
}
static double rmse_u8(const uint8_t *a, const uint8_t *b, size_t n)
{
    double acc = 0.0;
    size_t i;
    for (i = 0; i < n; i++) {
        double d = (double)a[i] - (double)b[i];
        acc += d * d;
    }
    return sqrt(acc / (double)n);
}
static void fill_flat(uint8_t *p, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i++) {
        p[i * 4u] = 132;
        p[i * 4u + 1u] = 130;
        p[i * 4u + 2u] = 66;
        p[i * 4u + 3u] = 255;
    }
}
static void fill_grad(uint8_t *p, unsigned w, unsigned h)
{
    unsigned den = w - 1u;
    unsigned y, x;
    if (den == 0u)
        den = 1u;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            uint8_t *d = p + ((size_t)y * w + x) * 4u;
            d[0] = (uint8_t)((x * 255u) / den);
            d[1] = (uint8_t)((x * 120u) / den);
            d[2] = (uint8_t)((x * 60u) / den);
            d[3] = 255;
        }
    }
}
static void fill_ramp(uint8_t *p, unsigned w, unsigned h)
{
    unsigned y, x;
    for (y = 0; y < h; y++)
        for (x = 0; x < w; x++)
            p[(size_t)y * w + x] = (uint8_t)(16u + x * 40u);
}
static double round_bc1(const uint8_t *src, uint32_t w, uint32_t h)
{
    uint8_t comp[64], again[64], dec[256];
    size_t need = zbcdecode_compressed_bytes(ZBCDECODE_BC1, w, h);
    size_t outn = zbcdecode_decoded_bytes(ZBCDECODE_BC1, w, h);
    assert(need > 0 && need <= sizeof comp && outn <= sizeof dec);
    assert(zbcdecode_encode(ZBCDECODE_BC1, src, outn, w, h, comp, need) ==
           ZBCDECODE_OK);
    assert(zbcdecode_encode(ZBCDECODE_BC1, src, outn, w, h, again, need) ==
           ZBCDECODE_OK);
    assert(memcmp(comp, again, need) == 0);
    assert(zbcdecode_decode(ZBCDECODE_BC1, comp, need, w, h, dec, outn) ==
           ZBCDECODE_OK);
    return rmse_rgb(src, dec, (size_t)w * h);
}
static double round_bc4(const uint8_t *src, uint32_t w, uint32_t h)
{
    uint8_t comp[64], dec[256];
    size_t need = zbcdecode_compressed_bytes(ZBCDECODE_BC4, w, h);
    size_t outn = zbcdecode_decoded_bytes(ZBCDECODE_BC4, w, h);
    assert(need > 0 && need <= sizeof comp && outn <= sizeof dec);
    assert(zbcdecode_encode(ZBCDECODE_BC4, src, outn, w, h, comp, need) ==
           ZBCDECODE_OK);
    assert(zbcdecode_decode(ZBCDECODE_BC4, comp, need, w, h, dec, outn) ==
           ZBCDECODE_OK);
    return rmse_u8(src, dec, outn);
}

static void test_round(void)
{
    uint8_t rgb[7 * 7 * 4];
    uint8_t ch[7 * 7];
    fill_flat(rgb, 16);
    assert_lt(round_bc1(rgb, 4, 4), 0.05);
    fill_grad(rgb, 4, 4);
    assert_lt(round_bc1(rgb, 4, 4), 8.0);
    fill_flat(rgb, 15);
    assert_lt(round_bc1(rgb, 5, 3), 0.05);
    fill_grad(rgb, 5, 3);
    assert_lt(round_bc1(rgb, 5, 3), 8.0);
    memset(ch, 128, 16);
    assert_lt(round_bc4(ch, 4, 4), 0.05);
    fill_ramp(ch, 4, 4);
    assert_lt(round_bc4(ch, 4, 4), 8.0);
    fill_ramp(ch, 5, 3);
    assert_lt(round_bc4(ch, 5, 3), 8.0);
}

static void test_clip(void)
{
    static const uint8_t tile[8] = {
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t px0[4] = {8, 4, 0, 255};
    static const uint8_t px1[4] = {0, 0, 0, 255};
    static const uint8_t px3[4] = {2, 1, 0, 255};
    uint8_t src[32];
    uint8_t dst[200];
    unsigned i;
    for (i = 0; i < 4u; i++)
        memcpy(src + (size_t)i * 8u, tile, 8);
    memset(dst, 0x5a, sizeof dst);
    assert(zbcdecode_compressed_bytes(ZBCDECODE_BC1, 5, 3) == 16);
    assert(zbcdecode_decoded_bytes(ZBCDECODE_BC1, 5, 3) == 60);
    assert(zbcdecode_decode(ZBCDECODE_BC1, src, 16, 5, 3, dst, sizeof dst) ==
           ZBCDECODE_OK);
    assert(memcmp(dst, px0, 4) == 0);
    assert(memcmp(dst + 4, px1, 4) == 0);
    assert(memcmp(dst + 12, px3, 4) == 0);
    assert(dst[60] == 0x5a);
    memset(dst, 0x5a, sizeof dst);
    assert(zbcdecode_compressed_bytes(ZBCDECODE_BC1, 7, 7) == 32);
    assert(zbcdecode_decoded_bytes(ZBCDECODE_BC1, 7, 7) == 196);
    assert(zbcdecode_decode(ZBCDECODE_BC1, src, 32, 7, 7, dst, sizeof dst) ==
           ZBCDECODE_OK);
    assert(memcmp(dst + (6u * 7u + 6u) * 4u, px0, 4) == 0);
    assert(dst[196] == 0x5a);
}

static void test_reject(void)
{
    static const uint8_t tile[8] = {
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    uint8_t dst[64], src[16], alias[80], codes[8];
    uint8_t one[1] = {0};
    uint8_t mix[4] = {1, 2, 3, 4};
    uint64_t dig;
    int st;
    memset(dst, 0xa5, sizeof dst);
    memset(src, 0x11, sizeof src);
    st = zbcdecode_decode(ZBCDECODE_BC1, src, 15, 5, 3, dst, 60);
    assert(st == ZBCDECODE_ERR_TRUNC && dst[0] == 0xa5 && dst[59] == 0xa5);
    codes[0] = (uint8_t)st;
    st = zbcdecode_decode(ZBCDECODE_BC1, src, 8, 0, 8, dst, 64);
    assert(st == ZBCDECODE_ERR_RANGE && dst[0] == 0xa5);
    codes[1] = (uint8_t)st;
    st = zbcdecode_decode(ZBCDECODE_BC1, src, 8, UINT32_MAX, UINT32_MAX, dst, 64);
    assert(st == ZBCDECODE_ERR_RANGE && dst[63] == 0xa5);
    codes[2] = (uint8_t)st;
    assert(zbcdecode_compressed_bytes(ZBCDECODE_BC3, UINT32_MAX, UINT32_MAX) == 0);
    assert(zbcdecode_decoded_bytes(ZBCDECODE_BC5, UINT32_MAX, UINT32_MAX) == 0);
    memset(alias, 0xa5, sizeof alias);
    memcpy(alias, tile, 8);
    st = zbcdecode_decode(ZBCDECODE_BC1, alias, 8, 4, 4, alias, 64);
    assert(st == ZBCDECODE_ERR_ALIAS && alias[8] == 0xa5);
    codes[3] = (uint8_t)st;
    st = zbcdecode_decode(ZBCDECODE_BC1, alias, 8, 4, 4, alias + 4, 64);
    assert(st == ZBCDECODE_ERR_ALIAS && alias[8] == 0xa5);
    st = zbcdecode_decode(ZBCDECODE_BC1, NULL, 8, 4, 4, dst, 64);
    assert(st == ZBCDECODE_ERR_NULL);
    codes[4] = (uint8_t)st;
    assert(zbcdecode_decode(ZBCDECODE_BC1, tile, 8, 4, 4, NULL, 64) ==
           ZBCDECODE_ERR_NULL);
    st = zbcdecode_decode(9, tile, 8, 4, 4, dst, 64);
    assert(st == ZBCDECODE_ERR_FORMAT);
    codes[5] = (uint8_t)st;
    st = zbcdecode_decode(ZBCDECODE_BC1, tile, 8, 4, 4, dst, 63);
    assert(st == ZBCDECODE_ERR_SMALL && dst[0] == 0xa5);
    codes[6] = (uint8_t)st;
    assert(zbcdecode_encode(ZBCDECODE_BC3, dst, 64, 4, 4, src, 16) ==
           ZBCDECODE_ERR_FORMAT);
    assert(zbcdecode_encode_bc1_block(NULL, src) == ZBCDECODE_ERR_NULL);
    st = zbcdecode_decode_bc5_block(NULL, (float *)dst);
    assert(st == ZBCDECODE_ERR_NULL);
    codes[7] = (uint8_t)st;
    bag_add(codes, 8);
    assert(strcmp(zbcdecode_status_str(ZBCDECODE_OK), "ok") == 0);
    assert(strcmp(zbcdecode_status_str(ZBCDECODE_ERR_TRUNC), "truncated") == 0);
    assert(strcmp(zbcdecode_status_str(99), "unknown") == 0);
    dig = zbcdecode_digest(mix, 4);
    assert(zbcdecode_digest(NULL, 0) == UINT64_C(0xcbf29ce484222325));
    assert(zbcdecode_digest(NULL, 4) == 0);
    assert(zbcdecode_digest(one, 1) == UINT64_C(0xaf63bd4c8601b7df));
    assert(zbcdecode_digest(mix, 4) == dig);
    mix[0] ^= 1u;
    assert(zbcdecode_digest(mix, 4) != dig);
}

int main(void)
{
    test_bc1();
    test_bc3();
    test_bc4();
    test_bc5();
    test_round();
    test_clip();
    test_reject();
    printf("%016" PRIx64 "\n", zbcdecode_digest(bag, bag_n));
    return 0;
}
