/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zbmptga/zbmptga.h"
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t g_dig = UINT64_C(14695981039346656037);

static void mix(const void *p, size_t n)
{
    const uint8_t *b = p;
    size_t i;
    for (i = 0; i < n; i++) {
        g_dig ^= b[i];
        g_dig *= UINT64_C(1099511628211);
    }
}

static void mix_rc(int rc)
{
    uint8_t b = (uint8_t)rc;
    mix(&b, 1u);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void bmp24_odd(void)
{
    uint8_t pix[18] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9,
        11, 12, 13, 14, 15, 16, 17, 18, 19
    };
    static const uint8_t bot[24] = {
        13, 12, 11, 16, 15, 14, 19, 18, 17, 0, 0, 0,
        3, 2, 1, 6, 5, 4, 9, 8, 7, 0, 0, 0
    };
    static const uint8_t top[24] = {
        3, 2, 1, 6, 5, 4, 9, 8, 7, 0, 0, 0,
        13, 12, 11, 16, 15, 14, 19, 18, 17, 0, 0, 0
    };
    uint8_t enc[128], dec[18], dirty[128];
    struct zbmptga_info info;
    size_t n = 0;
    int orient;
    for (orient = 0; orient < 2; orient++) {
        const uint8_t *exp = orient ? top : bot;
        assert(zbmptga_bmp_encode(pix, 3, 2, 24, orient, enc, sizeof enc, &n) ==
               ZBMPTGA_OK);
        assert(n == 78u && memcmp(enc + 54, exp, 24) == 0);
        if (orient == ZBMPTGA_TOP_DOWN)
            assert(enc[22] == 0xfeu && enc[25] == 0xffu);
        assert(zbmptga_bmp_decode(enc, n, dec, sizeof dec, &info) == ZBMPTGA_OK);
        assert(info.width == 3u && info.height == 2u && info.depth == 24u);
        assert(info.channels == 3u && info.orient == (uint8_t)orient);
        assert(memcmp(pix, dec, 18) == 0);
        memcpy(dirty, enc, n);
        dirty[63] = 0x5au;
        dirty[64] = 0x5au;
        dirty[65] = 0x5au;
        assert(zbmptga_bmp_decode(dirty, n, dec, sizeof dec, &info) == ZBMPTGA_OK);
        assert(memcmp(pix, dec, 18) == 0);
        mix(enc, n);
    }
}

static void bmp32_both(void)
{
    uint8_t pix[16], enc[128], dec[16];
    struct zbmptga_info info;
    size_t n = 0;
    int orient;
    uint32_t i;
    for (i = 0; i < 16u; i++) pix[i] = (uint8_t)(i + 1u);
    for (orient = 0; orient < 2; orient++) {
        assert(zbmptga_bmp_encode(pix, 2, 2, 32, orient, enc, sizeof enc, &n) ==
               ZBMPTGA_OK);
        assert(n == 70u);
        if (orient == ZBMPTGA_TOP_DOWN) {
            assert(enc[22] == 0xfeu);
            assert(enc[23] == 0xffu && enc[25] == 0xffu);
            assert(enc[54] == 3 && enc[55] == 2);
            assert(enc[56] == 1 && enc[57] == 4);
        } else {
            assert(enc[22] == 2u && enc[23] == 0u);
            assert(enc[24] == 0u && enc[25] == 0u);
            assert(enc[54] == 11 && enc[55] == 10);
            assert(enc[56] == 9 && enc[57] == 12);
        }
        assert(zbmptga_bmp_decode(enc, n, dec, sizeof dec, &info) == ZBMPTGA_OK);
        assert(info.depth == 32u);
        assert(info.channels == 4u);
        assert(info.orient == (uint8_t)orient);
        assert(info.kind == ZBMPTGA_KIND_BMP);
        assert(memcmp(pix, dec, 16) == 0);
        mix(enc, n);
    }
}

static void tga_round(int depth, int rle, int orient)
{
    enum { N = 5 };
    uint32_t ch = depth == 32 ? 4u : 3u;
    uint8_t pix[N * 4], enc[128], dec[N * 4];
    struct zbmptga_info info;
    size_t n = 0;
    uint32_t i;
    memset(pix, 0, sizeof pix);
    for (i = 0; i < N * ch; i++) pix[i] = (uint8_t)(i + 9u);
    assert(zbmptga_tga_encode(pix, N, 1, depth, rle, orient, enc, sizeof enc, &n) ==
           ZBMPTGA_OK);
    assert(enc[2] == (uint8_t)(rle ? 10 : 2));
    assert((enc[17] & 0x20u) == (orient == ZBMPTGA_TOP_DOWN ? 0x20u : 0u));
    assert(zbmptga_tga_decode(enc, n, dec, sizeof dec, &info) == ZBMPTGA_OK);
    assert(info.width == N && info.height == 1u && info.depth == (uint8_t)depth);
    assert(info.channels == (uint8_t)ch && info.orient == (uint8_t)orient);
    assert(memcmp(pix, dec, (size_t)N * ch) == 0);
    mix(enc, n);
}

static void tga_rounds(void)
{
    int depth, rle, orient;
    for (depth = 24; depth <= 32; depth += 8)
        for (rle = 0; rle < 2; rle++)
            for (orient = 0; orient < 2; orient++)
                tga_round(depth, rle, orient);
}

static void tga_rle_split(void)
{
    enum { N = 200 };
    uint8_t pix[N * 3], dec[N * 3], enc[64];
    struct zbmptga_info info;
    size_t n = 0;
    uint32_t i;
    for (i = 0; i < N; i++) {
        pix[i * 3u] = 9;
        pix[i * 3u + 1u] = 8;
        pix[i * 3u + 2u] = 7;
    }
    assert(zbmptga_tga_encode(pix, N, 1, 24, 1, ZBMPTGA_TOP_DOWN,
                             enc, sizeof enc, &n) == ZBMPTGA_OK);
    assert(n == 26u);
    assert(enc[18] == 0xffu && enc[19] == 7 && enc[20] == 8 && enc[21] == 9);
    assert(enc[22] == 0xc7u && enc[23] == 7 && enc[24] == 8 && enc[25] == 9);
    assert(zbmptga_tga_decode(enc, n, dec, sizeof dec, &info) == ZBMPTGA_OK);
    assert(memcmp(pix, dec, sizeof pix) == 0);
    mix(enc, n);
}

static void tga_rle_mixed(void)
{
    uint8_t pix[21] = {
        10, 20, 30, 10, 20, 30, 10, 20, 30,
        1, 2, 3, 4, 5, 6, 7, 8, 9, 7, 8, 9
    };
    static const uint8_t exp[] = {
        0x82, 30, 20, 10, 0x01, 3, 2, 1, 6, 5, 4, 0x81, 9, 8, 7
    };
    uint8_t enc[64], dec[21];
    struct zbmptga_info info;
    size_t n = 0;
    assert(zbmptga_tga_encode(pix, 7, 1, 24, 1, ZBMPTGA_BOTTOM_UP,
                             enc, sizeof enc, &n) == ZBMPTGA_OK);
    assert(n == 18u + sizeof exp && memcmp(enc + 18, exp, sizeof exp) == 0);
    assert(zbmptga_tga_decode(enc, n, dec, sizeof dec, &info) == ZBMPTGA_OK);
    assert(info.kind == ZBMPTGA_KIND_TGA_RLE && memcmp(pix, dec, 21) == 0);
    mix(enc, n);
}

static void tga_id_bgr(void)
{
    uint8_t raw[24], pix[3];
    struct zbmptga_info info;
    memset(raw, 0, sizeof raw);
    raw[0] = 3;
    raw[2] = 2;
    raw[12] = 1;
    raw[14] = 1;
    raw[16] = 24;
    raw[18] = 'a';
    raw[19] = 'b';
    raw[20] = 'c';
    raw[21] = 30;
    raw[22] = 20;
    raw[23] = 10;
    assert(zbmptga_tga_decode(raw, sizeof raw, pix, sizeof pix, &info) == ZBMPTGA_OK);
    assert(pix[0] == 10 && pix[1] == 20 && pix[2] == 30);
    mix(pix, 3);
}

static int bmp_sample(uint8_t *enc, size_t cap, size_t *n)
{
    uint8_t pix[3] = {1, 2, 3};
    return zbmptga_bmp_encode(pix, 1, 1, 24, ZBMPTGA_BOTTOM_UP, enc, cap, n);
}

static void bmp_bad(void)
{
    uint8_t enc[128], pix[8], one = 0;
    struct zbmptga_info info;
    size_t n = 0, keep = 99;
    int rc;
    assert(bmp_sample(enc, sizeof enc, &n) == ZBMPTGA_OK);
    rc = zbmptga_bmp_decode(enc, n - 1u, pix, sizeof pix, &info);
    assert(rc == ZBMPTGA_ERR_TRUNC);
    mix_rc(rc);
    enc[0] = 'X';
    rc = zbmptga_bmp_decode(enc, n, pix, sizeof pix, &info);
    assert(rc == ZBMPTGA_ERR_FORMAT);
    assert(bmp_sample(enc, sizeof enc, &n) == ZBMPTGA_OK);
    enc[26] = 2;
    assert(zbmptga_bmp_decode(enc, n, pix, sizeof pix, &info) == ZBMPTGA_ERR_FORMAT);
    assert(bmp_sample(enc, sizeof enc, &n) == ZBMPTGA_OK);
    enc[30] = 1;
    assert(zbmptga_bmp_decode(enc, n, pix, sizeof pix, &info) == ZBMPTGA_ERR_FORMAT);
    assert(bmp_sample(enc, sizeof enc, &n) == ZBMPTGA_OK);
    enc[22] = 0;
    enc[23] = 0;
    enc[24] = 0;
    enc[25] = 0x80;
    rc = zbmptga_bmp_decode(enc, n, pix, sizeof pix, &info);
    assert(rc == ZBMPTGA_ERR_RANGE);
    mix_rc(rc);
    assert(bmp_sample(enc, sizeof enc, &n) == ZBMPTGA_OK);
    put_u32(enc + 18, 0x7fffffffu);
    rc = zbmptga_bmp_decode(enc, n, pix, sizeof pix, &info);
    assert(rc == ZBMPTGA_ERR_OVERFLOW);
    mix_rc(rc);
    assert(bmp_sample(enc, sizeof enc, &n) == ZBMPTGA_OK);
    put_u32(enc + 10, 8u);
    assert(zbmptga_bmp_decode(enc, n, pix, sizeof pix, &info) == ZBMPTGA_ERR_FORMAT);
    assert(bmp_sample(enc, sizeof enc, &n) == ZBMPTGA_OK);
    put_u32(enc + 10, 200u);
    put_u32(enc + 2, 200u);
    assert(zbmptga_bmp_decode(enc, n, pix, sizeof pix, &info) == ZBMPTGA_ERR_TRUNC);
    rc = zbmptga_bmp_encode(&one, 0x7fffffffu, 0x7fffffffu, 24, 0, pix, sizeof pix, &keep);
    assert(rc == ZBMPTGA_ERR_OVERFLOW && keep == 99u);
    mix_rc(rc);
}

static void tga_bad(void)
{
    uint8_t b[32], pix[8], one = 0;
    struct zbmptga_info info;
    size_t keep = 99;
    int rc;
    memset(b, 0, sizeof b);
    b[2] = 2;
    b[12] = 1;
    b[14] = 1;
    b[16] = 24;
    assert(zbmptga_tga_decode(b, 10, pix, sizeof pix, &info) == ZBMPTGA_ERR_TRUNC);
    b[2] = 1;
    assert(zbmptga_tga_decode(b, 18, pix, sizeof pix, &info) == ZBMPTGA_ERR_FORMAT);
    b[1] = 1;
    b[2] = 2;
    assert(zbmptga_tga_decode(b, 18, pix, sizeof pix, &info) == ZBMPTGA_ERR_FORMAT);
    memset(b, 0, sizeof b);
    b[2] = 2;
    b[12] = 2;
    b[14] = 1;
    b[16] = 24;
    b[18] = 1;
    b[19] = 2;
    b[20] = 3;
    assert(zbmptga_tga_decode(b, 21, pix, sizeof pix, &info) == ZBMPTGA_ERR_TRUNC);
    memset(b, 0, sizeof b);
    b[2] = 10;
    b[12] = 1;
    b[14] = 1;
    b[16] = 24;
    b[18] = 0x81;
    b[19] = 1;
    b[20] = 2;
    b[21] = 3;
    rc = zbmptga_tga_decode(b, 22, pix, sizeof pix, &info);
    assert(rc == ZBMPTGA_ERR_FORMAT);
    mix_rc(rc);
    b[18] = 0x80;
    rc = zbmptga_tga_decode(b, 19, pix, sizeof pix, &info);
    assert(rc == ZBMPTGA_ERR_TRUNC);
    mix_rc(rc);
    memset(b, 0, sizeof b);
    b[2] = 2;
    b[12] = 0xff;
    b[13] = 0xff;
    b[14] = 0xff;
    b[15] = 0xff;
    b[16] = 32;
    b[17] = 8;
    rc = zbmptga_tga_decode(b, 18, &one, 1, &info);
    assert(rc == ZBMPTGA_ERR_OVERFLOW);
    mix_rc(rc);
    rc = zbmptga_tga_encode(&one, 70000u, 1, 24, 0, 0, pix, sizeof pix, &keep);
    assert(rc == ZBMPTGA_ERR_RANGE && keep == 99u);
}

static void null_alias(void)
{
    uint8_t buf[128], pix[4] = {1, 2, 3, 4};
    struct zbmptga_info info;
    size_t n = 0;
    assert(zbmptga_bmp_encode(0, 1, 1, 24, 0, buf, sizeof buf, &n) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_bmp_encode(pix, 1, 1, 24, 0, 0, sizeof buf, &n) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_bmp_encode(pix, 1, 1, 24, 0, buf, sizeof buf, 0) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_bmp_decode(0, 8, pix, sizeof pix, &info) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_bmp_decode(buf, 8, 0, sizeof pix, &info) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_bmp_decode(buf, 8, pix, sizeof pix, 0) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_tga_encode(0, 1, 1, 24, 0, 0, buf, sizeof buf, &n) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_tga_decode(0, 8, pix, 4, &info) == ZBMPTGA_ERR_NULL);
    assert(zbmptga_bmp_encode(buf, 1, 1, 24, 0, buf, sizeof buf, &n) == ZBMPTGA_ERR_ALIAS);
    assert(zbmptga_bmp_encode(buf + 16, 1, 1, 24, 0, buf, sizeof buf, &n) ==
           ZBMPTGA_ERR_ALIAS);
    assert(zbmptga_tga_encode(buf, 1, 1, 24, 1, 1, buf, sizeof buf, &n) ==
           ZBMPTGA_ERR_ALIAS);
    assert(zbmptga_bmp_encode(pix, 1, 1, 24, 0, buf, sizeof buf, &n) == ZBMPTGA_OK);
    assert(zbmptga_bmp_decode(buf, n, buf, sizeof buf, &info) == ZBMPTGA_ERR_ALIAS);
    assert(zbmptga_tga_encode(pix, 1, 1, 32, 0, 0, buf, sizeof buf, &n) == ZBMPTGA_OK);
    assert(zbmptga_tga_decode(buf, n, buf, sizeof buf, &info) == ZBMPTGA_ERR_ALIAS);
    assert(zbmptga_bmp_encode(pix, 0, 1, 24, 9, buf, 4, &n) == ZBMPTGA_ERR_RANGE);
    assert(zbmptga_tga_encode(pix, 1, 1, 15, 2, 3, buf, sizeof buf, &n) ==
           ZBMPTGA_ERR_RANGE);
}

int main(void)
{
    bmp24_odd();
    bmp32_both();
    tga_rounds();
    tga_rle_split();
    tga_rle_mixed();
    tga_id_bgr();
    bmp_bad();
    tga_bad();
    null_alias();
    printf("%016" PRIx64 "\n", g_dig);
    return 0;
}
