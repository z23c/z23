/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zqoicodec/zqoicodec.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const uint8_t k_diff[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 1, 0, 0, 0, 1, 3, 0, 0x5a, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_luma[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 1, 0, 0, 0, 1, 3, 0, 0xb4, 0x4c, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_rgb[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 1, 0, 0, 0, 1, 3, 0, 0xfe, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_rgba[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 1, 0, 0, 0, 1, 4, 1, 0xff, 1, 2, 3, 128, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_index[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 3, 0, 0, 0, 1, 3, 0, 0x5a, 0x7a, 0x32, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_mix[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 7, 0, 0, 0, 1, 4, 0, 0xc1, 0x7a, 0xb4, 0x4c, 0xfe, 200, 10, 10,
    0xff, 200, 10, 10, 128, 0x38, 0, 0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_hit[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 3, 0, 0, 0, 1, 4, 0, 0x00, 0xff, 0, 0, 0, 64, 0xff, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 1};
static const uint8_t k_run1[] = {
    'q', 'o', 'i', 'f', 0, 0, 0, 1, 0, 0, 0, 1, 3, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0, 1};

static void mix(uint64_t *d, uint64_t v)
{
    *d ^= v;
    *d *= UINT64_C(1099511628211);
}

static void kat(const uint8_t *pix, uint32_t w, uint32_t h, uint8_t ch, uint8_t cs,
                const uint8_t *exp, size_t nexp, uint64_t *dig)
{
    uint8_t enc[128], dec[128];
    zqoicodec_desc d, got;
    size_t n = 0, m = 99, raw = (size_t)w * (size_t)h * (size_t)ch;
    d = (zqoicodec_desc){w, h, ch, cs};
    assert(raw <= sizeof dec); assert(nexp <= sizeof enc);
    assert(zqoicodec_encode(pix, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(n == nexp); assert(memcmp(enc, exp, nexp) == 0);
    assert(zqoicodec_decode(enc, n, dec, sizeof dec, 0, &got, &m) == ZQOI_OK);
    assert(m == raw); assert(memcmp(dec, pix, raw) == 0);
    assert(got.width == w); assert(got.height == h);
    assert(got.channels == ch); assert(got.colorspace == cs);
    assert(zqoicodec_validate(enc, n, &got) == ZQOI_OK);
    mix(dig, n);
    mix(dig, enc[14]);
}

static void test_kats(uint64_t *dig)
{
    static const uint8_t diff[] = {255, 0, 0};
    static const uint8_t luma[] = {16, 20, 24};
    static const uint8_t rgb[] = {100, 0, 0};
    static const uint8_t rgba[] = {1, 2, 3, 128};
    static const uint8_t index[] = {255, 0, 0, 0, 0, 0, 255, 0, 0};
    static const uint8_t mixpx[] = {0, 0, 0, 255, 0,   0, 0,  255, 1,   0, 0,  255, 17,  20,
                                    24, 255, 200, 10, 10, 255, 200, 10, 10, 128, 1,  0,  0, 255};
    static const uint8_t hit[] = {0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 0};
    static const uint8_t run[] = {0, 0, 0};
    kat(diff, 1, 1, 3, 0, k_diff, sizeof k_diff, dig);
    kat(luma, 1, 1, 3, 0, k_luma, sizeof k_luma, dig);
    kat(rgb, 1, 1, 3, 0, k_rgb, sizeof k_rgb, dig);
    kat(rgba, 1, 1, 4, 1, k_rgba, sizeof k_rgba, dig);
    kat(index, 3, 1, 3, 0, k_index, sizeof k_index, dig);
    kat(mixpx, 7, 1, 4, 0, k_mix, sizeof k_mix, dig);
    kat(hit, 3, 1, 4, 0, k_hit, sizeof k_hit, dig);
    kat(run, 1, 1, 3, 0, k_run1, sizeof k_run1, dig);
}

static void test_runs(uint64_t *dig)
{
    uint8_t pix[384], enc[544], dec[512];
    zqoicodec_desc d = {1, 1, 3, 0};
    size_t n, m, i;
    memset(pix, 0, sizeof pix);
    for (i = 1; i <= 62; i++) {
        d.width = (uint32_t)i;
        n = 0; m = 0;
        assert(zqoicodec_encode(pix, &d, enc, sizeof enc, &n) == ZQOI_OK);
        assert(n == (size_t)ZQOI_OVERHEAD + 1u);
        assert(enc[14] == (uint8_t)(ZQOI_OP_RUN | (unsigned)(i - 1u)));
        assert(zqoicodec_decode(enc, n, dec, sizeof dec, 0, NULL, &m) == ZQOI_OK);
        assert(m == i * 3u); assert(memcmp(dec, pix, m) == 0);
    }
    d.width = 63; n = 0;
    assert(zqoicodec_encode(pix, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(n == 24u); assert(enc[14] == 0xfdu); assert(enc[15] == 0xc0u);
    m = 0;
    assert(zqoicodec_decode(enc, n, dec, sizeof dec, 0, NULL, &m) == ZQOI_OK);
    assert(m == 63u * 3u);
    d.width = 124; n = 0;
    assert(zqoicodec_encode(pix, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(n == 24u); assert(enc[14] == 0xfdu); assert(enc[15] == 0xfdu);
    m = 0;
    assert(zqoicodec_decode(enc, n, dec, sizeof dec, 4, NULL, &m) == ZQOI_OK);
    assert(m == 124u * 4u); assert(dec[3] == 255u);
    mix(dig, n);
}

static void test_bounds(uint64_t *dig)
{
    zqoicodec_desc d = {0x80000000u, 0x80000000u, 3, 0};
    uint8_t b = 0;
    size_t n = 7;
    uint64_t big = (uint64_t)UINT32_MAX * (uint64_t)UINT32_MAX;
    assert(zqoicodec_pixel_count(0, 1) == 0u);
    assert(zqoicodec_pixel_count(1, 0) == 0u);
    assert(zqoicodec_pixel_count(2, 3) == 6u);
    assert(zqoicodec_raw_size(1, 1, 2) == 0u);
    assert(zqoicodec_raw_size(1, 1, 3) == 3u);
    assert(zqoicodec_raw_size(2, 2, 4) == 16u);
    assert(zqoicodec_max_encoded(0, 1, 3) == 0u);
    assert(zqoicodec_max_encoded(1, 1, 3) == 26u);
    assert(zqoicodec_max_encoded(1, 1, 4) == 27u);
    assert(zqoicodec_max_encoded(2, 2, 4) == 42u);
    assert(zqoicodec_max_encoded(1, 1, 5) == 0u);
    if (zqoicodec_pixel_count(UINT32_MAX, UINT32_MAX) != 0u)
        assert(zqoicodec_pixel_count(UINT32_MAX, UINT32_MAX) == (size_t)big);
    assert(zqoicodec_raw_size(UINT32_MAX, UINT32_MAX, 3) == 0u);
    assert(zqoicodec_raw_size(UINT32_MAX, UINT32_MAX, 4) == 0u);
    assert(zqoicodec_max_encoded(UINT32_MAX, UINT32_MAX, 3) == 0u);
    assert(zqoicodec_pixel_count(d.width, d.height) != 0u);
    assert(zqoicodec_raw_size(d.width, d.height, 3) != 0u);
    assert(zqoicodec_max_encoded(d.width, d.height, 3) == 0u);
    assert(zqoicodec_encode(&b, &d, &b, 1, &n) == ZQOI_ERR_OVERFLOW);
    assert(n == 7u);
    d = (zqoicodec_desc){1, 1, 0, 0};
    n = 7;
    assert(zqoicodec_encode(&b, &d, &b, 8, &n) == ZQOI_ERR_RANGE);
    d.channels = 5;
    assert(zqoicodec_encode(&b, &d, &b, 8, &n) == ZQOI_ERR_RANGE);
    d.channels = 3;
    d.colorspace = 2;
    assert(zqoicodec_encode(&b, &d, &b, 8, &n) == ZQOI_ERR_RANGE);
    d.colorspace = 255;
    assert(zqoicodec_encode(&b, &d, &b, 8, &n) == ZQOI_ERR_RANGE);
    assert(n == 7u);
    mix(dig, n);
}

static void test_convert(uint64_t *dig)
{
    static const uint8_t rgb_run[] = {
        'q', 'o', 'i', 'f', 0, 0, 0, 2, 0, 0, 0, 1, 3, 0,
        ZQOI_OP_RGBA, 1, 2, 3, 128, 0xc0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t rgb[3] = {255, 0, 0};
    uint8_t rgba[4] = {9, 8, 7, 6};
    uint8_t enc[40], out[8], saved[8];
    zqoicodec_desc d = {1, 1, 3, 1}, got;
    size_t n = 0, m = 44;
    assert(zqoicodec_encode(rgb, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(enc[13] == 1u);
    assert(zqoicodec_decode(enc, n, out, sizeof out, 4, &got, &m) == ZQOI_OK);
    assert(m == 4u);
    assert(out[0] == 255u); assert(out[3] == 255u);
    assert(out[1] == 0u); assert(out[2] == 0u);
    assert(got.channels == 3u); assert(got.colorspace == 1u);
    assert(zqoicodec_decode(rgb_run, sizeof rgb_run, out, sizeof out, 4, NULL, &m) == ZQOI_OK);
    assert(m == 8u && out[3] == 255u && out[7] == 255u);
    d.channels = 4; d.colorspace = 0;
    n = 0; m = 44;
    assert(zqoicodec_encode(rgba, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(zqoicodec_decode(enc, n, out, sizeof out, 3, &got, &m) == ZQOI_OK);
    assert(m == 3u); assert(got.channels == 4u);
    assert(out[0] == 9u); assert(out[1] == 8u); assert(out[2] == 7u);
    memset(saved, 0x5a, sizeof saved);
    memcpy(out, saved, sizeof out);
    m = 44;
    assert(zqoicodec_decode(enc, n, out, 2, 4, &got, &m) == ZQOI_ERR_SMALL);
    assert(m == 44u);
    assert(memcmp(out, saved, sizeof out) == 0);
    m = 44;
    assert(zqoicodec_decode(enc, n, out, sizeof out, 2, &got, &m) == ZQOI_ERR_RANGE);
    assert(m == 44u);
    mix(dig, n);
}

static void test_bad(uint64_t *dig)
{
    uint8_t b[48], out[16];
    zqoicodec_desc got;
    size_t m = 9;
    memset(out, 0x11, sizeof out);
    memcpy(b, k_diff, sizeof k_diff);
    b[0] = 'Q';
    assert(zqoicodec_decode(b, sizeof k_diff, out, sizeof out, 0, &got, &m) == ZQOI_ERR_MAGIC);
    assert(zqoicodec_validate(b, sizeof k_diff, NULL) == ZQOI_ERR_MAGIC);
    memcpy(b, k_diff, sizeof k_diff);
    assert(zqoicodec_decode(b, 10, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_TRUNC);
    assert(zqoicodec_decode(b, 3, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_TRUNC);
    b[7] = 0;
    assert(zqoicodec_decode(b, sizeof k_diff, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_RANGE);
    memcpy(b, k_diff, sizeof k_diff);
    b[11] = 0;
    assert(zqoicodec_decode(b, sizeof k_diff, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_RANGE);
    memcpy(b, k_diff, sizeof k_diff);
    b[12] = 2;
    assert(zqoicodec_decode(b, sizeof k_diff, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_RANGE);
    b[12] = 5;
    assert(zqoicodec_decode(b, sizeof k_diff, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_RANGE);
    memcpy(b, k_diff, sizeof k_diff);
    b[13] = 2;
    assert(zqoicodec_decode(b, sizeof k_diff, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_RANGE);
    memcpy(b, k_diff, sizeof k_diff);
    b[sizeof k_diff - 1u] = 2;
    assert(zqoicodec_decode(b, sizeof k_diff, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_FORMAT);
    memcpy(b, k_diff, sizeof k_diff);
    b[sizeof k_diff] = 0;
    assert(zqoicodec_decode(b, sizeof k_diff + 1u, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_FORMAT);
    memcpy(b, k_diff, 15);
    b[15] = 0;
    memcpy(b + 16, k_diff + 15, 8);
    assert(zqoicodec_decode(b, 24, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_TRAIL);
    memcpy(b, k_run1, sizeof k_run1);
    b[14] = 0xc1u;
    assert(zqoicodec_decode(b, sizeof k_run1, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_COUNT);
    memcpy(b, k_diff, 14);
    b[14] = 0xfeu;
    memcpy(b + 15, k_diff + 15, 8);
    assert(zqoicodec_decode(b, 23, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_TRUNC);
    b[14] = 0xb4u;
    assert(zqoicodec_decode(b, 23, out, sizeof out, 0, NULL, &m) == ZQOI_ERR_TRUNC);
    assert(m == 9u); assert(out[0] == 0x11u);
    mix(dig, m);
}

static void test_alias(uint64_t *dig)
{
    uint8_t pix[3] = {1, 2, 3};
    uint8_t buf[64], enc[32];
    zqoicodec_desc d = {1, 1, 3, 0};
    size_t n = 77, m = 5;
    memset(buf, 0xab, sizeof buf);
    assert(zqoicodec_encode(NULL, &d, buf, sizeof buf, &n) == ZQOI_ERR_ARG);
    assert(zqoicodec_encode(pix, NULL, buf, sizeof buf, &n) == ZQOI_ERR_ARG);
    assert(zqoicodec_encode(pix, &d, NULL, sizeof buf, &n) == ZQOI_ERR_ARG);
    assert(zqoicodec_encode(pix, &d, buf, sizeof buf, NULL) == ZQOI_ERR_ARG);
    assert(zqoicodec_encode(buf, &d, buf, sizeof buf, &n) == ZQOI_ERR_ARG);
    assert(n == 77u);
    assert(zqoicodec_encode(pix, &d, enc, 10, &n) == ZQOI_ERR_SMALL);
    assert(n == 77u);
    n = 0;
    assert(zqoicodec_encode(pix, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(zqoicodec_encode(pix, &d, enc, n - 1u, &m) == ZQOI_ERR_SMALL);
    assert(m == 5u);
    assert(zqoicodec_decode(NULL, n, buf, sizeof buf, 0, NULL, &m) == ZQOI_ERR_ARG);
    assert(zqoicodec_decode(enc, n, NULL, sizeof buf, 0, NULL, &m) == ZQOI_ERR_ARG);
    assert(zqoicodec_decode(enc, n, buf, sizeof buf, 0, NULL, NULL) == ZQOI_ERR_ARG);
    assert(zqoicodec_decode(enc, n, enc, sizeof enc, 0, NULL, &m) == ZQOI_ERR_ARG);
    assert(zqoicodec_validate(NULL, 0, NULL) == ZQOI_ERR_ARG);
    assert(m == 5u);
    mix(dig, n);
}

static void test_hash(uint64_t *dig)
{
    unsigned r, g, b, a, n = 0;
    for (r = 0; r < 256u; r += 17u)
        for (g = 0; g < 256u; g += 29u)
            for (b = 0; b < 256u; b += 41u)
                for (a = 0; a < 256u; a += 53u) {
                    unsigned h = r * 3u + g * 5u + b * 7u + a * 11u;
                    assert(zqoicodec_hash((uint8_t)r, (uint8_t)g, (uint8_t)b, (uint8_t)a) ==
                           h % 64u);
                    n++;
                }
    assert(zqoicodec_hash(255, 0, 0, 255) == 50u);
    assert(zqoicodec_hash(0, 0, 0, 255) == 53u);
    assert(zqoicodec_hash(0, 0, 0, 0) == zqoicodec_hash(0, 0, 0, 64));
    mix(dig, n);
}

static void test_round(uint64_t *dig)
{
    uint8_t pix[48 * 4], enc[22 + 48 * 5], dec[48 * 4], rgb[48 * 3], again[22 + 48 * 5];
    zqoicodec_desc d = {16, 3, 4, 1}, got;
    size_t n = 0, m = 0, n2 = 0, i;
    uint8_t wide[256 * 2 * 3], wenc[2200];
    for (i = 0; i < 48u; i++) {
        pix[i * 4u] = (uint8_t)(i * 13u);
        pix[i * 4u + 1u] = (uint8_t)(i * 3u);
        pix[i * 4u + 2u] = (uint8_t)(255u - i);
        pix[i * 4u + 3u] = 128u;
        if (i & 1u)
            pix[i * 4u + 3u] = 255u;
    }
    assert(zqoicodec_encode(pix, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(n <= zqoicodec_max_encoded(16, 3, 4));
    assert(zqoicodec_encode(pix, &d, again, sizeof again, &n2) == ZQOI_OK);
    assert(n == n2);
    assert(memcmp(enc, again, n) == 0);
    assert(zqoicodec_decode(enc, n, dec, sizeof dec, 0, &got, &m) == ZQOI_OK);
    assert(m == sizeof pix);
    assert(memcmp(pix, dec, sizeof pix) == 0);
    assert(got.colorspace == 1u);
    m = 0;
    assert(zqoicodec_decode(enc, n, rgb, sizeof rgb, 3, &got, &m) == ZQOI_OK);
    assert(m == sizeof rgb);
    assert(got.channels == 4u);
    for (i = 0; i < 48u; i++) {
        assert(rgb[i * 3u] == pix[i * 4u]);
        assert(rgb[i * 3u + 1u] == pix[i * 4u + 1u]);
        assert(rgb[i * 3u + 2u] == pix[i * 4u + 2u]);
    }
    memset(wide, 0, sizeof wide);
    d = (zqoicodec_desc){256, 2, 3, 0};
    n2 = 0;
    assert(zqoicodec_encode(wide, &d, wenc, sizeof wenc, &n2) == ZQOI_OK);
    assert(wenc[4] == 0u); assert(wenc[5] == 0u); assert(wenc[6] == 1u);
    assert(wenc[7] == 0u); assert(wenc[11] == 2u);
    m = 0;
    assert(zqoicodec_decode(wenc, n2, wide, sizeof wide, 0, &got, &m) == ZQOI_OK);
    assert(got.width == 256u);
    assert(got.height == 2u);
    mix(dig, n + n2);
}

static void test_tags(uint64_t *dig)
{
    uint8_t edge[3] = {1, 254, 1};
    uint8_t luma[3] = {38, 31, 23};
    uint8_t outside[3] = {2, 2, 2};
    uint8_t alpha[4] = {0, 0, 0, 254};
    uint8_t enc[40];
    zqoicodec_desc d = {1, 1, 3, 0};
    size_t n = 0;
    assert(zqoicodec_encode(edge, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert((enc[14] & 0xc0u) == (uint8_t)ZQOI_OP_DIFF);
    assert(zqoicodec_encode(luma, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert((enc[14] & 0xc0u) == (uint8_t)ZQOI_OP_LUMA);
    assert(zqoicodec_encode(outside, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert((enc[14] & 0xc0u) == (uint8_t)ZQOI_OP_LUMA);
    d.channels = 4;
    assert(zqoicodec_encode(alpha, &d, enc, sizeof enc, &n) == ZQOI_OK);
    assert(enc[14] == (uint8_t)ZQOI_OP_RGBA);
    mix(dig, enc[14]);
}

int main(void)
{
    uint64_t dig = UINT64_C(14695981039346656037);
    test_kats(&dig);
    test_runs(&dig);
    test_bounds(&dig);
    test_convert(&dig);
    test_bad(&dig);
    test_alias(&dig);
    test_hash(&dig);
    test_round(&dig);
    test_tags(&dig);
    mix(&dig, (uint64_t)(unsigned char)zqoicodec_status_name(ZQOI_OK)[0]);
    assert(zqoicodec_status_name(99)[0] == 'u');
    printf("%016" PRIx64 "\n", dig);
    return 0;
}
