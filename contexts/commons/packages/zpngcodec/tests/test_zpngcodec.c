/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zpngcodec/zpngcodec.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint8_t g_px[4096], g_enc[16384], g_dec[4096], g_raw[8192], g_z[8192];
static uint64_t g_fnv = UINT64_C(14695981039346656037);

static void mix(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        g_fnv ^= p[i];
        g_fnv *= UINT64_C(1099511628211);
    }
}

static void fill(uint8_t *p, int w, int h, int ch)
{
    int y, x, c;
    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            for (c = 0; c < ch; c++)
                p[((y * w + x) * ch) + c] = (uint8_t)(x * 17 + y * 29 + c * 41);
        }
    }
}

static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static size_t add_chunk(uint8_t *o, size_t cap, size_t at, const char *typ,
                        const uint8_t *d, uint32_t n)
{
    uint32_t c;
    if (at + 12u + n > cap) return 0;
    wr32(o + at, n);
    memcpy(o + at + 4, typ, 4);
    if (n) memcpy(o + at + 8, d, n);
    c = zpng_crc32(o + at + 4, 4u + n);
    wr32(o + at + 8 + n, c);
    return at + 12u + n;
}

static size_t find_idat(const uint8_t *p, size_t n, uint32_t *len)
{
    size_t o = 8;
    while (o + 12u <= n) {
        uint32_t L = rd32(p + o);
        if (p[o + 4] == 'I' && p[o + 5] == 'D' && p[o + 6] == 'A' && p[o + 7] == 'T') {
            *len = L;
            return o;
        }
        if (L > n - o - 12u) break;
        o += 12u + L;
    }
    return 0;
}

static void round_one(int w, int h, int ch, int filt, int method)
{
    struct zpng_info info;
    size_t n = 0, rn = 0, row, y, pix = (size_t)w * (size_t)h * (size_t)ch;
    uint32_t ln = 0;
    fill(g_px, w, h, ch);
    assert(zpng_encode(g_px, (uint32_t)w, (uint32_t)h, (uint8_t)ch, filt, method,
                       g_enc, sizeof g_enc, &n) == ZPNG_OK);
    assert(zpng_decode(g_enc, n, g_dec, sizeof g_dec, &info) == ZPNG_OK);
    assert(info.width == (uint32_t)w && info.height == (uint32_t)h);
    assert(info.channels == (uint8_t)ch);
    assert(memcmp(g_px, g_dec, pix) == 0);
    if (filt <= ZPNG_FILT_PAETH) {
        size_t o = find_idat(g_enc, n, &ln);
        assert(o != 0);
        assert(zpng_inflate(g_enc + o + 8, ln, g_raw, sizeof g_raw, &rn) == ZPNG_OK);
        row = (size_t)w * (size_t)ch;
        for (y = 0; y < (size_t)h; y++)
            assert(g_raw[y * (row + 1u)] == (uint8_t)filt);
    }
    mix(g_enc, n);
}

static void test_rounds(void)
{
    int ch, f;
    for (ch = 3; ch <= 4; ch++) {
        for (f = ZPNG_FILT_NONE; f <= ZPNG_FILT_PAETH; f++)
            round_one(6, 5, ch, f, ZPNG_STORE);
    }
    round_one(8, 4, 4, ZPNG_FILT_OPT, ZPNG_FIXED);
    round_one(8, 4, 3, ZPNG_FILT_PAETH, ZPNG_FIXED);
    round_one(7, 3, 4, ZPNG_FILT_OPT, ZPNG_STORE);
}

static void test_paeth_bytes(void)
{
    static const uint8_t px[12] = {10, 20, 30, 40, 50, 60, 12, 22, 32, 70, 80, 90};
    static const uint8_t expect[14] = {4, 10, 20, 30, 30, 30, 30, 4, 2, 2, 2, 30, 30, 30};
    size_t n = 0, rn = 0, o;
    uint32_t ln = 0;
    struct zpng_info info;
    assert(zpng_encode(px, 2, 2, 3, ZPNG_FILT_PAETH, ZPNG_STORE, g_enc, sizeof g_enc, &n) == ZPNG_OK);
    assert(zpng_decode(g_enc, n, g_dec, sizeof g_dec, &info) == ZPNG_OK);
    assert(memcmp(px, g_dec, 12) == 0);
    o = find_idat(g_enc, n, &ln);
    assert(zpng_inflate(g_enc + o + 8, ln, g_raw, sizeof g_raw, &rn) == ZPNG_OK);
    assert(rn == sizeof expect && memcmp(g_raw, expect, sizeof expect) == 0);
}

static void test_streams(void)
{
    static const uint8_t stored[] = {
        0x78, 0x01, 0x01, 0x03, 0x00, 0xfc, 0xff, 0x01, 0x02, 0x03, 0x00, 0x0d, 0x00, 0x07
    };
    /* Dynamic block: literals 65,66,67. Code-length symbols 18/0/2. */
    static const uint8_t k_dyn[20] = {
        0x78, 0x01, 0x05, 0x80, 0x81, 0x08, 0x00, 0x00, 0x00, 0x80,
        0xd8, 0x7e, 0x7f, 0xa7, 0xc3, 0x06, 0x01, 0x8d, 0x00, 0xc7
    };
    /* Repeat codes 16 and 17, then one length-3 distance-1 match. */
    static const uint8_t k_rep[23] = {
        0x78, 0x01, 0x0d, 0x80, 0xb7, 0x0d, 0x00, 0x00, 0x00, 0xc3,
        0x82, 0xce, 0x64, 0xfa, 0xaf, 0x49, 0x12, 0x8a, 0x00, 0x02,
        0x8e, 0x01, 0x05
    };
    uint8_t src[64], odd[32];
    size_t i, zn = 0, rn = 0, sn = 0;
    assert(zpng_crc32((const uint8_t *)"123456789", 9) == 0xcbf43926u);
    assert(zpng_adler32(NULL, 0) == 1u);
    assert(zpng_adler32((const uint8_t *)"123456789", 9) == 0x091e01deu);
    assert(zpng_crc32((const uint8_t *)"", 0) == 0u);
    assert(zpng_inflate(stored, sizeof stored, g_raw, sizeof g_raw, &rn) == ZPNG_OK);
    assert(rn == 3 && g_raw[0] == 1 && g_raw[1] == 2 && g_raw[2] == 3);
    memset(src, 7, sizeof src);
    assert(zpng_deflate(src, sizeof src, ZPNG_FIXED, g_z, sizeof g_z, &zn) == ZPNG_OK);
    assert(zpng_deflate(src, sizeof src, ZPNG_STORE, g_enc, sizeof g_enc, &sn) == ZPNG_OK);
    assert(zn < sn);
    assert(zpng_inflate(g_z, zn, g_raw, sizeof g_raw, &rn) == ZPNG_OK);
    assert(rn == sizeof src && memcmp(g_raw, src, sizeof src) == 0);
    for (i = 0; i < sizeof odd; i++) odd[i] = (uint8_t)(i * 13u + 1u);
    assert(zpng_deflate(odd, sizeof odd, ZPNG_FIXED, g_z, sizeof g_z, &zn) == ZPNG_OK);
    assert(zpng_inflate(g_z, zn, g_raw, sizeof g_raw, &rn) == ZPNG_OK);
    assert(rn == sizeof odd && memcmp(g_raw, odd, sizeof odd) == 0);
    g_z[0] = 0x78;
    g_z[1] = 0x20;
    assert(zpng_inflate(g_z, 8, g_raw, sizeof g_raw, &rn) == ZPNG_ERR_FORMAT);
    g_z[1] = 0x00;
    assert(zpng_inflate(g_z, 8, g_raw, sizeof g_raw, &rn) == ZPNG_ERR_FORMAT);
    assert(zpng_inflate(k_dyn, sizeof k_dyn, g_raw, sizeof g_raw, &rn) == ZPNG_OK);
    assert(rn == 3);
    assert(g_raw[0] == 65);
    assert(g_raw[1] == 66);
    assert(g_raw[2] == 67);
    assert(zpng_inflate(k_rep, sizeof k_rep, g_raw, sizeof g_raw, &rn) == ZPNG_OK);
    assert(rn == 4);
    assert(g_raw[0] == 65);
    assert(g_raw[1] == 65);
    assert(g_raw[2] == 65);
    assert(g_raw[3] == 65);
    mix(src, sizeof src);
}

static size_t rebuild(const uint8_t *id, uint32_t n, int split, int extra)
{
    uint8_t ih[13];
    size_t at;
    uint32_t n1 = n / 2u;
    memcpy(g_dec, (const uint8_t *)"\x89PNG\r\n\x1a\n", 8);
    at = 8;
    wr32(ih, 6);
    wr32(ih + 4, 5);
    ih[8] = 8;
    ih[9] = 2;
    ih[10] = ih[11] = ih[12] = 0;
    at = add_chunk(g_dec, sizeof g_dec, at, "IHDR", ih, 13);
    if (extra == 1) at = add_chunk(g_dec, sizeof g_dec, at, "tEXt", (const uint8_t *)"ok", 2);
    if (extra == 2) at = add_chunk(g_dec, sizeof g_dec, at, "ZZZZ", (const uint8_t *)"no", 2);
    if (split) {
        at = add_chunk(g_dec, sizeof g_dec, at, "IDAT", id, n1);
        at = add_chunk(g_dec, sizeof g_dec, at, "IDAT", id + n1, n - n1);
    } else {
        at = add_chunk(g_dec, sizeof g_dec, at, "IDAT", id, n);
    }
    if (extra != 3) at = add_chunk(g_dec, sizeof g_dec, at, "IEND", NULL, 0);
    return at;
}

static void test_chunks(void)
{
    size_t n = 0, o, m;
    uint32_t ln = 0;
    struct zpng_info info;
    fill(g_px, 6, 5, 3);
    assert(zpng_encode(g_px, 6, 5, 3, ZPNG_FILT_SUB, ZPNG_STORE, g_enc, sizeof g_enc, &n) == ZPNG_OK);
    o = find_idat(g_enc, n, &ln);
    m = rebuild(g_enc + o + 8, ln, 1, 0);
    assert(zpng_decode(g_dec, m, g_raw, sizeof g_raw, &info) == ZPNG_OK);
    assert(memcmp(g_px, g_raw, 6u * 5u * 3u) == 0);
    m = rebuild(g_enc + o + 8, ln, 0, 1);
    assert(zpng_decode(g_dec, m, g_raw, sizeof g_raw, &info) == ZPNG_OK);
    m = rebuild(g_enc + o + 8, ln, 0, 2);
    assert(zpng_decode(g_dec, m, g_raw, sizeof g_raw, &info) == ZPNG_ERR_FORMAT);
    m = rebuild(g_enc + o + 8, ln, 0, 3);
    assert(zpng_decode(g_dec, m, g_raw, sizeof g_raw, &info) == ZPNG_ERR_FORMAT);
}

static void test_many_idats(void)
{
    struct zpng_info info;
    size_t n = 0, o, at;
    uint32_t len = 0;
    fill(g_px, 16, 16, 4);
    assert(zpng_encode(g_px, 16, 16, 4, ZPNG_FILT_SUB, ZPNG_STORE,
                       g_z, sizeof g_z, &n) == ZPNG_OK);
    o = find_idat(g_z, n, &len);
    assert(o != 0 && len > 1000);
    memcpy(g_enc, g_z, o);
    at = o;
    for (uint32_t i = 0; i < len; i++) {
        if (i == len / 2) {
            at = add_chunk(g_enc, sizeof g_enc, at, "IDAT", NULL, 0);
            assert(at != 0);
        }
        at = add_chunk(g_enc, sizeof g_enc, at, "IDAT", g_z + o + 8 + i, 1);
        assert(at != 0);
    }
    at = add_chunk(g_enc, sizeof g_enc, at, "IEND", NULL, 0);
    assert(at != 0);
    assert(zpng_decode(g_enc, at, g_dec, sizeof g_dec, &info) == ZPNG_OK);
    assert(info.width == 16 && info.height == 16 && info.channels == 4);
    assert(memcmp(g_px, g_dec, 16u * 16u * 4u) == 0);
}

static void test_reject(void)
{
    size_t n = 0, o;
    uint32_t ln = 0;
    uint8_t badf[4] = {9, 1, 2, 3};
    uint8_t ih[13];
    size_t at, zn = 0;
    struct zpng_info info;
    fill(g_px, 4, 3, 3);
    assert(zpng_encode(g_px, 4, 3, 3, ZPNG_FILT_NONE, ZPNG_STORE, g_enc, sizeof g_enc, &n) == ZPNG_OK);
    g_enc[0] ^= 1u;
    assert(zpng_decode(g_enc, n, g_dec, sizeof g_dec, &info) == ZPNG_ERR_FORMAT);
    g_enc[0] ^= 1u;
    g_enc[29] ^= 1u;
    assert(zpng_decode(g_enc, n, g_dec, sizeof g_dec, &info) == ZPNG_ERR_CRC);
    g_enc[29] ^= 1u;
    assert(zpng_decode(g_enc, n - 12u, g_dec, sizeof g_dec, &info) == ZPNG_ERR_FORMAT);
    o = find_idat(g_enc, n, &ln);
    assert(zpng_decode(g_enc, o + 8u + (ln / 2u), g_dec, sizeof g_dec, &info) == ZPNG_ERR_TRUNC);
    g_enc[o + 8u + ln - 1u] ^= 0x5au;
    ln = rd32(g_enc + o);
    wr32(g_enc + o + 8u + ln, zpng_crc32(g_enc + o + 4, 4u + ln));
    assert(zpng_decode(g_enc, n, g_dec, sizeof g_dec, &info) == ZPNG_ERR_ADLER);
    assert(zpng_deflate(badf, 4, ZPNG_STORE, g_z, sizeof g_z, &zn) == ZPNG_OK);
    memcpy(g_dec, (const uint8_t *)"\x89PNG\r\n\x1a\n", 8);
    at = 8;
    wr32(ih, 1);
    wr32(ih + 4, 1);
    ih[8] = 8;
    ih[9] = 2;
    ih[10] = ih[11] = ih[12] = 0;
    at = add_chunk(g_dec, sizeof g_dec, at, "IHDR", ih, 13);
    at = add_chunk(g_dec, sizeof g_dec, at, "IDAT", g_z, (uint32_t)zn);
    at = add_chunk(g_dec, sizeof g_dec, at, "IEND", NULL, 0);
    assert(zpng_decode(g_dec, at, g_raw, sizeof g_raw, &info) == ZPNG_ERR_FILTER);
    wr32(ih, 0xffffffffu);
    at = 8;
    memcpy(g_dec, (const uint8_t *)"\x89PNG\r\n\x1a\n", 8);
    at = add_chunk(g_dec, sizeof g_dec, at, "IHDR", ih, 13);
    assert(zpng_decode(g_dec, at, g_raw, sizeof g_raw, &info) == ZPNG_ERR_OVERFLOW);
    assert(zpng_encode(g_px, 0, 1, 3, 0, 0, g_enc, sizeof g_enc, &n) == ZPNG_ERR_RANGE);
    assert(zpng_encode(g_px, 1, 1, 1, 0, 0, g_enc, sizeof g_enc, &n) == ZPNG_ERR_FORMAT);
    assert(zpng_encode(NULL, 1, 1, 3, 0, 0, g_enc, sizeof g_enc, &n) == ZPNG_ERR_NULL);
    assert(zpng_encode(g_px, 1, 1, 3, 0, 0, NULL, 8, &n) == ZPNG_ERR_NULL);
    assert(zpng_encode(g_px, 2, 2, 3, 0, 0, g_px, sizeof g_px, &n) == ZPNG_ERR_ALIAS);
    assert(zpng_decode(NULL, 4, g_dec, sizeof g_dec, NULL) == ZPNG_ERR_NULL);
    assert(zpng_decode(g_enc, 8, NULL, 8, NULL) == ZPNG_ERR_NULL);
    assert(zpng_decode(g_enc, n, g_enc, n, NULL) == ZPNG_ERR_ALIAS);
}

int main(void)
{
    test_streams();
    test_rounds();
    test_paeth_bytes();
    test_chunks();
    test_many_idats();
    test_reject();
    printf("%016" PRIx64 "\n", g_fnv);
    return 0;
}
