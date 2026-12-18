/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zexr/zexr.h"
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
static uint64_t mix(uint64_t d, uint64_t v)
{
    return (d ^ v) * UINT64_C(1099511628211);
}
static uint32_t fbits(float f)
{
    uint32_t u;
    memcpy(&u, &f, 4);
    return u;
}
static float ffrom(uint32_t u)
{
    float f;
    memcpy(&f, &u, 4);
    return f;
}
static uint32_t ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}
static uint64_t ld64(const uint8_t *p)
{
    return (uint64_t)ld32(p) | ((uint64_t)ld32(p + 4) << 32);
}
static void poke32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static void poke64(uint8_t *p, uint64_t v)
{
    poke32(p, (uint32_t)v);
    poke32(p + 4, (uint32_t)(v >> 32));
}
static uint64_t check_value(uint64_t d)
{
    unsigned i;
    for (i = 0; i < 256u; i++) {
        assert(zexr_value(i) == i);
        d = mix(d, i);
    }
    return d;
}
static uint64_t check_half(uint64_t d)
{
    uint32_t i;
    for (i = 0; i < 65536u; i++) {
        uint16_t h = (uint16_t)i;
        uint32_t f = zexr_f16_to_f32_bits(h);
        uint16_t back = zexr_f32_to_f16_bits(f);
        uint16_t via = zexr_f32_to_f16(zexr_f16_to_f32(h));
        int nan = ((i >> 10) & 31u) == 31u && (i & 0x3ffu) != 0u;
        assert(via == back);
        if (nan) {
            assert(((f >> 23) & 0xffu) == 255u);
            assert((f & 0x7fffffu) != 0u);
            assert((back & 0x7c00u) == 0x7c00u);
            assert((back & 0x03ffu) != 0u);
            assert((back & 0x0200u) != 0u);
        } else {
            assert(back == h);
        }
        d = mix(d, f);
        d = mix(d, back);
    }
    return d;
}
struct tie_row {
    uint32_t in;
    uint16_t out;
};
static const struct tie_row k_ties[] = {
    {0x3f801000u, 0x3c00u}, {0x3f803000u, 0x3c02u}, {0x3f800fffu, 0x3c00u},
    {0x3f801001u, 0x3c01u}, {0x33000000u, 0x0000u}, {0x33000001u, 0x0001u},
    {0x477ff000u, 0x7c00u}, {0x477fefffu, 0x7bffu}, {0x477fe000u, 0x7bffu},
    {0xbf801000u, 0xbc00u}, {0xbf803000u, 0xbc02u}, {0xb3000000u, 0x8000u},
    {0xb3000001u, 0x8001u}, {0xc77ff000u, 0xfc00u}, {0xc77fefffu, 0xfbffu},
    {0x387fe000u, 0x0400u}, {0x387fdfffu, 0x03ffu}, {0xb87fe000u, 0x8400u},
    {0xb87fdfffu, 0x83ffu}, {0x00000000u, 0x0000u}, {0x80000000u, 0x8000u},
    {0x7f800000u, 0x7c00u}, {0xff800000u, 0xfc00u}, {0x3f800000u, 0x3c00u}
};
static uint64_t check_ties(uint64_t d)
{
    size_t i;
    uint32_t q;
    uint16_t back;
    static const uint16_t kh[] = {0x0001u, 0x0400u, 0x7bffu, 0x3c00u, 0x7c00u, 0xfc00u, 0x8000u};
    static const uint32_t kf[] = {0x33800000u, 0x38800000u, 0x477fe000u, 0x3f800000u,
                                  0x7f800000u, 0xff800000u, 0x80000000u};
    for (i = 0; i < sizeof k_ties / sizeof k_ties[0]; i++) {
        uint16_t g = zexr_f32_to_f16_bits(k_ties[i].in);
        assert(g == k_ties[i].out);
        d = mix(d, g);
    }
    for (i = 0; i < sizeof kh / sizeof kh[0]; i++)
        assert(zexr_f16_to_f32_bits(kh[i]) == kf[i]);
    assert(zexr_f32_to_f16(1.0f) == 0x3c00u);
    assert(zexr_f32_to_f16(-0.0f) == 0x8000u);
    assert(fbits(zexr_f16_to_f32(0xbc00u)) == 0xbf800000u);
    q = zexr_f16_to_f32_bits(0x7c01u);
    back = zexr_f32_to_f16_bits(q);
    assert(((q >> 23) & 0xffu) == 255u);
    assert((q & 0x7fffffu) != 0u);
    assert((back & 0x0200u) != 0u);
    assert(back != 0x7c01u);
    d = mix(d, q);
    d = mix(d, back);
    return d;
}
static void fill(float *p, size_t n)
{
    static const uint32_t k[] = {
        0xbf800000u, 0x00000000u, 0x80000000u, 0x3f000000u, 0x40200000u,
        0x447a0000u, 0xc0800000u, 0x41800000u, 0x47c35000u, 0x3f800000u
    };
    size_t i;
    for (i = 0; i < n; i++) p[i] = ffrom(k[i % 10u]);
}
static void expect_view(const struct zexr_view *a, const struct zexr_view *b)
{
    assert(offsetof(struct zexr_view, channels) == 32u);
    assert(memcmp(a, b, 32) == 0);
    assert(a->channels == b->channels);
    assert(a->pixel == b->pixel);
    assert(fbits(a->pixel_aspect) == fbits(b->pixel_aspect));
    assert(fbits(a->screen_cx) == fbits(b->screen_cx));
    assert(fbits(a->screen_cy) == fbits(b->screen_cy));
    assert(fbits(a->screen_width) == fbits(b->screen_width));
}
static void cmp_pix(const float *src, const float *got, size_t n, int half)
{
    size_t i;
    for (i = 0; i < n; i++) {
        float expect = src[i];
        if (half) expect = zexr_f16_to_f32(zexr_f32_to_f16(src[i]));
        assert(fbits(got[i]) == fbits(expect));
    }
}
static uint64_t round_one(uint64_t d, struct zexr_view *v, const float *src, size_t n)
{
    uint8_t a[4096], b[4096];
    float got[32];
    struct zexr_view out;
    size_t na = 0, nb = 0;
    int rc = zexr_encode(src, n, v, a, sizeof a, &na);
    assert(rc == ZEXR_OK);
    assert(na > 0u && na <= sizeof a);
    memset(&out, 0, sizeof out);
    rc = zexr_decode(a, na, got, n, &out);
    assert(rc == ZEXR_OK);
    expect_view(v, &out);
    cmp_pix(src, got, n, v->pixel == ZEXR_HALF);
    rc = zexr_encode(got, n, &out, b, sizeof b, &nb);
    assert(rc == ZEXR_OK);
    assert(na == nb);
    assert(memcmp(a, b, na) == 0);
    rc = zexr_probe(a, na, &out);
    assert(rc == ZEXR_OK);
    expect_view(v, &out);
    d = mix(d, na);
    d = mix(d, fbits(got[0]));
    d = mix(d, out.channels);
    return d;
}
static int dec(const uint8_t *in, size_t n)
{
    struct zexr_view v;
    float pix[32];
    return zexr_decode(in, n, pix, 32, &v);
}
static size_t locate(const uint8_t *b, size_t n, const char *s)
{
    size_t m = strlen(s);
    size_t i;
    if (m == 0u || m > n) return n;
    for (i = 0; i + m <= n; i++) {
        if (memcmp(b + i, s, m) == 0) return i;
    }
    return n;
}
static size_t attr_value(const uint8_t *b, size_t n, const char *name, const char *type)
{
    size_t i = locate(b, n, name);
    size_t nl = strlen(name) + 1u;
    size_t tl = strlen(type) + 1u;
    if (i >= n) return n;
    if (i + nl + tl + 4u > n) return n;
    if (memcmp(b + i + nl, type, tl) != 0) return n;
    return i + nl + tl + 4u;
}
static void edit(const uint8_t *src, size_t n, size_t off, int kind, uint64_t a,
                 uint64_t c, int want)
{
    uint8_t b[4096];
    assert(n < sizeof b);
    assert(off + 40u < n);
    memcpy(b, src, n);
    if (kind == 0) {
        b[off] = (uint8_t)a;
    } else if (kind == 1) {
        poke32(b + off, (uint32_t)a);
    } else if (kind == 2) {
        poke64(b + off, a);
        poke64(b + off + 8, c);
    } else {
        b[off] = 'R';
        b[off + 36] = 'B';
    }
    assert(dec(b, n) == want);
}
static void check_api(void)
{
    struct zexr_view v;
    float pix[4] = {1.f, 2.f, 3.f, 4.f};
    uint8_t buf[64];
    size_t n = 0;
    union { float f[8]; uint8_t b[32]; } u;
    assert(zexr_err_str(ZEXR_OK) != NULL);
    assert(zexr_err_str(99) != NULL);
    assert(zexr_view_init(NULL, 1, 1, ZEXR_RGB, ZEXR_HALF) == ZEXR_ERR_NULL);
    assert(zexr_view_init(&v, 0, 1, ZEXR_RGB, ZEXR_HALF) == ZEXR_ERR_RANGE);
    assert(zexr_view_init(&v, 1, 0, ZEXR_RGB, ZEXR_HALF) == ZEXR_ERR_RANGE);
    assert(zexr_view_init(&v, 1, 1, 2, ZEXR_HALF) == ZEXR_ERR_RANGE);
    assert(zexr_view_init(&v, 1, 1, ZEXR_RGB, 0) == ZEXR_ERR_RANGE);
    assert(zexr_view_init(&v, 1, 1, ZEXR_RGB, ZEXR_HALF) == ZEXR_OK);
    assert(zexr_encode(NULL, 3, &v, buf, sizeof buf, &n) == ZEXR_ERR_NULL);
    assert(zexr_encode(pix, 3, NULL, buf, sizeof buf, &n) == ZEXR_ERR_NULL);
    assert(zexr_encode(pix, 3, &v, NULL, 8, &n) == ZEXR_ERR_NULL);
    assert(zexr_encode(pix, 3, &v, buf, 8, NULL) == ZEXR_ERR_NULL);
    assert(zexr_encode(pix, 1, &v, buf, 8, &n) == ZEXR_ERR_SMALL);
    assert(zexr_encode(pix, 3, &v, buf, 0, &n) == ZEXR_ERR_SMALL);
    v.data_x0 = 4;
    v.data_x1 = 1;
    assert(zexr_encode(pix, 3, &v, buf, sizeof buf, &n) == ZEXR_ERR_RANGE);
    assert(zexr_view_init(&v, 1, 1, ZEXR_RGB, ZEXR_HALF) == ZEXR_OK);
    v.disp_y0 = 8;
    v.disp_y1 = 1;
    assert(zexr_encode(pix, 3, &v, buf, sizeof buf, &n) == ZEXR_ERR_RANGE);
    assert(zexr_view_init(&v, 1, 1, ZEXR_RGB, ZEXR_HALF) == ZEXR_OK);
    v.data_x1 = 0x7fffffff;
    assert(zexr_encode(pix, 3, &v, buf, sizeof buf, &n) == ZEXR_ERR_OVERFLOW);
    assert(zexr_view_init(&v, 1, 1, ZEXR_RGB, ZEXR_HALF) == ZEXR_OK);
    u.f[0] = 1.f;
    u.f[1] = 2.f;
    u.f[2] = 3.f;
    assert(zexr_encode(u.f, 3, &v, u.b + 4, sizeof u.b - 4u, &n) == ZEXR_ERR_ALIAS);
    assert(zexr_decode(NULL, 1, pix, 3, &v) == ZEXR_ERR_NULL);
    assert(zexr_decode(buf, 1, NULL, 3, &v) == ZEXR_ERR_NULL);
    assert(zexr_decode(buf, 1, pix, 3, NULL) == ZEXR_ERR_NULL);
    assert(zexr_probe(NULL, 1, &v) == ZEXR_ERR_NULL);
    assert(zexr_probe(buf, 1, NULL) == ZEXR_ERR_NULL);
    assert(zexr_decode(buf, 0, pix, 3, &v) == ZEXR_ERR_TRUNC);
}
static void check_file(const uint8_t *src, size_t n)
{
    uint8_t b[4096];
    struct zexr_view v;
    float pix[8];
    size_t p, table, ch;
    uint64_t off0, off1;
    assert(n + 16u < sizeof b);
    memcpy(b, src, n);
    assert(src[0] == 0x76);
    assert(src[1] == 0x2f);
    assert(src[2] == 0x31);
    assert(src[3] == 0x01);
    assert(src[4] == 2);
    ch = attr_value(src, n, "channels", "chlist");
    assert(ch < n);
    assert(src[ch] == 'B');
    assert(src[ch + 18] == 'G');
    assert(src[ch + 36] == 'R');
    p = attr_value(src, n, "screenWindowWidth", "float");
    assert(p + 21u < n);
    table = p + 5u;
    off0 = ld64(src + table);
    off1 = ld64(src + table + 8);
    assert(off0 == table + 16u);
    assert(off1 > off0);
    assert(dec(src, n - 1u) == ZEXR_ERR_TRUNC);
    assert(dec(src, 3) == ZEXR_ERR_TRUNC);
    assert(zexr_decode(src, n, pix, 2, &v) == ZEXR_ERR_SMALL);
    assert(zexr_decode(b, n, (float *)(void *)b, 8, &v) == ZEXR_ERR_ALIAS);
    edit(src, n, 0, 0, (uint64_t)(src[0] ^ 1u), 0, ZEXR_ERR_FORMAT);
    edit(src, n, 4, 0, 1, 0, ZEXR_ERR_FORMAT);
    edit(src, n, 5, 0, 2, 0, ZEXR_ERR_FORMAT);
    p = attr_value(src, n, "compression", "compression");
    edit(src, n, p, 0, 1, 0, ZEXR_ERR_FORMAT);
    p = attr_value(src, n, "lineOrder", "lineOrder");
    edit(src, n, p, 0, 1, 0, ZEXR_ERR_FORMAT);
    p = attr_value(src, n, "channels", "chlist");
    edit(src, n, p, 0, 'X', 0, ZEXR_ERR_FORMAT);
    edit(src, n, p, 3, 0, 0, ZEXR_ERR_FORMAT);
    p = attr_value(src, n, "dataWindow", "box2i");
    edit(src, n, p, 1, 10, 0, ZEXR_ERR_RANGE);
    edit(src, n, p + 8u, 1, 0x7fffffffu, 0, ZEXR_ERR_OVERFLOW);
    p = attr_value(src, n, "displayWindow", "box2i");
    edit(src, n, p, 1, 9, 0, ZEXR_ERR_RANGE);
    edit(src, n, table, 2, off0, off0, ZEXR_ERR_FORMAT);
    edit(src, n, table, 2, off1, off0, ZEXR_ERR_FORMAT);
    edit(src, n, table, 2, table, off1, ZEXR_ERR_FORMAT);
    edit(src, n, (size_t)off0, 1, 99, 0, ZEXR_ERR_FORMAT);
    edit(src, n, (size_t)off0 + 4u, 1, 1, 0, ZEXR_ERR_FORMAT);
}
static void check_rgba_names(const uint8_t *src, size_t n)
{
    size_t p = attr_value(src, n, "channels", "chlist");
    assert(p < n);
    assert(src[p] == 'A');
    assert(src[p + 18] == 'B');
    assert(src[p + 36] == 'G');
    assert(src[p + 54] == 'R');
}
int main(void)
{
    uint64_t d = UINT64_C(14695981039346656037);
    struct zexr_view v;
    float pix[32];
    uint8_t file[4096];
    size_t n = 0;
    d = check_value(d);
    d = check_half(d);
    d = check_ties(d);
    fill(pix, 32);
    assert(zexr_view_init(&v, 4, 2, ZEXR_RGB, ZEXR_HALF) == ZEXR_OK);
    d = round_one(d, &v, pix, 24);
    assert(zexr_encode(pix, 24, &v, file, sizeof file, &n) == ZEXR_OK);
    check_file(file, n);
    assert(zexr_view_init(&v, 4, 2, ZEXR_RGB, ZEXR_FLOAT) == ZEXR_OK);
    d = round_one(d, &v, pix, 24);
    assert(zexr_view_init(&v, 4, 2, ZEXR_RGBA, ZEXR_HALF) == ZEXR_OK);
    d = round_one(d, &v, pix, 32);
    assert(zexr_view_init(&v, 4, 2, ZEXR_RGBA, ZEXR_FLOAT) == ZEXR_OK);
    d = round_one(d, &v, pix, 32);
    assert(zexr_encode(pix, 32, &v, file, sizeof file, &n) == ZEXR_OK);
    check_rgba_names(file, n);
    assert(zexr_view_init(&v, 4, 2, ZEXR_RGB, ZEXR_HALF) == ZEXR_OK);
    v.data_x0 = -2; v.data_x1 = 1; v.data_y0 = -1; v.data_y1 = 0;
    v.disp_x0 = -4; v.disp_x1 = 2; v.disp_y0 = -3; v.disp_y1 = 1;
    v.pixel_aspect = 1.5f; v.screen_cx = -0.25f; v.screen_cy = 0.5f;
    v.screen_width = 2.0f;
    d = round_one(d, &v, pix, 24);
    check_api();
    printf("%016" PRIx64 "\n", d);
    return 0;
}
