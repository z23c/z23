/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zglbpack/zglbpack.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t fnv = UINT64_C(14695981039346656037);

static void mix_byte(uint8_t b)
{
    fnv ^= b;
    fnv *= UINT64_C(1099511628211);
}

static void mix_mem(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) mix_byte(p[i]);
}

static void expect(int rc, int want)
{
    assert(rc == want);
    mix_byte((uint8_t)rc);
}

static void pu32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t ru32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void round_trip(void)
{
    static const uint8_t json[] = {'{', '"', 'a', '"', ':', '1', '}'};
    static const uint8_t bin[] = {1, 2, 3, 4, 5};
    uint8_t dst[64];
    uint8_t again[64];
    size_t n = 0;
    size_t m = 0;
    zglbpack_doc doc;
    expect(zglbpack_pack(json, sizeof json, bin, sizeof bin, dst, sizeof dst, &n), ZGLBPACK_OK);
    expect(zglbpack_pack(json, sizeof json, bin, sizeof bin, again, sizeof again, &m), ZGLBPACK_OK);
    assert(n == m && n == 44u);
    assert(memcmp(dst, again, n) == 0);
    assert(ru32(dst) == ZGLBPACK_MAGIC);
    assert(ru32(dst + 4) == ZGLBPACK_VERSION);
    assert(ru32(dst + 8) == (uint32_t)n);
    assert(ru32(dst + 12) == 8u);
    assert(ru32(dst + 16) == ZGLBPACK_CHUNK_JSON);
    assert(dst[27] == 0x20);
    assert(ru32(dst + 28) == 8u);
    assert(ru32(dst + 32) == ZGLBPACK_CHUNK_BIN);
    assert(dst[41] == 0 && dst[42] == 0 && dst[43] == 0);
    expect(zglbpack_parse(dst, n, 0, &doc), ZGLBPACK_OK);
    assert(doc.json_len == sizeof json);
    assert(doc.bin_present == 1 && doc.bin_len == 8u);
    assert(memcmp(doc.json, json, sizeof json) == 0);
    assert(memcmp(doc.bin, bin, sizeof bin) == 0);
    assert(doc.chunk_count == 2u);
    mix_mem(dst, n);
    expect(zglbpack_pack(json, sizeof json, 0, 0, dst, sizeof dst, &n), ZGLBPACK_OK);
    expect(zglbpack_parse(dst, n, 0, &doc), ZGLBPACK_OK);
    assert(doc.bin_present == 0 && doc.bin == 0 && doc.json_len == sizeof json);
}

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put_f32(uint8_t *p, uint32_t bits)
{
    pu32(p, bits);
}

static void stride_read(void)
{
    enum { N = 2, STRIDE = 32 };
    uint8_t bin[STRIDE * N];
    uint8_t pos[24];
    uint8_t uv[16];
    uint8_t ids[4];
    zglbpack_view view;
    zglbpack_accessor acc;
    memset(bin, 0, sizeof bin);
    put_f32(bin + 0, 0x3f800000u);
    put_f32(bin + 4, 0x40000000u);
    put_f32(bin + 8, 0x40400000u);
    put_f32(bin + 12, 0x3f000000u);
    put_f32(bin + 16, 0x3e800000u);
    put_u16(bin + 20, 7);
    put_f32(bin + 32, 0x40800000u);
    put_f32(bin + 36, 0x40a00000u);
    put_f32(bin + 40, 0x40c00000u);
    put_f32(bin + 44, 0x3f800000u);
    put_f32(bin + 48, 0x40000000u);
    put_u16(bin + 52, 9);
    memset(&view, 0, sizeof view);
    view.byte_length = sizeof bin;
    memset(&acc, 0, sizeof acc);
    acc.count = N;
    acc.byte_stride = STRIDE;
    acc.component_type = ZGLBPACK_F32;
    acc.components = ZGLBPACK_VEC3;
    expect(zglbpack_read(bin, sizeof bin, &view, &acc, pos, sizeof pos, 1), ZGLBPACK_OK);
    assert(memcmp(pos, bin, 12) == 0);
    assert(memcmp(pos + 12, bin + 32, 12) == 0);
    acc.byte_offset = 12;
    acc.components = ZGLBPACK_VEC2;
    expect(zglbpack_read(bin, sizeof bin, &view, &acc, uv, sizeof uv, 1), ZGLBPACK_OK);
    assert(memcmp(uv, bin + 12, 8) == 0);
    assert(memcmp(uv + 8, bin + 44, 8) == 0);
    acc.byte_offset = 20;
    acc.component_type = ZGLBPACK_U16;
    acc.components = ZGLBPACK_SCALAR;
    expect(zglbpack_read(bin, sizeof bin, &view, &acc, ids, sizeof ids, 1), ZGLBPACK_OK);
    assert(ids[0] == 7 && ids[1] == 0 && ids[2] == 9 && ids[3] == 0);
    mix_mem(pos, sizeof pos);
    mix_mem(uv, sizeof uv);
    mix_mem(ids, sizeof ids);
}

static void read_raw(uint16_t ct, uint16_t comps, const uint8_t *src, size_t n, size_t elem)
{
    zglbpack_view v;
    zglbpack_accessor a;
    uint8_t dst[64];
    memset(&v, 0, sizeof v);
    memset(&a, 0, sizeof a);
    v.byte_length = n;
    a.count = 1;
    a.component_type = ct;
    a.components = comps;
    expect(zglbpack_read(src, n, &v, &a, dst, sizeof dst, 0), ZGLBPACK_OK);
    assert(memcmp(dst, src, elem) == 0);
    mix_mem(dst, elem);
}

static void type_read(void)
{
    static const uint8_t s8[] = {0x80};
    static const uint8_t u8[] = {0xff, 0x01};
    static const uint8_t s16[] = {0xfe, 0xff};
    static const uint8_t u32[] = {1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0};
    uint8_t mat[64];
    uint8_t f32[4];
    memset(mat, 0, sizeof mat);
    put_f32(mat, 0x3f800000u);
    put_f32(f32, 0x3f800000u);
    read_raw(ZGLBPACK_S8, ZGLBPACK_SCALAR, s8, sizeof s8, 1);
    read_raw(ZGLBPACK_U8, ZGLBPACK_VEC2, u8, sizeof u8, 2);
    read_raw(ZGLBPACK_S16, ZGLBPACK_SCALAR, s16, sizeof s16, 2);
    read_raw(ZGLBPACK_U32, ZGLBPACK_VEC4, u32, sizeof u32, 16);
    read_raw(ZGLBPACK_F32, ZGLBPACK_SCALAR, f32, sizeof f32, 4);
    read_raw(ZGLBPACK_F32, ZGLBPACK_MAT4, mat, sizeof mat, 64);
}

static void bad_header(void)
{
    uint8_t b[16];
    zglbpack_doc doc;
    memset(b, 0, sizeof b);
    expect(zglbpack_parse(0, 4, 0, &doc), ZGLBPACK_ERR_ARG);
    expect(zglbpack_parse(b, 4, 0, 0), ZGLBPACK_ERR_ARG);
    expect(zglbpack_parse(b, 2, 0, &doc), ZGLBPACK_ERR_TRUNC);
    pu32(b, 0x11111111u);
    expect(zglbpack_parse(b, 7, 0, &doc), ZGLBPACK_ERR_MAGIC);
    pu32(b, ZGLBPACK_MAGIC);
    expect(zglbpack_parse(b, 7, 0, &doc), ZGLBPACK_ERR_TRUNC);
    pu32(b + 4, 1u);
    pu32(b + 8, 12u);
    expect(zglbpack_parse(b, 12, 0, &doc), ZGLBPACK_ERR_VERSION);
    pu32(b + 4, ZGLBPACK_VERSION);
    pu32(b + 8, 16u);
    expect(zglbpack_parse(b, 12, 0, &doc), ZGLBPACK_ERR_LENGTH);
    assert(doc.json == 0);
}

static void bad_chunk(void)
{
    uint8_t b[64];
    zglbpack_doc doc;
    static const uint8_t json[] = {'{', '}'};
    static const uint8_t bin[] = {9, 8, 7};
    size_t n = 0;
    memset(b, 0, sizeof b);
    pu32(b, ZGLBPACK_MAGIC);
    pu32(b + 4, ZGLBPACK_VERSION);
    pu32(b + 8, 16u);
    pu32(b + 12, 4u);
    expect(zglbpack_parse(b, 16, 0, &doc), ZGLBPACK_ERR_TRUNC);
    pu32(b + 8, 24u);
    pu32(b + 12, 6u);
    pu32(b + 16, ZGLBPACK_CHUNK_JSON);
    expect(zglbpack_parse(b, 24, 0, &doc), ZGLBPACK_ERR_ALIGN);
    pu32(b + 8, 24u);
    pu32(b + 12, 4u);
    pu32(b + 16, ZGLBPACK_CHUNK_BIN);
    memset(b + 20, 0, 4);
    expect(zglbpack_parse(b, 24, 0, &doc), ZGLBPACK_ERR_ORDER);
    expect(zglbpack_pack(json, sizeof json, bin, sizeof bin, b, sizeof b, &n), ZGLBPACK_OK);
    b[23] = 0x00;
    expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_ERR_PAD);
    expect(zglbpack_pack(json, sizeof json, bin, sizeof bin, b, sizeof b, &n), ZGLBPACK_OK);
    {
        static const uint8_t jlen[] = {'{', '"', 'b', 'u', 'f', 'f', 'e', 'r', 's', '"', ':',
                                       '[', '{', '"', 'b', 'y', 't', 'e', 'L', 'e', 'n', 'g',
                                       't', 'h', '"', ':', '1', '}', ']', '}'};
        static const uint8_t one[] = {0xab};
        expect(zglbpack_pack(jlen, sizeof jlen, one, 1, b, sizeof b, &n), ZGLBPACK_OK);
        expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_OK);
        assert(doc.bin_len == 1u);
        b[n - 1u] = 0x20;
        expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_ERR_PAD);
    }
    expect(zglbpack_pack(json, sizeof json, bin, sizeof bin, b, sizeof b, &n), ZGLBPACK_OK);
    {
        uint32_t total = (uint32_t)(n + 12u);
        pu32(b + 8, total);
        pu32(b + n, 4u);
        pu32(b + n + 4, 0x01020304u);
        memset(b + n + 8, 0x11, 4);
        expect(zglbpack_parse(b, n + 12u, 0, &doc), ZGLBPACK_OK);
        assert(doc.chunk_count == 3u && doc.bin_len == 4u);
        expect(zglbpack_parse(b, n + 12u, ZGLBPACK_F_REJECT_UNKNOWN, &doc), ZGLBPACK_ERR_CHUNK);
    }
}

static void bad_access(void)
{
    uint8_t bin[16];
    uint8_t dst[16];
    uint8_t scratch[64];
    zglbpack_view v;
    zglbpack_accessor a;
    static const uint8_t json[] = {'{', '}'};
    size_t n = 0;
    memset(bin, 1, sizeof bin);
    memset(&v, 0, sizeof v);
    memset(&a, 0, sizeof a);
    v.byte_length = sizeof bin;
    a.count = 4;
    a.component_type = ZGLBPACK_U8;
    a.components = ZGLBPACK_SCALAR;
    expect(zglbpack_read(0, 4, &v, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_ARG);
    expect(zglbpack_read(bin, sizeof bin, 0, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_ARG);
    expect(zglbpack_read(bin, sizeof bin, &v, &a, 0, sizeof dst, 0), ZGLBPACK_ERR_ARG);
    expect(zglbpack_read(bin, sizeof bin, &v, &a, bin, sizeof dst, 0), ZGLBPACK_ERR_ALIAS);
    expect(zglbpack_read(bin, sizeof bin, &v, &a, bin + 12, 8, 0), ZGLBPACK_ERR_ALIAS);
    a.count = 2;
    a.component_type = ZGLBPACK_F32;
    expect(zglbpack_read(bin, 4, &v, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_RANGE);
    v.byte_length = 4;
    a.count = 1;
    a.byte_offset = 2;
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_ALIGN);
    v.byte_offset = 2;
    a.byte_offset = 0;
    a.component_type = ZGLBPACK_U8;
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_ALIGN);
    v.byte_offset = 0;
    v.byte_length = sizeof bin;
    a.component_type = ZGLBPACK_F32;
    a.components = ZGLBPACK_VEC3;
    a.byte_stride = 8;
    a.count = 1;
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_STRIDE);
    a.components = ZGLBPACK_SCALAR;
    a.byte_stride = 8;
    a.byte_offset = UINT64_C(0xfffffffffffffff0);
    a.count = 4;
    v.byte_length = 4;
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_OVERFLOW);
    a.byte_offset = 0;
    a.byte_stride = 0;
    a.count = 1;
    v.byte_length = 4;
    pu32(bin, 0x7fc00000u);
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 1), ZGLBPACK_ERR_FLOAT);
    pu32(bin, 0x7f800000u);
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 1), ZGLBPACK_ERR_FLOAT);
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 0), ZGLBPACK_OK);
    a.component_type = 9;
    expect(zglbpack_read(bin, sizeof bin, &v, &a, dst, sizeof dst, 0), ZGLBPACK_ERR_TYPE);
    expect(zglbpack_pack(0, 2, 0, 0, scratch, sizeof scratch, &n), ZGLBPACK_ERR_ARG);
    expect(zglbpack_pack(json, sizeof json, bin, 4, 0, 8, &n), ZGLBPACK_ERR_ARG);
    expect(zglbpack_pack(json, sizeof json, bin, 4, scratch, 4, &n), ZGLBPACK_ERR_RANGE);
    memcpy(scratch, json, sizeof json);
    expect(zglbpack_pack(scratch, sizeof json, bin, 4, scratch, sizeof scratch, &n),
           ZGLBPACK_ERR_ALIAS);
}

static void bin_lengths(void)
{
    static const uint8_t json[] =
        "{\"asset\":{\"version\":\"2.0\",\"generator\":\"buffers\"},"
        "\"bufferViews\":[{\"buffer\":0,\"byteLength\":8}],\"buffers\":[{\"byteLength\":12}]}";
    static const uint8_t empty[] = "{}";
    static const uint8_t nested[] =
        "{\"buffers\":[{\"extras\":{\"byteLength\":1}},{\"byteLength\":2}]}";
    static const uint8_t escaped[] = "{\"buff\\u0065rs\":[{\"byteL\\u0065ngth\":3}]}";
    static const uint8_t bin[12] = {1, 0, 0};
    uint8_t b[192];
    size_t n = 0;
    zglbpack_doc doc;
    expect(zglbpack_pack(json, sizeof json - 1, bin, sizeof bin, b, sizeof b, &n), ZGLBPACK_OK);
    expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_OK);
    assert(doc.bin_len == 12 && memcmp(doc.bin, bin, 12) == 0);
    expect(zglbpack_pack(nested, sizeof nested - 1, bin, 3, b, sizeof b, &n), ZGLBPACK_OK);
    expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_OK);
    assert(doc.bin_len == 4);
    expect(zglbpack_pack(escaped, sizeof escaped - 1, bin, 3, b, sizeof b, &n), ZGLBPACK_OK);
    expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_OK);
    assert(doc.bin_len == 3);
    expect(zglbpack_pack(empty, 2, bin, 3, b, sizeof b, &n), ZGLBPACK_OK);
    expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_OK);
    assert(doc.bin_len == 4 && doc.chunks[1].payload == 4 && memcmp(doc.bin, bin, 4) == 0);
    memcpy(&doc, b, n);
    expect(zglbpack_parse((const uint8_t *)&doc, n, 0, &doc), ZGLBPACK_ERR_ALIAS);
    assert(memcmp(&doc, b, n) == 0);
    memcpy(b + 20, "[]", 2);
    expect(zglbpack_parse(b, n, 0, &doc), ZGLBPACK_ERR_CHUNK);
}

int main(void)
{
    round_trip();
    bin_lengths();
    stride_read();
    type_read();
    bad_header();
    bad_chunk();
    bad_access();
    printf("%016" PRIx64 "\n", fnv);
    return 0;
}
