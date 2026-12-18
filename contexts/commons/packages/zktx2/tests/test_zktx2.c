/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "zktx2/zktx2.h"

enum { CAP = 512 };

static const uint8_t IDENT[ZKTX2_IDENT_BYTES] = {
    0xAB, 0x4B, 0x54, 0x58, 0x20, 0x32, 0x30, 0xBB, 0x0D, 0x0A, 0x1A, 0x0A
};

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void wr64(uint8_t *p, uint64_t v)
{
    wr32(p, (uint32_t)v);
    wr32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t write_dfd(uint8_t *p, uint8_t model, uint8_t transfer, unsigned ch)
{
    uint32_t bsz = 24u + 16u * ch;
    unsigned i;
    wr32(p, 4u + bsz);
    wr32(p + 4, 0);
    p[8] = 2;
    p[9] = 0;
    p[10] = (uint8_t)bsz;
    p[11] = (uint8_t)(bsz >> 8);
    p[12] = model;
    p[13] = 1;
    p[14] = transfer;
    p[15] = 0;
    p[20] = (uint8_t)ch;
    for (i = 0; i < ch; i++) {
        uint8_t *s = p + 28u + i * 16u;
        s[0] = (uint8_t)(i * 8u);
        s[1] = (uint8_t)((i * 8u) >> 8);
        s[2] = 7;
        s[3] = (uint8_t)(i == 3u ? 15u : i);
        wr32(s + 12, 255u);
    }
    return 4u + bsz;
}

static void write_header(uint8_t *b, uint32_t w, uint32_t h, uint32_t faces,
                         uint32_t levels, uint32_t scheme, uint32_t dfd_off,
                         uint32_t dfd_len, uint64_t sgd_off, uint64_t sgd_len)
{
    memcpy(b, IDENT, ZKTX2_IDENT_BYTES);
    wr32(b + 12, 0);
    wr32(b + 16, 1);
    wr32(b + 20, w);
    wr32(b + 24, h);
    wr32(b + 28, 0);
    wr32(b + 32, 0);
    wr32(b + 36, faces);
    wr32(b + 40, levels);
    wr32(b + 44, scheme);
    wr32(b + 48, dfd_off);
    wr32(b + 52, dfd_len);
    wr32(b + 56, 0);
    wr32(b + 60, 0);
    wr64(b + 64, sgd_off);
    wr64(b + 72, sgd_len);
}

static void write_level(uint8_t *b, uint32_t index, uint64_t off, uint64_t packed,
                        uint64_t unpacked)
{
    uint8_t *p = b + ZKTX2_HEADER_BYTES + (size_t)index * ZKTX2_LEVEL_BYTES;
    wr64(p, off);
    wr64(p + 8, packed);
    wr64(p + 16, unpacked);
}

/* 2x2 plus 1x1, scheme 0, four 8-bit channels. Returns byte length. */
static size_t build_rgba(uint8_t *b)
{
    uint32_t dfd_len;
    memset(b, 0, CAP);
    dfd_len = write_dfd(b + 128, 1, 1, 4);
    write_header(b, 2, 2, 1, 2, 0, 128, dfd_len, 0, 0);
    write_level(b, 0, 224, 16, 16);
    write_level(b, 1, 220, 4, 4);
    memset(b + 224, 0x11, 16);
    memset(b + 220, 0x22, 4);
    return 240;
}

static size_t build_scheme(uint8_t *b, uint32_t scheme)
{
    uint32_t dfd_len;
    memset(b, 0, CAP);
    dfd_len = write_dfd(b + 104, 1, 2, 1);
    if (scheme == 1) {
        write_header(b, 1, 1, 1, 1, 1, 104, dfd_len, 152, 8);
        write_level(b, 0, 160, 4, 0);
        memset(b + 152, 0x5A, 8);
        memset(b + 160, 0x3C, 4);
        return 164;
    }
    write_header(b, 1, 1, 1, 1, scheme, 104, dfd_len, 0, 0);
    write_level(b, 0, 148, 3, 4);
    memset(b + 148, 0x44, 3);
    return 151;
}

static uint64_t mix(uint64_t h, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) {
        h ^= (uint8_t)(v >> (8 * i));
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t test_rgba(void)
{
    uint8_t buf[CAP];
    zktx2_image im;
    zktx2_slice a, c;
    size_t n = build_rgba(buf);
    uint64_t h = UINT64_C(14695981039346656037);
    unsigned i;
    assert(zktx2_read(buf, n, &im) == ZKTX2_OK);
    assert(im.width == 2 && im.height == 2 && im.faces == 1);
    assert(im.level_count == 2 && im.scheme == 0);
    assert(zktx2_scheme_compressed(im.scheme) == 0);
    assert(im.dfd.color_model == 1 && im.dfd.transfer == 1);
    assert(im.dfd.channel_count == 4);
    assert(im.dfd.channels[0].bit_count == 8);
    assert(im.dfd.channels[3].sample_type == 15);
    assert(im.dfd.channels[3].bit_offset == 24);
    assert(zktx2_mip(&im, 0, &a) == ZKTX2_OK);
    assert(a.data == buf + 224 && a.size == 16 && a.unpacked_size == 16);
    assert(a.data[0] == 0x11 && a.data[15] == 0x11);
    assert(zktx2_mip(&im, 1, &c) == ZKTX2_OK);
    assert(c.data == buf + 220 && c.size == 4 && c.data[0] == 0x22);
    assert(zktx2_mip(&im, 2, &c) == ZKTX2_ERR_ARG && c.data == NULL);
    h = mix(h, im.level_count);
    h = mix(h, im.dfd.channel_count);
    h = mix(h, a.size);
    for (i = 0; i < a.size; i++) h = mix(h, a.data[i]);
    for (i = 0; i < 256u; i++) {
        assert(zktx2_value(i) == i);
        h = (h ^ (uint8_t)i) * UINT64_C(1099511628211);
    }
    return h;
}

static void test_reject(void)
{
    uint8_t buf[CAP], bad[CAP];
    zktx2_image im;
    size_t n = build_rgba(buf);
    size_t i;
    memset(&im, 0x5A, sizeof im);
    for (i = 0; i < ZKTX2_HEADER_BYTES; i++)
        assert(zktx2_read(buf, i, &im) == ZKTX2_ERR_TRUNC && im.bytes == NULL);
    assert(zktx2_read(NULL, 0, &im) == ZKTX2_ERR_TRUNC);
    assert(zktx2_read(buf, n, NULL) == ZKTX2_ERR_ARG);
    memcpy(bad, buf, n);
    bad[0] ^= 0x01;
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_IDENT);
    for (i = 0; i < ZKTX2_IDENT_BYTES; i++) {
        memcpy(bad, buf, n);
        bad[i] = (uint8_t)(bad[i] + 1u);
        assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_IDENT);
    }
    memcpy(bad, buf, n);
    wr32(bad + 20, 0);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_HEADER);
    memcpy(bad, buf, n);
    wr32(bad + 36, 3);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_HEADER);
    memcpy(bad, buf, n);
    wr32(bad + 40, 9);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_HEADER);
    memcpy(bad, buf, n);
    wr32(bad + 44, 4);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_HEADER);
    memcpy(bad, buf, n);
    write_level(bad, 1, 224, 16, 16);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_LEVEL);
    memcpy(bad, buf, n);
    write_level(bad, 0, UINT64_C(0xFFFFFFFFFFFFFFF0), 32, 32);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_LEVEL);
    memcpy(bad, buf, n);
    wr32(bad + 128, 1);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_DFD);
    memcpy(bad, buf, n);
    bad[128 + 8] = 1;
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_DFD);
    memcpy(bad, buf, n);
    wr32(bad + 52, 20);
    assert(zktx2_read(bad, n, &im) == ZKTX2_ERR_DFD);
    for (i = 1; i <= 16; i++)
        assert(zktx2_read(buf, n - i, &im) != ZKTX2_OK);
    assert(strcmp(zktx2_status_text(ZKTX2_ERR_DFD), "bad descriptor") == 0);
}

static void test_schemes(void)
{
    uint8_t buf[CAP];
    zktx2_image im;
    zktx2_slice sl;
    size_t n = build_scheme(buf, 2);
    assert(zktx2_read(buf, n, &im) == ZKTX2_OK);
    assert(im.scheme == 2 && zktx2_scheme_compressed(2) == 1);
    assert(im.global_size == 0 && im.dfd.transfer == 2);
    assert(zktx2_mip(&im, 0, &sl) == ZKTX2_OK);
    assert(sl.data == buf + 148 && sl.size == 3 && sl.unpacked_size == 4);
    n = build_scheme(buf, 1);
    assert(zktx2_read(buf, n, &im) == ZKTX2_OK);
    assert(im.scheme == 1 && im.global_offset == 152 && im.global_size == 8);
    assert(zktx2_mip(&im, 0, &sl) == ZKTX2_OK);
    assert(sl.data == buf + 160 && sl.unpacked_size == 0 && sl.size == 4);
    n = build_scheme(buf, 3);
    assert(zktx2_read(buf, n, &im) == ZKTX2_OK && im.scheme == 3);
    memset(buf, 0, CAP);
    write_dfd(buf + 104, 1, 1, 1);
    write_header(buf, 1, 1, 1, 0, 0, 104, 44, 0, 0);
    write_level(buf, 0, 148, 4, 4);
    assert(zktx2_read(buf, 152, &im) == ZKTX2_OK && im.level_count == 1);
    write_dfd(buf + 104, 200, 1, 1);
    assert(zktx2_read(buf, 152, &im) == ZKTX2_ERR_HEADER);
    write_dfd(buf + 104, 1, 1, 1);
    write_header(buf, 2, 2, 6, 1, 0, 104, 44, 0, 0);
    write_level(buf, 0, 148, 6, 6);
    assert(zktx2_read(buf, 154, &im) == ZKTX2_OK && im.faces == 6);
}

int main(void)
{
    uint64_t digest = test_rgba();
    test_reject();
    test_schemes();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
