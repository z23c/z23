/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdds/zdds.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { FIX_MAX = 512 };

struct fixture {
    uint32_t width, height, depth, mips;
    uint32_t fourcc, caps2, flags, caps;
    uint32_t dxgi, resource, misc, layers;
    int extended;
    uint32_t payload;
    uint8_t fill;
};

struct sample {
    uint32_t fourcc, dxgi, format, w, h, bytes;
    int extended;
};

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t v)
{
    uint32_t i;
    for (i = 0; i < 8u; i++) {
        digest ^= (uint8_t)(v & 255u);
        digest *= UINT64_C(1099511628211);
        v >>= 8u;
    }
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 255u);
    p[1] = (uint8_t)((v >> 8) & 255u);
    p[2] = (uint8_t)((v >> 16) & 255u);
    p[3] = (uint8_t)((v >> 24) & 255u);
}

static void fixture_init(struct fixture *f)
{
    memset(f, 0, sizeof *f);
    f->width = 4;
    f->height = 4;
    f->depth = 1;
    f->mips = 1;
    f->flags = 0x1007u;
    f->caps = 0x1000u;
    f->layers = 1;
    f->fill = 0x5A;
}

static void fixture_mips(struct fixture *f, uint32_t mips)
{
    f->mips = mips;
    if (mips > 1u) {
        f->flags |= 0x20000u;
        f->caps |= 0x400000u | 0x8u;
    }
}

static uint32_t fixture_build(uint8_t *dst, uint32_t cap, const struct fixture *f)
{
    uint32_t hdr = f->extended ? 148u : 128u;
    uint32_t total, i;
    if (hdr > cap || f->payload > cap - hdr) {
        return 0;
    }
    memset(dst, 0, hdr);
    put32(dst, 0x20534444u);
    put32(dst + 4, 124u);
    put32(dst + 8, f->flags);
    put32(dst + 12, f->height);
    put32(dst + 16, f->width);
    put32(dst + 24, f->depth);
    put32(dst + 28, f->mips);
    put32(dst + 76, 32u);
    put32(dst + 80, 4u);
    put32(dst + 84, f->fourcc);
    put32(dst + 108, f->caps);
    put32(dst + 112, f->caps2);
    if (f->extended) {
        put32(dst + 128, f->dxgi);
        put32(dst + 132, f->resource);
        put32(dst + 136, f->misc);
        put32(dst + 140, f->layers);
    }
    total = hdr + f->payload;
    for (i = hdr; i < total; i++) {
        dst[i] = f->fill;
    }
    return total;
}

static void check_sample(const struct sample *s)
{
    struct fixture f;
    zdds_desc d;
    zdds_span sp;
    uint8_t buf[FIX_MAX];
    uint32_t n;
    int st;
    fixture_init(&f);
    f.fourcc = s->fourcc;
    f.dxgi = s->dxgi;
    f.extended = s->extended;
    f.width = s->w;
    f.height = s->h;
    f.payload = s->bytes;
    if (s->extended) {
        f.resource = 3u;
        f.layers = 1u;
    }
    n = fixture_build(buf, sizeof buf, &f);
    assert(n == (s->extended ? 148u : 128u) + s->bytes);
    st = zdds_inspect(buf, n, &d);
    assert(st == ZDDS_OK);
    assert(d.format == s->format);
    assert(d.block == (s->format <= ZDDS_FMT_BC7_SRGB));
    st = zdds_subresource(buf, n, &d, 0, 0, 0, &sp);
    assert(st == ZDDS_OK);
    assert(sp.length == s->bytes);
    assert(sp.offset == d.data_off);
    assert(sp.ptr == buf + sp.offset);
    assert(sp.ptr[0] == f.fill);
    assert(sp.width == s->w && sp.height == s->h);
    mix(d.format);
    mix(sp.length);
    mix(sp.offset);
}

static void check_formats(void)
{
    static const struct sample samples[] = {
        { 0x31545844u, 0, ZDDS_FMT_BC1, 4, 4, 8, 0 },
        { 0x31545844u, 0, ZDDS_FMT_BC1, 1, 1, 8, 0 },
        { 0x33545844u, 0, ZDDS_FMT_BC2, 4, 4, 16, 0 },
        { 0x35545844u, 0, ZDDS_FMT_BC3, 4, 4, 16, 0 },
        { 0x31495441u, 0, ZDDS_FMT_BC4, 4, 4, 8, 0 },
        { 0x32495441u, 0, ZDDS_FMT_BC5, 4, 4, 16, 0 },
        { 0x30315844u, 71, ZDDS_FMT_BC1, 4, 4, 8, 1 },
        { 0x30315844u, 72, ZDDS_FMT_BC1_SRGB, 4, 4, 8, 1 },
        { 0x30315844u, 74, ZDDS_FMT_BC2, 4, 4, 16, 1 },
        { 0x30315844u, 75, ZDDS_FMT_BC2_SRGB, 4, 4, 16, 1 },
        { 0x30315844u, 77, ZDDS_FMT_BC3, 4, 4, 16, 1 },
        { 0x30315844u, 78, ZDDS_FMT_BC3_SRGB, 4, 4, 16, 1 },
        { 0x30315844u, 80, ZDDS_FMT_BC4, 4, 4, 8, 1 },
        { 0x30315844u, 81, ZDDS_FMT_BC4_SNORM, 4, 4, 8, 1 },
        { 0x30315844u, 83, ZDDS_FMT_BC5, 4, 4, 16, 1 },
        { 0x30315844u, 84, ZDDS_FMT_BC5_SNORM, 4, 4, 16, 1 },
        { 0x30315844u, 95, ZDDS_FMT_BC6H_UF16, 4, 4, 16, 1 },
        { 0x30315844u, 96, ZDDS_FMT_BC6H_SF16, 4, 4, 16, 1 },
        { 0x30315844u, 98, ZDDS_FMT_BC7, 4, 4, 16, 1 },
        { 0x30315844u, 99, ZDDS_FMT_BC7_SRGB, 4, 4, 16, 1 },
        { 0x30315844u, 28, ZDDS_FMT_R8G8B8A8_UNORM, 2, 2, 16, 1 },
        { 0x30315844u, 29, ZDDS_FMT_R8G8B8A8_SRGB, 2, 2, 16, 1 },
        { 0x30315844u, 10, ZDDS_FMT_R16G16B16A16_FLOAT, 2, 2, 32, 1 },
        { 0x30315844u, 2, ZDDS_FMT_R32G32B32A32_FLOAT, 2, 2, 64, 1 }
    };
    uint32_t i;
    for (i = 0; i < (uint32_t)(sizeof samples / sizeof samples[0]); i++) {
        check_sample(&samples[i]);
    }
}

static void check_offsets(void)
{
    struct fixture f;
    zdds_desc d;
    zdds_span sp;
    uint8_t buf[FIX_MAX];
    uint64_t bytes = 0;
    uint32_t n;
    fixture_init(&f);
    f.fourcc = 0x31545844u;
    f.width = 8;
    f.height = 8;
    f.payload = 40;
    fixture_mips(&f, 2);
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(buf, n, &d) == ZDDS_OK);
    assert(zdds_mip_bytes(&d, 0, &bytes) == ZDDS_OK && bytes == 32u);
    assert(zdds_mip_bytes(&d, 1, &bytes) == ZDDS_OK && bytes == 8u);
    assert(zdds_subresource(buf, n, &d, 0, 0, 1, &sp) == ZDDS_OK);
    assert(sp.offset == 160u && sp.length == 8u);
    assert(sp.width == 4u && sp.height == 4u);
    assert(sp.ptr == buf + 160);
    fixture_init(&f);
    f.fourcc = 0x31545844u;
    f.width = 3;
    f.height = 5;
    f.payload = 16;
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(buf, n, &d) == ZDDS_OK);
    assert(zdds_subresource(buf, n, &d, 0, 0, 0, &sp) == ZDDS_OK);
    assert(sp.length == 16u && sp.width == 3u && sp.height == 5u);
    mix(sp.offset);
    mix(sp.length);
}

static void check_cube_array(void)
{
    struct fixture f;
    zdds_desc d;
    zdds_span sp;
    uint8_t buf[FIX_MAX];
    uint32_t n;
    fixture_init(&f);
    f.fourcc = 0x30315844u;
    f.extended = 1;
    f.dxgi = 71u;
    f.resource = 3u;
    f.misc = 4u;
    f.caps2 = 0xFE00u;
    f.caps |= 0x8u;
    f.layers = 2;
    f.payload = 96;
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(buf, n, &d) == ZDDS_OK);
    assert(d.faces == 6u && d.layers == 2u && d.dx10 == 1u);
    assert(zdds_subresource(buf, n, &d, 1, 5, 0, &sp) == ZDDS_OK);
    assert(sp.offset == 236u && sp.length == 8u);
    assert(sp.ptr == buf + sp.offset);
    assert(zdds_subresource(buf, n, &d, 0, 6, 0, &sp) == ZDDS_ERR_RANGE);
    assert(sp.ptr == NULL && sp.length == 0u);
    fixture_init(&f);
    f.fourcc = 0x30315844u;
    f.extended = 1;
    f.dxgi = 28u;
    f.resource = 3u;
    f.width = 2;
    f.height = 2;
    f.layers = 3;
    f.payload = 48;
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(buf, n, &d) == ZDDS_OK);
    assert(d.faces == 1u && d.layers == 3u && d.format == ZDDS_FMT_R8G8B8A8_UNORM);
    assert(zdds_subresource(buf, n, &d, 2, 0, 0, &sp) == ZDDS_OK);
    assert(sp.offset == 180u && sp.length == 16u);
    assert(zdds_subresource(buf, n, &d, 3, 0, 0, &sp) == ZDDS_ERR_RANGE);
    mix(d.faces);
    mix(d.layers);
    mix(sp.offset);
}

static void check_volume(void)
{
    struct fixture f;
    zdds_desc d;
    zdds_span sp;
    uint8_t buf[FIX_MAX];
    uint32_t n;
    fixture_init(&f);
    f.fourcc = 0x31545844u;
    f.depth = 4;
    f.caps2 = 0x200000u;
    f.flags |= 0x800000u;
    f.payload = 48;
    fixture_mips(&f, 2);
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(buf, n, &d) == ZDDS_OK);
    assert(d.depth == 4u && d.faces == 1u && d.mips == 2u);
    assert(zdds_subresource(buf, n, &d, 0, 0, 0, &sp) == ZDDS_OK);
    assert(sp.length == 32u && sp.depth == 4u);
    assert(zdds_subresource(buf, n, &d, 0, 0, 1, &sp) == ZDDS_OK);
    assert(sp.offset == 160u && sp.length == 16u);
    assert(sp.width == 2u && sp.height == 2u && sp.depth == 2u);
    mix(sp.offset);
    mix(sp.depth);
}

static void expect_err(struct fixture *f, uint64_t use, int mutate, int want)
{
    uint8_t buf[FIX_MAX];
    zdds_desc d;
    uint32_t n = fixture_build(buf, sizeof buf, f);
    int st;
    assert(n > 0u);
    if (mutate) {
        buf[0] ^= 0xFFu;
    }
    st = zdds_inspect(buf, use == 0u ? n : use, &d);
    assert(st == want);
    assert(d.width == 0u && d.data_len == 0u);
    mix((uint64_t)st);
}

static void check_bad(void)
{
    struct fixture f;
    zdds_desc d;
    zdds_span sp;
    uint8_t buf[FIX_MAX];
    uint32_t n;
    fixture_init(&f);
    f.fourcc = 0x31545844u;
    f.payload = 8;
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(NULL, n, &d) == ZDDS_ERR_ARG);
    assert(zdds_inspect(buf, n, NULL) == ZDDS_ERR_ARG);
    assert(zdds_subresource(buf, n, &d, 0, 0, 0, NULL) == ZDDS_ERR_ARG);
    expect_err(&f, 60u, 0, ZDDS_ERR_TRUNC);
    expect_err(&f, 0u, 1, ZDDS_ERR_MAGIC);
    f.width = 0xFFFFFFFFu;
    f.height = 0xFFFFFFFFu;
    f.fourcc = 0x35545844u;
    f.payload = 0;
    expect_err(&f, 0u, 0, ZDDS_ERR_OVERFLOW);
    fixture_init(&f);
    f.fourcc = 0x31545844u;
    f.width = 0;
    f.payload = 0;
    expect_err(&f, 0u, 0, ZDDS_ERR_DIM);
    f.width = 4;
    f.height = 0;
    expect_err(&f, 0u, 0, ZDDS_ERR_DIM);
    fixture_init(&f);
    f.fourcc = 0x31545844u;
    f.payload = 8;
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(buf, n - 1u, &d) == ZDDS_ERR_PAYLOAD);
    f.caps2 = 0x600u;
    f.caps |= 0x8u;
    expect_err(&f, 0u, 0, ZDDS_ERR_HEADER);
    fixture_init(&f);
    f.fourcc = 0x30315844u;
    f.extended = 1;
    f.dxgi = 71u;
    f.resource = 3u;
    f.payload = 8;
    n = fixture_build(buf, sizeof buf, &f);
    assert(zdds_inspect(buf, 140u, &d) == ZDDS_ERR_TRUNC);
    assert(zdds_inspect(buf, n + 1u, &d) == ZDDS_ERR_PAYLOAD);
    assert(strcmp(zdds_status_name(ZDDS_ERR_PAYLOAD), "payload") == 0);
    assert(strcmp(zdds_status_name(99), "unknown") == 0);
    assert(zdds_inspect(buf, n, &d) == ZDDS_OK);
    assert(zdds_subresource(buf, n, &d, 0, 1, 0, &sp) == ZDDS_ERR_RANGE);
    mix(d.format);
}

int main(void)
{
    check_formats();
    check_offsets();
    check_cube_array();
    check_volume();
    check_bad();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
