/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdds/zdds.h"
#include <string.h>
enum {
    ZDDS_CC_DX10 = 0x30315844u, ZDDS_NEED_FLAGS = 0x1007u, ZDDS_PF_FOURCC = 0x4u,
    ZDDS_CAP_TEXTURE = 0x1000u, ZDDS_CAP_MIPMAP = 0x400000u, ZDDS_CAP_COMPLEX = 0x8u,
    ZDDS_F_MIPCOUNT = 0x20000u, ZDDS_C2_CUBE = 0x200u, ZDDS_C2_FACES = 0xFC00u,
    ZDDS_C2_CUBE_ALL = 0xFE00u, ZDDS_C2_VOLUME = 0x200000u, ZDDS_DX_CUBE = 0x4u,
    ZDDS_DIM_2D = 3u, ZDDS_DIM_3D = 4u
};
struct zdds_raw {
    uint32_t flags, height, width, depth, mips;
    uint32_t pf_flags, fourcc, caps, caps2;
    uint32_t dxgi, resource, misc, array_n, misc2;
    int has_dx10;
};
struct zdds_codec { uint32_t format, unit, block; };
struct zdds_row { uint32_t key, format, unit, block; };
static const struct zdds_row k_legacy[] = {
    { 0x31545844u, ZDDS_FMT_BC1, 8u, 1u }, { 0x33545844u, ZDDS_FMT_BC2, 16u, 1u },
    { 0x35545844u, ZDDS_FMT_BC3, 16u, 1u }, { 0x31495441u, ZDDS_FMT_BC4, 8u, 1u },
    { 0x32495441u, ZDDS_FMT_BC5, 16u, 1u }
};
static const struct zdds_row k_dxgi[] = {
    { 71u, ZDDS_FMT_BC1, 8u, 1u }, { 72u, ZDDS_FMT_BC1_SRGB, 8u, 1u },
    { 74u, ZDDS_FMT_BC2, 16u, 1u }, { 75u, ZDDS_FMT_BC2_SRGB, 16u, 1u },
    { 77u, ZDDS_FMT_BC3, 16u, 1u }, { 78u, ZDDS_FMT_BC3_SRGB, 16u, 1u },
    { 80u, ZDDS_FMT_BC4, 8u, 1u }, { 81u, ZDDS_FMT_BC4_SNORM, 8u, 1u },
    { 83u, ZDDS_FMT_BC5, 16u, 1u }, { 84u, ZDDS_FMT_BC5_SNORM, 16u, 1u },
    { 95u, ZDDS_FMT_BC6H_UF16, 16u, 1u }, { 96u, ZDDS_FMT_BC6H_SF16, 16u, 1u },
    { 98u, ZDDS_FMT_BC7, 16u, 1u }, { 99u, ZDDS_FMT_BC7_SRGB, 16u, 1u },
    { 28u, ZDDS_FMT_R8G8B8A8_UNORM, 4u, 0u }, { 29u, ZDDS_FMT_R8G8B8A8_SRGB, 4u, 0u },
    { 10u, ZDDS_FMT_R16G16B16A16_FLOAT, 8u, 0u },
    { 2u, ZDDS_FMT_R32G32B32A32_FLOAT, 16u, 0u }
};
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}
static int mul_u64(uint64_t a, uint64_t b, uint64_t *o)
{
    if (a != 0u && b > UINT64_MAX / a) return 0;
    *o = a * b;
    return 1;
}
static int add_u64(uint64_t a, uint64_t b, uint64_t *o)
{
    if (a > UINT64_MAX - b) return 0;
    *o = a + b;
    return 1;
}
static uint32_t dim_at(uint32_t base, uint32_t mip)
{
    uint32_t d;
    if (mip >= 31u) return 1u;
    d = base >> mip;
    return d == 0u ? 1u : d;
}
static int match_rows(const struct zdds_row *rows, uint32_t n, uint32_t key,
                      struct zdds_codec *c)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (rows[i].key == key) {
            c->format = rows[i].format;
            c->unit = rows[i].unit;
            c->block = rows[i].block;
            return ZDDS_OK;
        }
    }
    return ZDDS_ERR_FORMAT;
}
static int decode_format(const struct zdds_raw *r, struct zdds_codec *c)
{
    const struct zdds_row *rows = r->has_dx10 ? k_dxgi : k_legacy;
    uint32_t n = r->has_dx10 ? (uint32_t)(sizeof k_dxgi / sizeof k_dxgi[0])
                             : (uint32_t)(sizeof k_legacy / sizeof k_legacy[0]);
    return match_rows(rows, n, r->has_dx10 ? r->dxgi : r->fourcc, c);
}
static int load_header(const uint8_t *s, uint64_t n, struct zdds_raw *r)
{
    if (n < 4u) return ZDDS_ERR_TRUNC;
    if (rd32(s) != 0x20534444u) return ZDDS_ERR_MAGIC;
    if (n < ZDDS_PREAMBLE_BYTES) return ZDDS_ERR_TRUNC;
    if (rd32(s + 4) != ZDDS_HEADER_BYTES || rd32(s + 76) != 32u) return ZDDS_ERR_HEADER;
    r->flags = rd32(s + 8);
    r->height = rd32(s + 12);
    r->width = rd32(s + 16);
    r->depth = rd32(s + 24);
    r->mips = rd32(s + 28);
    r->pf_flags = rd32(s + 80);
    r->fourcc = rd32(s + 84);
    r->caps = rd32(s + 108);
    r->caps2 = rd32(s + 112);
    return ZDDS_OK;
}
static int flags_ok(const struct zdds_raw *r)
{
    if ((r->flags & ZDDS_NEED_FLAGS) != ZDDS_NEED_FLAGS) return ZDDS_ERR_HEADER;
    if ((r->pf_flags & ZDDS_PF_FOURCC) == 0u) return ZDDS_ERR_FORMAT;
    if ((r->caps & ZDDS_CAP_TEXTURE) == 0u) return ZDDS_ERR_HEADER;
    return ZDDS_OK;
}
static int read_dx10(const uint8_t *s, uint64_t n, struct zdds_raw *r)
{
    r->has_dx10 = 0;
    if (r->fourcc != ZDDS_CC_DX10) return ZDDS_OK;
    if (n < ZDDS_DX10_PREAMBLE_BYTES) return ZDDS_ERR_TRUNC;
    r->dxgi = rd32(s + 128);
    r->resource = rd32(s + 132);
    r->misc = rd32(s + 136);
    r->array_n = rd32(s + 140);
    r->misc2 = rd32(s + 144);
    if (r->misc2 > 7u || (r->misc & ~ZDDS_DX_CUBE) != 0u) return ZDDS_ERR_HEADER;
    r->has_dx10 = 1;
    return ZDDS_OK;
}
static int cube_faces(const struct zdds_raw *r, uint32_t *faces)
{
    uint32_t caps2 = r->caps2;
    int legacy = (caps2 & ZDDS_C2_CUBE) != 0u;
    int dx = r->has_dx10 && (r->misc & ZDDS_DX_CUBE) != 0u;
    if ((caps2 & ZDDS_C2_VOLUME) != 0u && (legacy || dx)) return ZDDS_ERR_HEADER;
    if ((caps2 & ZDDS_C2_FACES) != 0u && !legacy) return ZDDS_ERR_HEADER;
    if (legacy && (caps2 & ZDDS_C2_CUBE_ALL) != ZDDS_C2_CUBE_ALL) return ZDDS_ERR_HEADER;
    *faces = (legacy || dx) ? 6u : 1u;
    return ZDDS_OK;
}
static int reject_dim(const struct zdds_raw *r)
{
    if (!r->has_dx10) return ZDDS_OK;
    if (r->resource == ZDDS_DIM_2D || r->resource == ZDDS_DIM_3D) return ZDDS_OK;
    return ZDDS_ERR_HEADER;
}
static int apply_volume(struct zdds_raw *r, zdds_desc *d)
{
    if (d->faces != 1u) return ZDDS_ERR_HEADER;
    if (r->depth == 0u) return ZDDS_ERR_DIM;
    if (r->has_dx10 && r->array_n != 1u) return ZDDS_ERR_DIM;
    d->layers = 1u;
    return ZDDS_OK;
}
static int apply_flat(struct zdds_raw *r, zdds_desc *d)
{
    if (r->depth > 1u) return ZDDS_ERR_DIM;
    r->depth = 1u;
    if (!r->has_dx10) {
        d->layers = 1u;
        return ZDDS_OK;
    }
    if (r->array_n == 0u) return ZDDS_ERR_DIM;
    d->layers = r->array_n;
    return ZDDS_OK;
}
static int apply_depth(struct zdds_raw *r, zdds_desc *d)
{
    int volume = (r->caps2 & ZDDS_C2_VOLUME) != 0u;
    int dim3 = r->has_dx10 && r->resource == ZDDS_DIM_3D;
    int st = reject_dim(r);
    if (st != ZDDS_OK) return st;
    if (dim3 || volume) return apply_volume(r, d);
    return apply_flat(r, d);
}
static uint32_t max_mips(uint32_t w, uint32_t h, uint32_t depth)
{
    uint32_t m = w;
    uint32_t n = 1u;
    if (h > m) m = h;
    if (depth > m) m = depth;
    while (m > 1u) {
        m >>= 1u;
        n++;
    }
    return n;
}
static int set_mips(const struct zdds_raw *r, zdds_desc *d)
{
    uint32_t cap = max_mips(d->width, d->height, d->depth);
    int flagged = (r->flags & ZDDS_F_MIPCOUNT) != 0u;
    int bulky;
    if (r->width == 0u || r->height == 0u) return ZDDS_ERR_DIM;
    if (flagged) {
        if (r->mips == 0u || r->mips > cap) return ZDDS_ERR_DIM;
        d->mips = r->mips;
    } else {
        d->mips = 1u;
    }
    bulky = d->faces > 1u || d->mips > 1u || d->depth > 1u;
    if (d->mips > 1u && (r->caps & ZDDS_CAP_MIPMAP) == 0u) return ZDDS_ERR_HEADER;
    if (bulky && (r->caps & ZDDS_CAP_COMPLEX) == 0u) return ZDDS_ERR_HEADER;
    return ZDDS_OK;
}
static int level_bytes(uint32_t w, uint32_t h, uint32_t depth, uint32_t unit,
                       uint32_t block, uint64_t *out)
{
    uint64_t bw = block ? ((uint64_t)w + 3u) / 4u : (uint64_t)w;
    uint64_t bh = block ? ((uint64_t)h + 3u) / 4u : (uint64_t)h;
    uint64_t plane, vol;
    if (!mul_u64(bw, bh, &plane) || !mul_u64(plane, unit, &plane)) return ZDDS_ERR_OVERFLOW;
    if (!mul_u64(plane, depth, &vol)) return ZDDS_ERR_OVERFLOW;
    *out = vol;
    return ZDDS_OK;
}
static int one_mip(const zdds_desc *d, uint32_t mip, uint64_t *bytes)
{
    return level_bytes(dim_at(d->width, mip), dim_at(d->height, mip),
                       dim_at(d->depth, mip), d->unit, d->block, bytes);
}
static int chain_bytes(const zdds_desc *d, uint64_t *out)
{
    uint64_t total = 0;
    uint32_t mip;
    if (d->mips == 0u || d->mips > 32u) return ZDDS_ERR_RANGE;
    for (mip = 0; mip < d->mips; mip++) {
        uint64_t part = 0;
        int st = one_mip(d, mip, &part);
        if (st != ZDDS_OK) return st;
        if (!add_u64(total, part, &total)) return ZDDS_ERR_OVERFLOW;
    }
    *out = total;
    return ZDDS_OK;
}
static int bind_payload(const zdds_desc *d, uint64_t n, uint64_t *len)
{
    uint64_t chain = 0, surfaces = 0, total = 0;
    int st = chain_bytes(d, &chain);
    if (st != ZDDS_OK) return st;
    if (!mul_u64(d->layers, d->faces, &surfaces)) return ZDDS_ERR_OVERFLOW;
    if (!mul_u64(surfaces, chain, &total)) return ZDDS_ERR_OVERFLOW;
    if (n < d->data_off || n - d->data_off != total) {
        return n < d->data_off ? ZDDS_ERR_TRUNC : ZDDS_ERR_PAYLOAD;
    }
    *len = total;
    return ZDDS_OK;
}
static int finish(struct zdds_raw *r, const struct zdds_codec *c, uint64_t n,
                  zdds_desc *d)
{
    int st = cube_faces(r, &d->faces);
    if (st != ZDDS_OK) return st;
    st = apply_depth(r, d);
    if (st != ZDDS_OK) return st;
    d->width = r->width;
    d->height = r->height;
    d->depth = r->depth;
    d->format = c->format;
    d->unit = c->unit;
    d->block = c->block;
    d->dxgi = r->has_dx10 ? r->dxgi : 0u;
    d->dx10 = r->has_dx10 ? 1u : 0u;
    d->data_off = r->has_dx10 ? (uint64_t)ZDDS_DX10_PREAMBLE_BYTES
                              : (uint64_t)ZDDS_PREAMBLE_BYTES;
    st = set_mips(r, d);
    if (st != ZDDS_OK) return st;
    return bind_payload(d, n, &d->data_len);
}
int zdds_inspect(const uint8_t *src, uint64_t n, zdds_desc *out)
{
    struct zdds_raw raw;
    struct zdds_codec codec;
    zdds_desc desc;
    int st;
    if (!out) return ZDDS_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!src) return ZDDS_ERR_ARG;
    memset(&raw, 0, sizeof raw);
    st = load_header(src, n, &raw);
    if (st != ZDDS_OK) return st;
    st = flags_ok(&raw);
    if (st != ZDDS_OK) return st;
    st = read_dx10(src, n, &raw);
    if (st != ZDDS_OK) return st;
    st = decode_format(&raw, &codec);
    if (st != ZDDS_OK) return st;
    memset(&desc, 0, sizeof desc);
    st = finish(&raw, &codec, n, &desc);
    if (st != ZDDS_OK) return st;
    *out = desc;
    return ZDDS_OK;
}
int zdds_mip_bytes(const zdds_desc *desc, uint32_t mip, uint64_t *bytes)
{
    if (!desc || !bytes) return ZDDS_ERR_ARG;
    *bytes = 0;
    if (mip >= desc->mips || desc->unit == 0u) return ZDDS_ERR_RANGE;
    if (desc->width == 0u || desc->height == 0u || desc->depth == 0u) return ZDDS_ERR_ARG;
    return one_mip(desc, mip, bytes);
}
static int mip_prefix(const zdds_desc *d, uint32_t mip, uint64_t *before, uint64_t *sz)
{
    uint32_t i;
    uint64_t acc = 0;
    int st;
    if (d->mips == 0u || d->mips > 32u || mip >= d->mips) return ZDDS_ERR_RANGE;
    for (i = 0; i < mip; i++) {
        uint64_t part = 0;
        st = one_mip(d, i, &part);
        if (st != ZDDS_OK) return st;
        if (!add_u64(acc, part, &acc)) return ZDDS_ERR_OVERFLOW;
    }
    st = one_mip(d, mip, sz);
    if (st != ZDDS_OK) return st;
    *before = acc;
    return ZDDS_OK;
}
static int surface_off(const zdds_desc *d, uint32_t layer, uint32_t face,
                       uint64_t before, uint64_t *off)
{
    uint64_t chain = 0, slot = 0, base = 0;
    int st = chain_bytes(d, &chain);
    if (st != ZDDS_OK) return st;
    if (!mul_u64(layer, d->faces, &slot) || !add_u64(slot, face, &slot)) return ZDDS_ERR_OVERFLOW;
    if (!mul_u64(slot, chain, &base) || !add_u64(base, before, off)) return ZDDS_ERR_OVERFLOW;
    return ZDDS_OK;
}
static int bind_span(const uint8_t *src, uint64_t n, const zdds_desc *d,
                     uint64_t rel, uint64_t sz, uint32_t mip, zdds_span *out)
{
    uint64_t end = 0, abs = 0, abs_end = 0;
    if (!add_u64(rel, sz, &end) || end > d->data_len) {
        return end > d->data_len ? ZDDS_ERR_PAYLOAD : ZDDS_ERR_OVERFLOW;
    }
    if (!add_u64(d->data_off, rel, &abs) || !add_u64(abs, sz, &abs_end)) return ZDDS_ERR_OVERFLOW;
    if (abs_end > n) return ZDDS_ERR_PAYLOAD;
    out->ptr = src + (size_t)abs;
    out->offset = abs;
    out->length = sz;
    out->width = dim_at(d->width, mip);
    out->height = dim_at(d->height, mip);
    out->depth = dim_at(d->depth, mip);
    return ZDDS_OK;
}
int zdds_subresource(const uint8_t *src, uint64_t n, const zdds_desc *desc,
                     uint32_t layer, uint32_t face, uint32_t mip, zdds_span *out)
{
    uint64_t before = 0, sz = 0, rel = 0;
    int st;
    if (!out) return ZDDS_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!src || !desc) return ZDDS_ERR_ARG;
    if (layer >= desc->layers || face >= desc->faces || mip >= desc->mips) return ZDDS_ERR_RANGE;
    st = mip_prefix(desc, mip, &before, &sz);
    if (st != ZDDS_OK) return st;
    st = surface_off(desc, layer, face, before, &rel);
    if (st != ZDDS_OK) return st;
    return bind_span(src, n, desc, rel, sz, mip, out);
}
const char *zdds_status_name(int status)
{
    static const char *const names[] = {
        "ok", "arg", "magic", "truncated", "header", "format",
        "dimension", "overflow", "range", "payload"
    };
    if (status < 0 || status >= (int)(sizeof names / sizeof names[0])) return "unknown";
    return names[status];
}
