/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zqoicodec_internal.h"

#include <string.h>

static int take(const uint8_t *in, size_t end, size_t *p, uint8_t *o)
{
    if (*p >= end)
        return -1;
    *o = in[(*p)++];
    return 0;
}

static void note(zq_px *index, zq_px px)
{
    index[zqoicodec_hash(px.r, px.g, px.b, px.a)] = px;
}

static uint8_t add_d(uint8_t v, int d)
{
    return (uint8_t)((int)v + d);
}

static int op_rgb(const uint8_t *in, size_t end, size_t *p, zq_px *px, zq_px *index)
{
    uint8_t r, g, b;
    if (take(in, end, p, &r))
        return ZQOI_ERR_TRUNC;
    if (take(in, end, p, &g))
        return ZQOI_ERR_TRUNC;
    if (take(in, end, p, &b))
        return ZQOI_ERR_TRUNC;
    px->r = r;
    px->g = g;
    px->b = b;
    note(index, *px);
    return ZQOI_OK;
}

static int op_rgba(const uint8_t *in, size_t end, size_t *p, zq_px *px, zq_px *index)
{
    uint8_t r, g, b, a;
    if (take(in, end, p, &r))
        return ZQOI_ERR_TRUNC;
    if (take(in, end, p, &g))
        return ZQOI_ERR_TRUNC;
    if (take(in, end, p, &b))
        return ZQOI_ERR_TRUNC;
    if (take(in, end, p, &a))
        return ZQOI_ERR_TRUNC;
    px->r = r;
    px->g = g;
    px->b = b;
    px->a = a;
    note(index, *px);
    return ZQOI_OK;
}

static int op_index(zq_px *px, zq_px *index, uint8_t b1)
{
    *px = index[b1 & 63u];
    note(index, *px);
    return ZQOI_OK;
}

static int op_diff(zq_px *px, zq_px *index, uint8_t b1)
{
    int dr = (int)((b1 >> 4) & 3u) - 2;
    int dg = (int)((b1 >> 2) & 3u) - 2;
    int db = (int)(b1 & 3u) - 2;
    px->r = add_d(px->r, dr);
    px->g = add_d(px->g, dg);
    px->b = add_d(px->b, db);
    note(index, *px);
    return ZQOI_OK;
}

static int op_luma(const uint8_t *in, size_t end, size_t *p, zq_px *px, zq_px *index,
                   uint8_t b1)
{
    uint8_t b2;
    int vg, dr, db;
    if (take(in, end, p, &b2))
        return ZQOI_ERR_TRUNC;
    vg = (int)(b1 & 63u) - 32;
    dr = vg - 8 + (int)((b2 >> 4) & 15u);
    db = vg - 8 + (int)(b2 & 15u);
    px->r = add_d(px->r, dr);
    px->g = add_d(px->g, vg);
    px->b = add_d(px->b, db);
    note(index, *px);
    return ZQOI_OK;
}

static int op_run(zq_px *px, zq_px *index, uint8_t b1, size_t left, int *run)
{
    unsigned stored = (unsigned)(b1 & 63u);
    if ((size_t)stored + 1u > left)
        return ZQOI_ERR_COUNT;
    *run = (int)stored;
    note(index, *px);
    return ZQOI_OK;
}

/* 8-bit tags 0xFE and 0xFF are tested before the 2-bit tag. */
static int one_op(const uint8_t *in, size_t end, size_t *p, zq_px *px, zq_px *index,
                  size_t left, int *run)
{
    uint8_t b1;
    unsigned tag;
    if (take(in, end, p, &b1))
        return ZQOI_ERR_TRUNC;
    if (b1 == (uint8_t)ZQOI_OP_RGB)
        return op_rgb(in, end, p, px, index);
    if (b1 == (uint8_t)ZQOI_OP_RGBA)
        return op_rgba(in, end, p, px, index);
    tag = (unsigned)b1 & 0xc0u;
    if (tag == (unsigned)ZQOI_OP_INDEX)
        return op_index(px, index, b1);
    if (tag == (unsigned)ZQOI_OP_DIFF)
        return op_diff(px, index, b1);
    if (tag == (unsigned)ZQOI_OP_LUMA)
        return op_luma(in, end, p, px, index, b1);
    return op_run(px, index, b1, left, run);
}

static void store_px(uint8_t *out, size_t i, int out_ch, uint8_t file_ch, zq_px px)
{
    size_t o;
    if (!out)
        return;
    o = i * (size_t)out_ch;
    out[o] = px.r;
    out[o + 1u] = px.g;
    out[o + 2u] = px.b;
    if (out_ch == 4)
        out[o + 3u] = file_ch == 3u ? 255u : px.a;
}

static int decode_pixels(const uint8_t *in, size_t chunk_end, size_t npx, uint8_t *out,
                         int out_ch)
{
    zq_px index[ZQOI_INDEX_SIZE], px;
    size_t i, p = ZQOI_HEADER_BYTES;
    int run = 0;
    int st;
    memset(index, 0, sizeof index);
    px.r = 0;
    px.g = 0;
    px.b = 0;
    px.a = 255u;
    for (i = 0; i < npx; i++) {
        if (run > 0) {
            run--;
        } else {
            st = one_op(in, chunk_end, &p, &px, index, npx - i, &run);
            if (st)
                return st;
        }
        store_px(out, i, out_ch, in[12], px);
    }
    if (p != chunk_end)
        return ZQOI_ERR_TRAIL;
    return ZQOI_OK;
}

static int preamble(const uint8_t *in, size_t n)
{
    if (n < 4u)
        return ZQOI_ERR_TRUNC;
    if (!zq_magic(in))
        return ZQOI_ERR_MAGIC;
    if (n < (size_t)ZQOI_OVERHEAD)
        return ZQOI_ERR_TRUNC;
    if (!zq_marker(in + n - ZQOI_END_BYTES))
        return ZQOI_ERR_FORMAT;
    return ZQOI_OK;
}

static int ch_ok(uint8_t ch, uint8_t cs)
{
    if (ch != 3u)
        if (ch != 4u)
            return 0;
    if (cs > 1u)
        return 0;
    return 1;
}

static int open_stream(const uint8_t *in, size_t n, zqoicodec_desc *d, size_t *npx,
                       size_t *chunk_end)
{
    int st;
    uint32_t w, h;
    uint8_t ch, cs;
    size_t px;
    if (!in)
        return ZQOI_ERR_ARG;
    st = preamble(in, n);
    if (st)
        return st;
    w = zq_get32(in + 4);
    h = zq_get32(in + 8);
    ch = in[12];
    cs = in[13];
    if (!ch_ok(ch, cs))
        return ZQOI_ERR_RANGE;
    if (w == 0u)
        return ZQOI_ERR_RANGE;
    if (h == 0u)
        return ZQOI_ERR_RANGE;
    px = zqoicodec_pixel_count(w, h);
    if (px == 0u)
        return ZQOI_ERR_OVERFLOW;
    if (zqoicodec_raw_size(w, h, ch) == 0u)
        return ZQOI_ERR_OVERFLOW;
    if (zqoicodec_max_encoded(w, h, ch) == 0u)
        return ZQOI_ERR_OVERFLOW;
    if (d) {
        d->width = w;
        d->height = h;
        d->channels = ch;
        d->colorspace = cs;
    }
    if (npx)
        *npx = px;
    *chunk_end = n - (size_t)ZQOI_END_BYTES;
    return ZQOI_OK;
}

static int out_span(size_t npx, uint8_t file_ch, uint8_t request, size_t *ch_out,
                    size_t *need)
{
    size_t ch = request ? (size_t)request : (size_t)file_ch;
    if (ch != 3u)
        if (ch != 4u)
            return ZQOI_ERR_RANGE;
    if (npx > SIZE_MAX / ch)
        return ZQOI_ERR_OVERFLOW;
    *ch_out = ch;
    *need = npx * ch;
    return ZQOI_OK;
}

int zqoicodec_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                     uint8_t out_channels, zqoicodec_desc *desc, size_t *out_len)
{
    zqoicodec_desc d;
    size_t npx = 0, chunk = 0, ch = 0, need = 0;
    int st;
    if (!out)
        return ZQOI_ERR_ARG;
    if (!out_len)
        return ZQOI_ERR_ARG;
    st = open_stream(in, in_len, &d, &npx, &chunk);
    if (st)
        return st;
    st = out_span(npx, d.channels, out_channels, &ch, &need);
    if (st)
        return st;
    if (need > cap)
        return ZQOI_ERR_SMALL;
    if (zqoicodec_overlap(in, in_len, out, need))
        return ZQOI_ERR_ARG;
    /* Accept the stream before any pixel byte is stored. */
    st = decode_pixels(in, chunk, npx, NULL, 0);
    if (st)
        return st;
    st = decode_pixels(in, chunk, npx, out, (int)ch);
    if (st)
        return st;
    if (desc)
        *desc = d;
    *out_len = need;
    return ZQOI_OK;
}

int zqoicodec_validate(const uint8_t *in, size_t in_len, zqoicodec_desc *desc)
{
    zqoicodec_desc d;
    size_t npx = 0, chunk = 0;
    int st = open_stream(in, in_len, &d, &npx, &chunk);
    if (st)
        return st;
    st = decode_pixels(in, chunk, npx, NULL, 0);
    if (st)
        return st;
    if (desc)
        *desc = d;
    return ZQOI_OK;
}
