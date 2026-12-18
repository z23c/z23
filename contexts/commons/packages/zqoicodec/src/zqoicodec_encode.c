/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zqoicodec_internal.h"

#include <string.h>

static int putn(uint8_t *o, size_t cap, size_t *p, const uint8_t *s, size_t n)
{
    if (*p > cap)
        return -1;
    if (n > cap - *p)
        return -1;
    if (n)
        memcpy(o + *p, s, n);
    *p += n;
    return 0;
}

static int desc_ok(const zqoicodec_desc *d)
{
    if (d->channels != 3u)
        if (d->channels != 4u)
            return 0;
    if (d->colorspace > 1u)
        return 0;
    if (d->width == 0u)
        return 0;
    if (d->height == 0u)
        return 0;
    return 1;
}

static int measure(const zqoicodec_desc *d, size_t *npx, size_t *raw, size_t *worst)
{
    size_t px = zqoicodec_pixel_count(d->width, d->height);
    size_t bytes, maxb;
    if (px == 0u)
        return ZQOI_ERR_OVERFLOW;
    bytes = zqoicodec_raw_size(d->width, d->height, d->channels);
    if (bytes == 0u)
        return ZQOI_ERR_OVERFLOW;
    maxb = zqoicodec_max_encoded(d->width, d->height, d->channels);
    if (maxb == 0u)
        return ZQOI_ERR_OVERFLOW;
    *npx = px;
    *raw = bytes;
    *worst = maxb;
    return ZQOI_OK;
}

static int diff_ok(int vr, int vg, int vb)
{
    if (vr < -2)
        return 0;
    if (vr > 1)
        return 0;
    if (vg < -2)
        return 0;
    if (vg > 1)
        return 0;
    if (vb < -2)
        return 0;
    if (vb > 1)
        return 0;
    return 1;
}

static int luma_ok(int vr, int vg, int vb, int *drg, int *dbg)
{
    int gr = vr - vg;
    int gb = vb - vg;
    if (gr < -8)
        return 0;
    if (gr > 7)
        return 0;
    if (gb < -8)
        return 0;
    if (gb > 7)
        return 0;
    if (vg < -32)
        return 0;
    if (vg > 31)
        return 0;
    *drg = gr;
    *dbg = gb;
    return 1;
}

static int emit_diff(uint8_t *o, size_t cap, size_t *p, int vr, int vg, int vb)
{
    uint8_t b = (uint8_t)(ZQOI_OP_DIFF | ((unsigned)(vr + 2) << 4) |
                          ((unsigned)(vg + 2) << 2) | (unsigned)(vb + 2));
    if (zq_put(o, cap, p, b))
        return ZQOI_ERR_SMALL;
    return ZQOI_OK;
}

static int emit_luma(uint8_t *o, size_t cap, size_t *p, int vg, int drg, int dbg)
{
    uint8_t raw[2];
    raw[0] = (uint8_t)(ZQOI_OP_LUMA | (unsigned)(vg + 32));
    raw[1] = (uint8_t)(((unsigned)(drg + 8) << 4) | (unsigned)(dbg + 8));
    if (putn(o, cap, p, raw, 2))
        return ZQOI_ERR_SMALL;
    return ZQOI_OK;
}

static int emit_rgb(uint8_t *o, size_t cap, size_t *p, zq_px px)
{
    uint8_t raw[4];
    raw[0] = (uint8_t)ZQOI_OP_RGB;
    raw[1] = px.r;
    raw[2] = px.g;
    raw[3] = px.b;
    if (putn(o, cap, p, raw, 4))
        return ZQOI_ERR_SMALL;
    return ZQOI_OK;
}

static int emit_rgba(uint8_t *o, size_t cap, size_t *p, zq_px px)
{
    uint8_t raw[5];
    raw[0] = (uint8_t)ZQOI_OP_RGBA;
    raw[1] = px.r;
    raw[2] = px.g;
    raw[3] = px.b;
    raw[4] = px.a;
    if (putn(o, cap, p, raw, 5))
        return ZQOI_ERR_SMALL;
    return ZQOI_OK;
}

static int emit_color(uint8_t *o, size_t cap, size_t *p, zq_px px, zq_px prev)
{
    int vr, vg, vb, drg, dbg;
    if (px.a != prev.a)
        return emit_rgba(o, cap, p, px);
    vr = zq_wrap(px.r, prev.r);
    vg = zq_wrap(px.g, prev.g);
    vb = zq_wrap(px.b, prev.b);
    if (diff_ok(vr, vg, vb))
        return emit_diff(o, cap, p, vr, vg, vb);
    if (luma_ok(vr, vg, vb, &drg, &dbg))
        return emit_luma(o, cap, p, vg, drg, dbg);
    return emit_rgb(o, cap, p, px);
}

static int emit_new(uint8_t *o, size_t cap, size_t *p, zq_px *index, zq_px px,
                    zq_px prev)
{
    unsigned slot = zqoicodec_hash(px.r, px.g, px.b, px.a);
    if (zq_eq(index[slot], px)) {
        if (zq_put(o, cap, p, (uint8_t)(ZQOI_OP_INDEX | slot)))
            return ZQOI_ERR_SMALL;
        return ZQOI_OK;
    }
    index[slot] = px;
    return emit_color(o, cap, p, px, prev);
}

static int flush_run(uint8_t *o, size_t cap, size_t *p, int *run, int force)
{
    if (*run <= 0)
        return ZQOI_OK;
    if (!force)
        if (*run < ZQOI_RUN_MAX)
            return ZQOI_OK;
    if (zq_put(o, cap, p, (uint8_t)(ZQOI_OP_RUN | (unsigned)(*run - 1))))
        return ZQOI_ERR_SMALL;
    *run = 0;
    return ZQOI_OK;
}

static void load_px(const uint8_t *pix, size_t i, int ch, zq_px *px)
{
    size_t o = i * (size_t)ch;
    px->r = pix[o];
    px->g = pix[o + 1u];
    px->b = pix[o + 2u];
    px->a = 255u;
    if (ch == 4)
        px->a = pix[o + 3u];
}

static int encode_pixels(uint8_t *out, size_t cap, size_t *p, const uint8_t *pix,
                         size_t npx, int ch)
{
    zq_px index[ZQOI_INDEX_SIZE], prev, px;
    size_t i;
    int run = 0;
    int st;
    memset(index, 0, sizeof index);
    prev.r = 0;
    prev.g = 0;
    prev.b = 0;
    prev.a = 255u;
    for (i = 0; i < npx; i++) {
        load_px(pix, i, ch, &px);
        if (zq_eq(px, prev)) {
            run++;
            st = flush_run(out, cap, p, &run, i + 1u == npx);
            if (st)
                return st;
        } else {
            st = flush_run(out, cap, p, &run, 1);
            if (st)
                return st;
            st = emit_new(out, cap, p, index, px, prev);
            if (st)
                return st;
        }
        prev = px;
    }
    return ZQOI_OK;
}

static int write_header(uint8_t *o, size_t cap, size_t *p, const zqoicodec_desc *d)
{
    uint8_t raw[ZQOI_HEADER_BYTES];
    raw[0] = (uint8_t)'q';
    raw[1] = (uint8_t)'o';
    raw[2] = (uint8_t)'i';
    raw[3] = (uint8_t)'f';
    zq_be32(raw + 4, d->width);
    zq_be32(raw + 8, d->height);
    raw[12] = d->channels;
    raw[13] = d->colorspace;
    if (putn(o, cap, p, raw, ZQOI_HEADER_BYTES))
        return ZQOI_ERR_SMALL;
    return ZQOI_OK;
}

static int write_end(uint8_t *o, size_t cap, size_t *p)
{
    uint8_t raw[ZQOI_END_BYTES] = {0, 0, 0, 0, 0, 0, 0, 1};
    if (putn(o, cap, p, raw, ZQOI_END_BYTES))
        return ZQOI_ERR_SMALL;
    return ZQOI_OK;
}

int zqoicodec_encode(const uint8_t *pixels, const zqoicodec_desc *desc,
                     uint8_t *out, size_t cap, size_t *out_len)
{
    size_t npx, raw, worst, span, p = 0;
    int st;
    if (!pixels)
        return ZQOI_ERR_ARG;
    if (!desc)
        return ZQOI_ERR_ARG;
    if (!out)
        return ZQOI_ERR_ARG;
    if (!out_len)
        return ZQOI_ERR_ARG;
    if (!desc_ok(desc))
        return ZQOI_ERR_RANGE;
    st = measure(desc, &npx, &raw, &worst);
    if (st)
        return st;
    span = cap;
    if (worst < span)
        span = worst;
    if (zqoicodec_overlap(pixels, raw, out, span))
        return ZQOI_ERR_ARG;
    st = write_header(out, cap, &p, desc);
    if (st)
        return st;
    st = encode_pixels(out, cap, &p, pixels, npx, (int)desc->channels);
    if (st)
        return st;
    st = write_end(out, cap, &p);
    if (st)
        return st;
    *out_len = p;
    return ZQOI_OK;
}
