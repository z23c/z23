/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpng_internal.h"

#include <string.h>

static const uint8_t k_sig[8] = {137, 80, 78, 71, 13, 10, 26, 10};

static int put_chunk(uint8_t *o, size_t cap, size_t *at, const char *typ,
                     const uint8_t *d, uint32_t n)
{
    size_t type_at;
    uint32_t c;
    if (*at > cap || 12u + (size_t)n > cap - *at) return ZPNG_ERR_SMALL;
    zpngi_put_be32(o + *at, n);
    type_at = *at + 4u;
    memcpy(o + type_at, typ, 4);
    if (n) memcpy(o + type_at + 4u, d, n);
    c = zpng_crc32(o + type_at, 4u + (size_t)n);
    *at = type_at + 4u + (size_t)n;
    zpngi_put_be32(o + *at, c);
    *at += 4u;
    return ZPNG_OK;
}

static int put_ihdr(uint8_t *o, size_t cap, size_t *at,
                    uint32_t w, uint32_t h, uint8_t ch)
{
    uint8_t ih[13];
    zpngi_put_be32(ih, w);
    zpngi_put_be32(ih + 4, h);
    ih[8] = 8;
    ih[9] = (uint8_t)(ch == 4u ? 6 : 2);
    ih[10] = 0;
    ih[11] = 0;
    ih[12] = 0;
    return put_chunk(o, cap, at, "IHDR", ih, 13);
}

static int feed_rows(struct zpng_comp *comp, const uint8_t *pixels,
                     uint32_t h, size_t row, int ch, int filter,
                     uint8_t *prev, uint8_t *filt)
{
    uint32_t y;
    for (y = 0; y < h; y++) {
        const uint8_t *raw = pixels + (size_t)y * row;
        const uint8_t *up = y ? prev : NULL;
        int rc = (filter == ZPNG_FILT_OPT)
                     ? zpngi_pick_filter(raw, up, (int)row, ch, filt)
                     : zpngi_filter_row(raw, up, (int)row, ch, filter, filt);
        if (rc) return rc;
        rc = zpngi_comp_write(comp, filt, row + 1u);
        if (rc) return rc;
        memcpy(prev, raw, row);
    }
    return ZPNG_OK;
}

static int write_idat(uint8_t *out, size_t cap, size_t *at,
                      const uint8_t *pixels, uint32_t w, uint32_t h,
                      uint8_t ch, int filter, int method)
{
    struct zpng_comp comp;
    uint8_t prev[ZPNG_MAX_DIM * 4];
    uint8_t filt[ZPNG_MAX_DIM * 4 + 1];
    size_t row = (size_t)w * (size_t)ch;
    size_t len_at, room, data_n;
    uint32_t c;
    int rc;
    if (*at > cap || cap - *at < 8u) return ZPNG_ERR_SMALL;
    len_at = *at;
    zpngi_put_be32(out + *at, 0);
    memcpy(out + *at + 4, "IDAT", 4);
    *at += 8u;
    room = cap - *at;
    if (room < 16u) return ZPNG_ERR_SMALL;
    rc = zpngi_comp_begin(&comp, method, out + *at, room - 16u);
    if (rc) return rc;
    rc = feed_rows(&comp, pixels, h, row, (int)ch, filter, prev, filt);
    if (rc) return rc;
    rc = zpngi_comp_end(&comp);
    if (rc) return rc;
    data_n = comp.w.n;
    if (data_n > 0xffffffffu) return ZPNG_ERR_OVERFLOW;
    zpngi_put_be32(out + len_at, (uint32_t)data_n);
    c = zpng_crc32(out + len_at + 4, 4u + data_n);
    *at += data_n;
    zpngi_put_be32(out + *at, c);
    *at += 4u;
    return ZPNG_OK;
}

int zpng_encode(const uint8_t *pixels, uint32_t width, uint32_t height,
                uint8_t channels, int filter, int method,
                uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t pix = 0, at = 0;
    int rc;
    if (!pixels || !out || !out_len) return ZPNG_ERR_NULL;
    if (filter < ZPNG_FILT_NONE || filter > ZPNG_FILT_OPT) return ZPNG_ERR_RANGE;
    if (method != ZPNG_STORE && method != ZPNG_FIXED) return ZPNG_ERR_RANGE;
    rc = zpngi_measure(width, height, channels, &pix, NULL);
    if (rc) return rc;
    if (zpngi_overlap(pixels, pix, out, out_cap)) return ZPNG_ERR_ALIAS;
    if (out_cap < 8u) return ZPNG_ERR_SMALL;
    memcpy(out, k_sig, 8);
    at = 8;
    rc = put_ihdr(out, out_cap, &at, width, height, channels);
    if (rc) return rc;
    rc = write_idat(out, out_cap, &at, pixels, width, height, channels, filter, method);
    if (rc) return rc;
    rc = put_chunk(out, out_cap, &at, "IEND", NULL, 0);
    if (rc) return rc;
    *out_len = at;
    return ZPNG_OK;
}

struct zpng_uf {
    uint8_t *pix;
    uint32_t h, y;
    int row, bpp, filled, have;
    uint8_t cur[ZPNG_MAX_DIM * 4 + 1];
    uint8_t prev[ZPNG_MAX_DIM * 4];
};

static int uf_emit(void *ctx, uint8_t b)
{
    struct zpng_uf *u = ctx;
    uint8_t *raw;
    int rc;
    if (u->y >= u->h) return ZPNG_ERR_FORMAT;
    u->cur[u->filled++] = b;
    if (u->filled != u->row + 1) return 0;
    raw = u->pix + (size_t)u->y * (size_t)u->row;
    rc = zpngi_unfilter_row(u->cur, u->have ? u->prev : NULL, u->row, u->bpp, raw);
    if (rc) return rc;
    memcpy(u->prev, raw, (size_t)u->row);
    u->have = 1;
    u->filled = 0;
    u->y++;
    return 0;
}

int zpng_decode(const uint8_t *in, size_t in_len,
                uint8_t *pixels, size_t pix_cap, struct zpng_info *info)
{
    struct zpng_doc doc;
    struct zpng_bits bits;
    struct zpng_sink sink;
    struct zpng_uf uf;
    size_t pix = 0, raw = 0;
    int rc;
    if (!in || !pixels) return ZPNG_ERR_NULL;
    if (in_len && pix_cap && zpngi_overlap(in, in_len, pixels, pix_cap))
        return ZPNG_ERR_ALIAS;
    rc = zpngi_parse(in, in_len, &doc);
    if (rc) return rc;
    rc = zpngi_measure(doc.w, doc.h, doc.ch, &pix, &raw);
    if (rc) return rc;
    if (pix_cap < pix) return ZPNG_ERR_SMALL;
    if (zpngi_overlap(in, in_len, pixels, pix)) return ZPNG_ERR_ALIAS;
    memset(&sink, 0, sizeof sink);
    memset(&uf, 0, sizeof uf);
    uf.pix = pixels;
    uf.h = doc.h;
    uf.row = (int)((size_t)doc.w * doc.ch);
    uf.bpp = (int)doc.ch;
    sink.cap = raw;
    sink.s1 = 1;
    sink.ovf = ZPNG_ERR_FORMAT;
    sink.emit = uf_emit;
    sink.ectx = &uf;
    zpngi_bits_init(&bits, zpngi_idat_next, &doc.idat);
    rc = zpngi_inflate_stream(&bits, &sink);
    if (rc) return rc;
    if (uf.y != doc.h || uf.filled != 0) return ZPNG_ERR_TRUNC;
    if (info) {
        info->width = doc.w;
        info->height = doc.h;
        info->channels = doc.ch;
    }
    return ZPNG_OK;
}
