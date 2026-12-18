/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * TGA: 18-byte header, id field skipped, type 2 raw and type 10 RLE,
 * 24-bit BGR and 32-bit BGRA. Descriptor bit 5 selects a top origin.
 * An RLE packet past the pixel count, or a short packet, is rejected.
 */
#include "zbmptga_util.h"

#include <string.h>

struct tga_geom {
    uint32_t w, h, ch, depth;
    size_t off;
    int top, rle;
};

static int pix_diff(const uint8_t *a, const uint8_t *b, uint32_t ch)
{
    uint32_t i;
    for (i = 0; i < ch; i++)
        if (a[i] != b[i]) return 1;
    return 0;
}

static uint32_t tga_run(const uint8_t *pix, uint32_t i, uint32_t n,
                        uint32_t w, uint32_t h, int top, uint32_t ch)
{
    uint8_t a[4] = {0, 0, 0, 0};
    uint8_t b[4] = {0, 0, 0, 0};
    uint32_t k = 1u;
    zbt_pack(pix + zbt_index(i, w, h, top) * ch, ch, a);
    while (k < 128u && k < n - i) {
        zbt_pack(pix + zbt_index(i + k, w, h, top) * ch, ch, b);
        if (pix_diff(a, b, ch)) break;
        k++;
    }
    return k;
}

static uint32_t tga_lit(const uint8_t *pix, uint32_t i, uint32_t n,
                        uint32_t w, uint32_t h, int top, uint32_t ch)
{
    uint32_t k = 1u;
    while (k < 128u && k < n - i &&
           tga_run(pix, i + k, n, w, h, top, ch) < 2u)
        k++;
    return k;
}

static int emit_rep(uint8_t *out, size_t cap, size_t *at, const uint8_t *pix,
                    size_t pix_n, uint32_t i, uint32_t cnt, uint32_t w,
                    uint32_t h, int top, uint32_t ch)
{
    uint8_t bgr[4] = {0, 0, 0, 0};
    uint8_t head = (uint8_t)(0x80u | (cnt - 1u));
    int rc = zbt_put(out, cap, at, pix, pix_n, &head, 1u);
    if (rc) return rc;
    zbt_pack(pix + zbt_index(i, w, h, top) * ch, ch, bgr);
    return zbt_put(out, cap, at, pix, pix_n, bgr, ch);
}

static int emit_lit(uint8_t *out, size_t cap, size_t *at, const uint8_t *pix,
                    size_t pix_n, uint32_t i, uint32_t cnt, uint32_t w,
                    uint32_t h, int top, uint32_t ch)
{
    uint8_t head = (uint8_t)(cnt - 1u);
    uint32_t k;
    int rc = zbt_put(out, cap, at, pix, pix_n, &head, 1u);
    if (rc) return rc;
    for (k = 0; k < cnt; k++) {
        uint8_t bgr[4] = {0, 0, 0, 0};
        zbt_pack(pix + zbt_index(i + k, w, h, top) * ch, ch, bgr);
        rc = zbt_put(out, cap, at, pix, pix_n, bgr, ch);
        if (rc) return rc;
    }
    return ZBMPTGA_OK;
}

static int emit_stream(uint8_t *out, size_t cap, size_t *at, const uint8_t *pix,
                       size_t pix_n, uint32_t n, uint32_t w, uint32_t h,
                       int top, uint32_t ch)
{
    uint32_t i = 0;
    while (i < n) {
        uint32_t run = tga_run(pix, i, n, w, h, top, ch);
        uint32_t used;
        int rc;
        if (run >= 2u) {
            used = run;
            rc = emit_rep(out, cap, at, pix, pix_n, i, used, w, h, top, ch);
        } else {
            used = tga_lit(pix, i, n, w, h, top, ch);
            rc = emit_lit(out, cap, at, pix, pix_n, i, used, w, h, top, ch);
        }
        if (rc) return rc;
        if (used == 0u || used > n - i) return ZBMPTGA_ERR_FORMAT;
        i += used;
    }
    return ZBMPTGA_OK;
}

static void tga_hdr(uint8_t *o, uint32_t w, uint32_t h, uint32_t ch,
                    int type, int top)
{
    memset(o, 0, 18);
    o[2] = (uint8_t)type;
    zbt_w16(o + 12, (uint16_t)w);
    zbt_w16(o + 14, (uint16_t)h);
    o[16] = (uint8_t)(ch == 4u ? 32u : 24u);
    o[17] = (uint8_t)((ch == 4u ? 8u : 0u) | (top ? 0x20u : 0u));
}

static int tga_mode(int rle, int *type)
{
    if (rle == 0) {
        *type = 2;
        return ZBMPTGA_OK;
    }
    if (rle == 1) {
        *type = 10;
        return ZBMPTGA_OK;
    }
    return ZBMPTGA_ERR_RANGE;
}

static int tga_dims(uint32_t w, uint32_t h)
{
    if (w == 0u || h == 0u) return ZBMPTGA_ERR_RANGE;
    if (w > 65535u || h > 65535u) return ZBMPTGA_ERR_RANGE;
    return ZBMPTGA_OK;
}

static int emit_raw(uint8_t *out, size_t cap, size_t *at, const uint8_t *pix,
                    size_t pix_n, uint32_t n, uint32_t w, uint32_t h,
                    int top, uint32_t ch)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint8_t bgr[4] = {0, 0, 0, 0};
        int rc;
        zbt_pack(pix + zbt_index(i, w, h, top) * ch, ch, bgr);
        rc = zbt_put(out, cap, at, pix, pix_n, bgr, ch);
        if (rc) return rc;
    }
    return ZBMPTGA_OK;
}

int zbmptga_tga_encode(const uint8_t *pix, uint32_t w, uint32_t h,
                       int depth, int rle, int orient,
                       uint8_t *out, size_t cap, size_t *out_len)
{
    uint32_t ch = 0, bytes = 0, npx = 0;
    int top = 0, type = 0, rc;
    size_t at = 18u;
    if (!pix || !out || !out_len) return ZBMPTGA_ERR_NULL;
    rc = tga_dims(w, h);
    if (rc) return rc;
    rc = zbt_depth(depth, &ch);
    if (rc) return rc;
    rc = zbt_orient(orient, &top);
    if (rc) return rc;
    rc = tga_mode(rle, &type);
    if (rc) return rc;
    rc = zbt_pix_bytes(w, h, ch, &bytes);
    if (rc) return rc;
    if (cap < 18u) return ZBMPTGA_ERR_SMALL;
    if (zbt_overlap(pix, bytes, out, 18u)) return ZBMPTGA_ERR_ALIAS;
    npx = bytes / ch;
    tga_hdr(out, w, h, ch, type, top);
    rc = rle ? emit_stream(out, cap, &at, pix, bytes, npx, w, h, top, ch)
             : emit_raw(out, cap, &at, pix, bytes, npx, w, h, top, ch);
    if (rc) return rc;
    *out_len = at;
    return ZBMPTGA_OK;
}

static int tga_desc(uint8_t d, uint32_t ch, int *top)
{
    uint32_t alpha = d & 0x0fu;
    if ((d & 0xd0u) != 0u) return ZBMPTGA_ERR_FORMAT;
    if (ch == 4u && alpha != 8u) return ZBMPTGA_ERR_FORMAT;
    if (ch == 3u && alpha != 0u) return ZBMPTGA_ERR_FORMAT;
    *top = (d & 0x20u) != 0u;
    return ZBMPTGA_OK;
}

static int tga_cmap(const uint8_t *in)
{
    if (in[1] != 0u) return ZBMPTGA_ERR_FORMAT;
    if (zbt_le16(in + 3) != 0u || zbt_le16(in + 5) != 0u || in[7] != 0u)
        return ZBMPTGA_ERR_FORMAT;
    return ZBMPTGA_OK;
}

static int tga_type(uint8_t t, int *rle)
{
    if (t == 2u) {
        *rle = 0;
        return ZBMPTGA_OK;
    }
    if (t == 10u) {
        *rle = 1;
        return ZBMPTGA_OK;
    }
    return ZBMPTGA_ERR_FORMAT;
}

static int tga_wh(const uint8_t *in, struct tga_geom *g)
{
    uint32_t depth = in[16];
    g->w = zbt_le16(in + 12);
    g->h = zbt_le16(in + 14);
    if (g->w == 0u || g->h == 0u) return ZBMPTGA_ERR_RANGE;
    if (depth != 24u && depth != 32u) return ZBMPTGA_ERR_FORMAT;
    g->depth = depth;
    g->ch = depth == 32u ? 4u : 3u;
    return tga_desc(in[17], g->ch, &g->top);
}

static int tga_open(const uint8_t *in, size_t n, struct tga_geom *g)
{
    int rc;
    if (n < 18u) return ZBMPTGA_ERR_TRUNC;
    rc = tga_cmap(in);
    if (rc) return rc;
    rc = tga_type(in[2], &g->rle);
    if (rc) return rc;
    rc = tga_wh(in, g);
    if (rc) return rc;
    if ((size_t)in[0] > n - 18u) return ZBMPTGA_ERR_TRUNC;
    g->off = 18u + (size_t)in[0];
    return ZBMPTGA_OK;
}

static int tga_raw(const uint8_t *in, size_t n, size_t off, uint8_t *pix,
                   uint32_t npx, uint32_t w, uint32_t h, int top, uint32_t ch)
{
    size_t need = (size_t)npx * ch;
    uint32_t i;
    if (off > n || need > n - off) return ZBMPTGA_ERR_TRUNC;
    for (i = 0; i < npx; i++) {
        size_t ix = zbt_index(i, w, h, top);
        zbt_unpack(in + off + (size_t)i * ch, ch, pix + ix * ch);
    }
    return ZBMPTGA_OK;
}

static int tga_count(uint8_t head, uint32_t done, uint32_t npx, uint32_t *cnt)
{
    uint32_t c = (uint32_t)(head & 0x7fu) + 1u;
    if (c > npx - done) return ZBMPTGA_ERR_FORMAT;
    *cnt = c;
    return ZBMPTGA_OK;
}

static int tga_take(const uint8_t *in, size_t n, size_t *at, size_t need,
                    const uint8_t **src)
{
    if (*at > n || need > n - *at) return ZBMPTGA_ERR_TRUNC;
    *src = in + *at;
    *at += need;
    return ZBMPTGA_OK;
}

static void tga_span(uint8_t *pix, uint32_t i0, uint32_t cnt, int repeat,
                     const uint8_t *src, uint32_t w, uint32_t h, int top,
                     uint32_t ch)
{
    uint32_t k;
    for (k = 0; k < cnt; k++) {
        const uint8_t *s = repeat ? src : src + (size_t)k * ch;
        size_t ix = zbt_index(i0 + k, w, h, top);
        zbt_unpack(s, ch, pix + ix * ch);
    }
}

static int tga_rle(const uint8_t *in, size_t n, size_t off, uint8_t *pix,
                   uint32_t npx, uint32_t w, uint32_t h, int top, uint32_t ch)
{
    uint32_t done = 0;
    size_t at = off;
    while (done < npx) {
        uint8_t head;
        uint32_t cnt = 0;
        const uint8_t *src = 0;
        int rc;
        if (at >= n) return ZBMPTGA_ERR_TRUNC;
        head = in[at++];
        rc = tga_count(head, done, npx, &cnt);
        if (rc) return rc;
        if (head & 0x80u) {
            rc = tga_take(in, n, &at, ch, &src);
            if (rc) return rc;
            tga_span(pix, done, cnt, 1, src, w, h, top, ch);
        } else {
            rc = tga_take(in, n, &at, (size_t)cnt * ch, &src);
            if (rc) return rc;
            tga_span(pix, done, cnt, 0, src, w, h, top, ch);
        }
        done += cnt;
    }
    return ZBMPTGA_OK;
}

static void tga_info(struct zbmptga_info *info, const struct tga_geom *g)
{
    info->width = g->w;
    info->height = g->h;
    info->depth = (uint8_t)g->depth;
    info->channels = (uint8_t)g->ch;
    info->orient = (uint8_t)(g->top ? ZBMPTGA_TOP_DOWN : ZBMPTGA_BOTTOM_UP);
    info->kind = (uint8_t)(g->rle ? ZBMPTGA_KIND_TGA_RLE : ZBMPTGA_KIND_TGA_RAW);
}

int zbmptga_tga_decode(const uint8_t *in, size_t in_len,
                       uint8_t *pix, size_t cap, struct zbmptga_info *info)
{
    struct tga_geom g = {0};
    uint32_t bytes = 0, npx;
    int rc;
    if (!in || !pix || !info) return ZBMPTGA_ERR_NULL;
    rc = tga_open(in, in_len, &g);
    if (rc) return rc;
    rc = zbt_pix_bytes(g.w, g.h, g.ch, &bytes);
    if (rc) return rc;
    if (cap < bytes) return ZBMPTGA_ERR_SMALL;
    if (zbt_overlap(in, in_len, pix, bytes)) return ZBMPTGA_ERR_ALIAS;
    npx = bytes / g.ch;
    rc = g.rle ? tga_rle(in, in_len, g.off, pix, npx, g.w, g.h, g.top, g.ch)
               : tga_raw(in, in_len, g.off, pix, npx, g.w, g.h, g.top, g.ch);
    if (rc) return rc;
    tga_info(info, &g);
    return ZBMPTGA_OK;
}
