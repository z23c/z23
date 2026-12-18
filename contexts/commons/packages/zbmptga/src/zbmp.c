/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * BMP: 14-byte file header, 40-byte info header, 24-bit BGR with 4-byte
 * row stride, 32-bit BGRA, bottom-up and top-down. Height bit pattern
 * 0x80000000 is rejected before any signed negation.
 */
#include "zbmptga_util.h"

#include <string.h>

struct bmp_geom {
    uint32_t w, h, off, file_size, depth, ch, image;
    int top;
};

static int bmp_dims(uint32_t w, uint32_t h)
{
    if (w == 0u || h == 0u) return ZBMPTGA_ERR_RANGE;
    if (w > 0x7fffffffu || h > 0x7fffffffu) return ZBMPTGA_ERR_RANGE;
    return ZBMPTGA_OK;
}

static int bmp_stride(uint32_t w, uint32_t ch, uint32_t *stride)
{
    uint64_t aligned;
    if (w > (UINT32_MAX - 3u) / ch) return ZBMPTGA_ERR_OVERFLOW;
    aligned = ((uint64_t)w * ch + 3u) & ~3ull;
    if (aligned > UINT32_MAX) return ZBMPTGA_ERR_OVERFLOW;
    *stride = (uint32_t)aligned;
    return ZBMPTGA_OK;
}

static int bmp_fit(uint32_t w, uint32_t h, uint32_t ch,
                   uint32_t *stride, uint32_t *image, uint32_t *total)
{
    int rc = bmp_stride(w, ch, stride);
    if (rc) return rc;
    if (h > UINT32_MAX / *stride) return ZBMPTGA_ERR_OVERFLOW;
    *image = *stride * h;
    if (*image > UINT32_MAX - 54u) return ZBMPTGA_ERR_OVERFLOW;
    *total = *image + 54u;
    return ZBMPTGA_OK;
}

static void bmp_hdr(uint8_t *o, uint32_t w, uint32_t h, uint32_t ch,
                    uint32_t image, uint32_t total, int top)
{
    uint32_t stored = top ? (0u - h) : h;
    memset(o, 0, 54);
    o[0] = 'B';
    o[1] = 'M';
    zbt_w32(o + 2, total);
    zbt_w32(o + 10, 54u);
    zbt_w32(o + 14, 40u);
    zbt_w32(o + 18, w);
    zbt_w32(o + 22, stored);
    zbt_w16(o + 26, 1u);
    zbt_w16(o + 28, (uint16_t)(ch == 4u ? 32u : 24u));
    zbt_w32(o + 34, image);
}

static void bmp_put_rows(uint8_t *dst, const uint8_t *pix, uint32_t w, uint32_t h,
                         uint32_t ch, uint32_t stride, int top)
{
    uint32_t y, x;
    for (y = 0; y < h; y++) {
        uint32_t sy = top ? y : h - 1u - y;
        uint8_t *row = dst + (size_t)y * stride;
        const uint8_t *src = pix + ((size_t)sy * w * ch);
        for (x = 0; x < w; x++)
            zbt_pack(src + (size_t)x * ch, ch, row + (size_t)x * ch);
    }
}

int zbmptga_bmp_encode(const uint8_t *pix, uint32_t w, uint32_t h,
                       int depth, int orient,
                       uint8_t *out, size_t cap, size_t *out_len)
{
    uint32_t ch = 0, bytes = 0, stride = 0, image = 0, total = 0;
    int top = 0, rc;
    if (!pix || !out || !out_len) return ZBMPTGA_ERR_NULL;
    rc = bmp_dims(w, h);
    if (rc) return rc;
    rc = zbt_depth(depth, &ch);
    if (rc) return rc;
    rc = zbt_orient(orient, &top);
    if (rc) return rc;
    rc = zbt_pix_bytes(w, h, ch, &bytes);
    if (rc) return rc;
    rc = bmp_fit(w, h, ch, &stride, &image, &total);
    if (rc) return rc;
    if (cap < total) return ZBMPTGA_ERR_SMALL;
    if (zbt_overlap(pix, bytes, out, total)) return ZBMPTGA_ERR_ALIAS;
    memset(out, 0, total);
    bmp_hdr(out, w, h, ch, image, total, top);
    bmp_put_rows(out + 54, pix, w, h, ch, stride, top);
    *out_len = total;
    return ZBMPTGA_OK;
}

static int bmp_min(const uint8_t *in, size_t n)
{
    if (n < 54u) return ZBMPTGA_ERR_TRUNC;
    if (in[0] != 'B' || in[1] != 'M') return ZBMPTGA_ERR_FORMAT;
    if (zbt_le16(in + 6) != 0u || zbt_le16(in + 8) != 0u) return ZBMPTGA_ERR_FORMAT;
    if (zbt_le32(in + 14) != 40u) return ZBMPTGA_ERR_FORMAT;
    return ZBMPTGA_OK;
}

static int bmp_fields(const uint8_t *in, struct bmp_geom *g)
{
    uint32_t bits = zbt_le16(in + 28);
    if (zbt_le16(in + 26) != 1u) return ZBMPTGA_ERR_FORMAT;
    if (zbt_le32(in + 30) != 0u) return ZBMPTGA_ERR_FORMAT;
    if (bits != 24u && bits != 32u) return ZBMPTGA_ERR_FORMAT;
    g->depth = bits;
    g->ch = bits == 32u ? 4u : 3u;
    g->file_size = zbt_le32(in + 2);
    g->off = zbt_le32(in + 10);
    return ZBMPTGA_OK;
}

static int bmp_wh(const uint8_t *in, struct bmp_geom *g)
{
    uint32_t w = zbt_le32(in + 18);
    uint32_t h = zbt_le32(in + 22);
    if (w == 0u || w > 0x7fffffffu) return ZBMPTGA_ERR_RANGE;
    /* 0x80000000 is the most negative 32-bit height. Do not negate it. */
    if (h == 0u || h == 0x80000000u) return ZBMPTGA_ERR_RANGE;
    g->w = w;
    g->top = (h & 0x80000000u) != 0u;
    g->h = g->top ? (0u - h) : h;
    if (g->h == 0u || g->h > 0x7fffffffu) return ZBMPTGA_ERR_RANGE;
    return ZBMPTGA_OK;
}

static int bmp_sim(const uint8_t *in, uint32_t image)
{
    uint32_t sim = zbt_le32(in + 34);
    if (sim != 0u && sim != image) return ZBMPTGA_ERR_FORMAT;
    return ZBMPTGA_OK;
}

static int bmp_window(const struct bmp_geom *g, size_t n)
{
    uint64_t need;
    if (g->off < 54u) return ZBMPTGA_ERR_FORMAT;
    need = (uint64_t)g->off + g->image;
    if (need > UINT32_MAX) return ZBMPTGA_ERR_OVERFLOW;
    if (g->file_size < need) return ZBMPTGA_ERR_TRUNC;
    if ((size_t)g->file_size > n) return ZBMPTGA_ERR_TRUNC;
    return ZBMPTGA_OK;
}

static void bmp_get_rows(const uint8_t *src, uint8_t *pix, const struct bmp_geom *g,
                         uint32_t stride)
{
    uint32_t y, x;
    for (y = 0; y < g->h; y++) {
        uint32_t sy = g->top ? y : g->h - 1u - y;
        const uint8_t *row = src + (size_t)y * stride;
        uint8_t *dst = pix + ((size_t)sy * g->w * g->ch);
        for (x = 0; x < g->w; x++)
            zbt_unpack(row + (size_t)x * g->ch, g->ch, dst + (size_t)x * g->ch);
    }
}

static void bmp_info(struct zbmptga_info *info, const struct bmp_geom *g)
{
    info->width = g->w;
    info->height = g->h;
    info->depth = (uint8_t)g->depth;
    info->channels = (uint8_t)g->ch;
    info->orient = (uint8_t)(g->top ? ZBMPTGA_TOP_DOWN : ZBMPTGA_BOTTOM_UP);
    info->kind = ZBMPTGA_KIND_BMP;
}

int zbmptga_bmp_decode(const uint8_t *in, size_t in_len,
                       uint8_t *pix, size_t cap, struct zbmptga_info *info)
{
    struct bmp_geom g = {0};
    uint32_t stride = 0, bytes = 0, total = 0;
    int rc;
    if (!in || !pix || !info) return ZBMPTGA_ERR_NULL;
    rc = bmp_min(in, in_len);
    if (rc) return rc;
    rc = bmp_fields(in, &g);
    if (rc) return rc;
    rc = bmp_wh(in, &g);
    if (rc) return rc;
    rc = bmp_fit(g.w, g.h, g.ch, &stride, &g.image, &total);
    if (rc) return rc;
    (void)total;
    rc = zbt_pix_bytes(g.w, g.h, g.ch, &bytes);
    if (rc) return rc;
    rc = bmp_sim(in, g.image);
    if (rc) return rc;
    rc = bmp_window(&g, in_len);
    if (rc) return rc;
    if (cap < bytes) return ZBMPTGA_ERR_SMALL;
    if (zbt_overlap(in, in_len, pix, bytes)) return ZBMPTGA_ERR_ALIAS;
    bmp_get_rows(in + g.off, pix, &g, stride);
    bmp_info(info, &g);
    return ZBMPTGA_OK;
}
