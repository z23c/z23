/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztexcook/ztexcook.h"

static int ztc_img_ok(const void *src, const void *dst, uint32_t w, uint32_t h,
                      size_t dst_len, size_t need)
{
    if (!src || !dst)
        return ZTC_ERR_NULL;
    if (w == 0 || h == 0 || w > ZTC_MAX_EDGE || h > ZTC_MAX_EDGE)
        return ZTC_ERR_RANGE;
    if (dst_len < need)
        return ZTC_ERR_SMALL;
    return ZTC_OK;
}

static void ztc_bc4_palette(uint8_t e0, uint8_t e1, uint8_t pal[8])
{
    pal[0] = e0;
    pal[1] = e1;
    if (e0 > e1) {
        pal[2] = (uint8_t)((6 * e0 + 1 * e1) / 7);
        pal[3] = (uint8_t)((5 * e0 + 2 * e1) / 7);
        pal[4] = (uint8_t)((4 * e0 + 3 * e1) / 7);
        pal[5] = (uint8_t)((3 * e0 + 4 * e1) / 7);
        pal[6] = (uint8_t)((2 * e0 + 5 * e1) / 7);
        pal[7] = (uint8_t)((1 * e0 + 6 * e1) / 7);
        return;
    }
    pal[2] = (uint8_t)((4 * e0 + 1 * e1) / 5);
    pal[3] = (uint8_t)((3 * e0 + 2 * e1) / 5);
    pal[4] = (uint8_t)((2 * e0 + 3 * e1) / 5);
    pal[5] = (uint8_t)((1 * e0 + 4 * e1) / 5);
    pal[6] = 0;
    pal[7] = 255;
}

static void ztc_bc4_pack(uint8_t e0, uint8_t e1, const uint8_t idx[16],
                         uint8_t block[8])
{
    uint64_t bits = 0;
    int i;

    block[0] = e0;
    block[1] = e1;
    for (i = 0; i < 16; i++)
        bits |= (uint64_t)(idx[i] & 7u) << (3 * i);
    for (i = 0; i < 6; i++)
        block[2 + i] = (uint8_t)(bits >> (8 * i));
}

static uint64_t ztc_bc4_bits(const uint8_t block[8])
{
    uint64_t bits = 0;
    int i;

    for (i = 0; i < 6; i++)
        bits |= (uint64_t)block[2 + i] << (8 * i);
    return bits;
}

int ztc_bc4_decode_block(const uint8_t block[8], uint8_t channel[16])
{
    uint8_t pal[8];
    uint64_t bits;
    int i;

    if (!block || !channel)
        return ZTC_ERR_NULL;
    ztc_bc4_palette(block[0], block[1], pal);
    bits = ztc_bc4_bits(block);
    for (i = 0; i < 16; i++)
        channel[i] = pal[(bits >> (3 * i)) & 7u];
    return ZTC_OK;
}

static int ztc_bc4_sse(const uint8_t px[16], uint8_t e0, uint8_t e1, uint8_t idx[16])
{
    uint8_t pal[8];
    int i;
    int sse = 0;

    ztc_bc4_palette(e0, e1, pal);
    for (i = 0; i < 16; i++) {
        int best = 0;
        int bestd = 0x7fffffff;
        int k;
        for (k = 0; k < 8; k++) {
            int d = (int)px[i] - (int)pal[k];
            d *= d;
            if (d < bestd) {
                bestd = d;
                best = k;
            }
        }
        idx[i] = (uint8_t)best;
        sse += bestd;
    }
    return sse;
}

static void ztc_bc4_range(const uint8_t px[16], uint8_t *mn, uint8_t *mx)
{
    int i;

    *mn = 255;
    *mx = 0;
    for (i = 0; i < 16; i++) {
        if (px[i] < *mn)
            *mn = px[i];
        if (px[i] > *mx)
            *mx = px[i];
    }
}

int ztc_bc4_encode_block(const uint8_t channel[16], uint8_t block[8])
{
    uint8_t mn;
    uint8_t mx;
    uint8_t idx_a[16];
    uint8_t idx_b[16];
    uint8_t alt[8];
    int sa;
    int sb;

    if (!channel || !block)
        return ZTC_ERR_NULL;
    ztc_bc4_range(channel, &mn, &mx);
    if (mn == mx) {
        ztc_bc4_sse(channel, mn, mn, idx_a);
        ztc_bc4_pack(mn, mn, idx_a, block);
        return ZTC_OK;
    }
    sa = ztc_bc4_sse(channel, mx, mn, idx_a);
    ztc_bc4_pack(mx, mn, idx_a, block);
    sb = ztc_bc4_sse(channel, mn, mx, idx_b);
    ztc_bc4_pack(mn, mx, idx_b, alt);
    if (sb < sa) {
        int i;
        for (i = 0; i < 8; i++)
            block[i] = alt[i];
    }
    return ZTC_OK;
}

int ztc_bc5_decode_block(const uint8_t block[16], uint8_t rg[32])
{
    uint8_t x[16];
    uint8_t y[16];
    int i;
    int rc;

    if (!block || !rg)
        return ZTC_ERR_NULL;
    rc = ztc_bc4_decode_block(block, x);
    if (rc != ZTC_OK)
        return rc;
    rc = ztc_bc4_decode_block(block + 8, y);
    if (rc != ZTC_OK)
        return rc;
    for (i = 0; i < 16; i++) {
        rg[i * 2] = x[i];
        rg[i * 2 + 1] = y[i];
    }
    return ZTC_OK;
}

int ztc_bc5_encode_block(const uint8_t rg[32], uint8_t block[16])
{
    uint8_t x[16];
    uint8_t y[16];
    int i;
    int rc;

    if (!rg || !block)
        return ZTC_ERR_NULL;
    for (i = 0; i < 16; i++) {
        x[i] = rg[i * 2];
        y[i] = rg[i * 2 + 1];
    }
    rc = ztc_bc4_encode_block(x, block);
    if (rc != ZTC_OK)
        return rc;
    return ztc_bc4_encode_block(y, block + 8);
}

static void ztc_gather(const uint8_t *img, uint32_t w, uint32_t h, uint32_t ch,
                       uint32_t x0, uint32_t y0, uint8_t *tile)
{
    uint32_t y;

    for (y = 0; y < 4u; y++) {
        uint32_t sy = y0 + y;
        uint32_t x;
        if (sy >= h)
            sy = h - 1u;
        for (x = 0; x < 4u; x++) {
            uint32_t sx = x0 + x;
            uint32_t c;
            if (sx >= w)
                sx = w - 1u;
            for (c = 0; c < ch; c++)
                tile[(y * 4u + x) * ch + c] =
                    img[((size_t)sy * w + sx) * ch + c];
        }
    }
}

static void ztc_scatter(const uint8_t *tile, uint32_t ch, uint8_t *img,
                        uint32_t w, uint32_t h, uint32_t x0, uint32_t y0)
{
    uint32_t y;

    for (y = 0; y < 4u; y++) {
        uint32_t x;
        if (y0 + y >= h)
            continue;
        for (x = 0; x < 4u; x++) {
            uint32_t c;
            if (x0 + x >= w)
                continue;
            for (c = 0; c < ch; c++)
                img[((size_t)(y0 + y) * w + (x0 + x)) * ch + c] =
                    tile[(y * 4u + x) * ch + c];
        }
    }
}

static int ztc_encode_ch(const uint8_t *src, uint32_t w, uint32_t h,
                         uint32_t ch, size_t block_bytes, uint8_t *dst,
                         size_t dst_len, int two)
{
    uint32_t bw = (w + 3u) / 4u;
    uint32_t bh = (h + 3u) / 4u;
    uint32_t by;
    int rc = ztc_img_ok(src, dst, w, h, dst_len, (size_t)bw * bh * block_bytes);

    if (rc != ZTC_OK)
        return rc;
    for (by = 0; by < bh; by++) {
        uint32_t bx;
        for (bx = 0; bx < bw; bx++) {
            uint8_t tile[32];
            uint8_t *out = dst + ((size_t)by * bw + bx) * block_bytes;
            ztc_gather(src, w, h, ch, bx * 4u, by * 4u, tile);
            if (two)
                rc = ztc_bc5_encode_block(tile, out);
            else
                rc = ztc_bc4_encode_block(tile, out);
            if (rc != ZTC_OK)
                return rc;
        }
    }
    return ZTC_OK;
}

static int ztc_decode_ch(const uint8_t *src, size_t src_len, uint32_t w,
                         uint32_t h, uint32_t ch, size_t block_bytes,
                         uint8_t *dst, size_t dst_len, int two)
{
    uint32_t bw = (w + 3u) / 4u;
    uint32_t bh = (h + 3u) / 4u;
    uint32_t by;
    int rc = ztc_img_ok(src, dst, w, h, dst_len, (size_t)w * h * ch);

    if (rc != ZTC_OK)
        return rc;
    if (src_len < (size_t)bw * bh * block_bytes)
        return ZTC_ERR_TRUNC;
    for (by = 0; by < bh; by++) {
        uint32_t bx;
        for (bx = 0; bx < bw; bx++) {
            uint8_t tile[32];
            const uint8_t *in = src + ((size_t)by * bw + bx) * block_bytes;
            if (two)
                rc = ztc_bc5_decode_block(in, tile);
            else
                rc = ztc_bc4_decode_block(in, tile);
            if (rc != ZTC_OK)
                return rc;
            ztc_scatter(tile, ch, dst, w, h, bx * 4u, by * 4u);
        }
    }
    return ZTC_OK;
}

int ztc_bc4_encode(const uint8_t *channel, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len)
{
    return ztc_encode_ch(channel, width, height, 1u, 8u, dst, dst_len, 0);
}

int ztc_bc4_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *channel, size_t dst_len)
{
    return ztc_decode_ch(src, src_len, width, height, 1u, 8u, channel, dst_len, 0);
}

int ztc_bc5_encode(const uint8_t *rg, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len)
{
    return ztc_encode_ch(rg, width, height, 2u, 16u, dst, dst_len, 1);
}

int ztc_bc5_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *rg, size_t dst_len)
{
    return ztc_decode_ch(src, src_len, width, height, 2u, 16u, rg, dst_len, 1);
}
