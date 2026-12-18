/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * BC7 mode 6 only. Bit order matches the Khronos data-format table:
 * mode 0000001, then R0 R1 G0 G1 B0 B1 A0 A1 (7 bits), P0 P1, then
 * 63 index bits with texel 0 stored in 3 bits. */
#include "ztexcook/ztexcook.h"
#include <math.h>
#include <string.h>
static const uint8_t ztc_w4[16] = {
    0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64
};
struct ztc_bitw {
    uint8_t *p;
    uint32_t acc;
    int n;
};
struct ztc_bitr {
    const uint8_t *p;
    int left;
    uint32_t acc;
    int n;
};
static void ztc_bw_put(struct ztc_bitw *b, uint32_t v, int nbits)
{
    b->acc |= (v & ((1u << nbits) - 1u)) << b->n;
    b->n += nbits;
    while (b->n >= 8) {
        *b->p++ = (uint8_t)b->acc;
        b->acc >>= 8;
        b->n -= 8;
    }
}
static void ztc_bw_flush(struct ztc_bitw *b)
{
    if (b->n > 0) *b->p++ = (uint8_t)b->acc;
}
static uint32_t ztc_br_get(struct ztc_bitr *b, int nbits)
{
    uint32_t v;
    while (b->n < nbits && b->left > 0) {
        b->acc |= (uint32_t)(*b->p++) << b->n;
        b->left--;
        b->n += 8;
    }
    v = b->acc & ((1u << nbits) - 1u);
    b->acc >>= nbits;
    b->n -= nbits;
    return v;
}
static uint8_t ztc_interp(uint8_t a, uint8_t b, uint8_t w)
{
    return (uint8_t)(((64u - w) * a + (uint32_t)w * b + 32u) >> 6);
}
int ztc_bc7_decode_block(const uint8_t block[16], uint8_t rgba[64])
{
    struct ztc_bitr br;
    uint32_t mode;
    uint32_t ep[4][2];
    uint32_t p0;
    uint32_t p1;
    uint8_t e[2][4];
    int c;
    int i;
    if (!block || !rgba) return ZTC_ERR_NULL;
    br.p = block;
    br.left = 16;
    br.acc = 0;
    br.n = 0;
    mode = ztc_br_get(&br, 7);
    if (mode != 64u) return ZTC_ERR_FORMAT;
    for (c = 0; c < 4; c++) {
        ep[c][0] = ztc_br_get(&br, 7);
        ep[c][1] = ztc_br_get(&br, 7);
    }
    p0 = ztc_br_get(&br, 1);
    p1 = ztc_br_get(&br, 1);
    for (c = 0; c < 4; c++) {
        e[0][c] = (uint8_t)((ep[c][0] << 1) | p0);
        e[1][c] = (uint8_t)((ep[c][1] << 1) | p1);
    }
    for (i = 0; i < 16; i++) {
        uint32_t idx = ztc_br_get(&br, i == 0 ? 3 : 4);
        uint32_t w = ztc_w4[idx];
        for (c = 0; c < 4; c++) rgba[i * 4 + c] = ztc_interp(e[0][c], e[1][c], (uint8_t)w);
    }
    return ZTC_OK;
}
static int ztc_dist4(const uint8_t *a, const uint8_t *b)
{
    int s = 0;
    int c;
    for (c = 0; c < 4; c++) {
        int d = (int)a[c] - (int)b[c];
        s += d * d;
    }
    return s;
}
static void ztc_farthest(const uint8_t rgba[64], int *i0, int *i1)
{
    int best = -1;
    int i;
    *i0 = 0;
    *i1 = 0;
    for (i = 0; i < 16; i++) {
        int j;
        for (j = i + 1; j < 16; j++) {
            int d = ztc_dist4(rgba + i * 4, rgba + j * 4);
            if (d > best) {
                best = d;
                *i0 = i;
                *i1 = j;
            }
        }
    }
}
static void ztc_bbox4(const uint8_t rgba[64], uint8_t lo[4], uint8_t hi[4])
{
    int i;
    int c;
    for (c = 0; c < 4; c++) {
        lo[c] = 255;
        hi[c] = 0;
    }
    for (i = 0; i < 16; i++) {
        for (c = 0; c < 4; c++) {
            uint8_t v = rgba[i * 4 + c];
            if (v < lo[c]) lo[c] = v;
            if (v > hi[c]) hi[c] = v;
        }
    }
}
static uint8_t ztc_quant7(int v, int pbit)
{
    if (v < 0) v = 0;
    if (v > 255) v = 255;
    if ((v & 1) != pbit) {
        if (v < 255) v++;
        else
            v--;
    }
    return (uint8_t)(v >> 1);
}
static int ztc_eval(const uint8_t rgba[64], const uint8_t e0[4], const uint8_t e1[4],
                    uint8_t idx[16])
{
    int sse = 0;
    int i;
    for (i = 0; i < 16; i++) {
        int best = 0;
        int bestd = 0x7fffffff;
        int k;
        for (k = 0; k < 16; k++) {
            int c;
            int d = 0;
            for (c = 0; c < 4; c++) {
                uint8_t col = ztc_interp(e0[c], e1[c], ztc_w4[k]);
                int diff = (int)rgba[i * 4 + c] - (int)col;
                d += diff * diff;
            }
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
static void ztc_anchor(uint8_t e0[4], uint8_t e1[4], uint8_t idx[16])
{
    int c;
    int i;
    if (idx[0] < 8) return;
    for (c = 0; c < 4; c++) {
        uint8_t t = e0[c];
        e0[c] = e1[c];
        e1[c] = t;
    }
    for (i = 0; i < 16; i++) idx[i] = (uint8_t)(15 - idx[i]);
}
static void ztc_write6(const uint8_t e0[4], const uint8_t e1[4],
                       const uint8_t idx[16], uint8_t block[16])
{
    struct ztc_bitw bw;
    int c;
    int i;
    memset(block, 0, 16);
    bw.p = block;
    bw.acc = 0;
    bw.n = 0;
    ztc_bw_put(&bw, 64u, 7);
    for (c = 0; c < 4; c++) {
        ztc_bw_put(&bw, (uint32_t)(e0[c] >> 1), 7);
        ztc_bw_put(&bw, (uint32_t)(e1[c] >> 1), 7);
    }
    ztc_bw_put(&bw, (uint32_t)(e0[0] & 1), 1);
    ztc_bw_put(&bw, (uint32_t)(e1[0] & 1), 1);
    ztc_bw_put(&bw, idx[0], 3);
    for (i = 1; i < 16; i++) ztc_bw_put(&bw, idx[i], 4);
    ztc_bw_flush(&bw);
}
static void ztc_apply_p(const uint8_t src0[4], const uint8_t src1[4], int p0, int p1,
                        uint8_t e0[4], uint8_t e1[4])
{
    int k;
    for (k = 0; k < 4; k++) {
        e0[k] = (uint8_t)((ztc_quant7(src0[k], p0) << 1) | (uint8_t)p0);
        e1[k] = (uint8_t)((ztc_quant7(src1[k], p1) << 1) | (uint8_t)p1);
    }
}
static int ztc_consider(const uint8_t rgba[64], const uint8_t src0[4],
                        const uint8_t src1[4], uint8_t best[16], int *best_sse)
{
    int p0;
    int improved = 0;
    for (p0 = 0; p0 < 2; p0++) {
        int p1;
        for (p1 = 0; p1 < 2; p1++) {
            uint8_t e0[4];
            uint8_t e1[4];
            uint8_t idx[16];
            int sse;
            ztc_apply_p(src0, src1, p0, p1, e0, e1);
            sse = ztc_eval(rgba, e0, e1, idx);
            ztc_anchor(e0, e1, idx);
            if (sse < *best_sse) {
                *best_sse = sse;
                ztc_write6(e0, e1, idx, best);
                improved = 1;
            }
        }
    }
    return improved;
}
int ztc_bc7_encode_block(const uint8_t rgba[64], uint8_t block[16])
{
    int i0 = 0;
    int i1 = 0;
    int best = 0x7fffffff;
    uint8_t win[16];
    uint8_t a[4];
    uint8_t b[4];
    uint8_t lo[4];
    uint8_t hi[4];
    int c;
    if (!rgba || !block) return ZTC_ERR_NULL;
    memset(win, 0, sizeof win);
    ztc_farthest(rgba, &i0, &i1);
    for (c = 0; c < 4; c++) {
        a[c] = rgba[i0 * 4 + c];
        b[c] = rgba[i1 * 4 + c];
    }
    ztc_consider(rgba, a, b, win, &best);
    ztc_bbox4(rgba, lo, hi);
    ztc_consider(rgba, lo, hi, win, &best);
    memcpy(block, win, 16);
    return ZTC_OK;
}
static int ztc_img_ok(const void *src, const void *dst, uint32_t w, uint32_t h,
                      size_t dst_len, size_t need)
{
    if (!src || !dst) return ZTC_ERR_NULL;
    if (w == 0 || h == 0 || w > ZTC_MAX_EDGE || h > ZTC_MAX_EDGE) return ZTC_ERR_RANGE;
    if (dst_len < need) return ZTC_ERR_SMALL;
    return ZTC_OK;
}
static void ztc_gather4(const uint8_t *img, uint32_t w, uint32_t h,
                        uint32_t x0, uint32_t y0, uint8_t tile[64])
{
    uint32_t y;
    for (y = 0; y < 4u; y++) {
        uint32_t sy = y0 + y;
        uint32_t x;
        if (sy >= h) sy = h - 1u;
        for (x = 0; x < 4u; x++) {
            uint32_t sx = x0 + x;
            uint32_t c;
            if (sx >= w) sx = w - 1u;
            for (c = 0; c < 4u; c++) tile[(y * 4u + x) * 4u + c] =
                    img[((size_t)sy * w + sx) * 4u + c];
        }
    }
}
static void ztc_scatter4(const uint8_t tile[64], uint8_t *img, uint32_t w,
                         uint32_t h, uint32_t x0, uint32_t y0)
{
    uint32_t y;
    for (y = 0; y < 4u; y++) {
        uint32_t x;
        if (y0 + y >= h) continue;
        for (x = 0; x < 4u; x++) {
            uint32_t c;
            if (x0 + x >= w) continue;
            for (c = 0; c < 4u; c++) img[((size_t)(y0 + y) * w + (x0 + x)) * 4u + c] =
                    tile[(y * 4u + x) * 4u + c];
        }
    }
}
int ztc_bc7_encode(const uint8_t *rgba, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len)
{
    uint32_t bw = (width + 3u) / 4u;
    uint32_t bh = (height + 3u) / 4u;
    uint32_t by;
    int rc = ztc_img_ok(rgba, dst, width, height, dst_len, (size_t)bw * bh * 16u);
    if (rc != ZTC_OK) return rc;
    for (by = 0; by < bh; by++) {
        uint32_t bx;
        for (bx = 0; bx < bw; bx++) {
            uint8_t tile[64];
            ztc_gather4(rgba, width, height, bx * 4u, by * 4u, tile);
            ztc_bc7_encode_block(tile, dst + ((size_t)by * bw + bx) * 16u);
        }
    }
    return ZTC_OK;
}
int ztc_bc7_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *rgba, size_t dst_len)
{
    uint32_t bw = (width + 3u) / 4u;
    uint32_t bh = (height + 3u) / 4u;
    uint32_t by;
    int rc = ztc_img_ok(src, rgba, width, height, dst_len,
                        (size_t)width * height * 4u);
    if (rc != ZTC_OK) return rc;
    if (src_len < (size_t)bw * bh * 16u) return ZTC_ERR_TRUNC;
    for (by = 0; by < bh; by++) {
        uint32_t bx;
        for (bx = 0; bx < bw; bx++) {
            uint8_t tile[64];
            int dr = ztc_bc7_decode_block(src + ((size_t)by * bw + bx) * 16u, tile);
            if (dr != ZTC_OK) return dr;
            ztc_scatter4(tile, rgba, width, height, bx * 4u, by * 4u);
        }
    }
    return ZTC_OK;
}
double ztc_psnr(const uint8_t *a, const uint8_t *b, size_t n)
{
    size_t i;
    double sse = 0.0;
    if (!a || !b || n == 0) return 0.0;
    for (i = 0; i < n; i++) {
        double d = (double)a[i] - (double)b[i];
        sse += d * d;
    }
    if (sse <= 0.0) return 99.0;
    return 10.0 * log10((255.0 * 255.0) * (double)n / sse);
}
