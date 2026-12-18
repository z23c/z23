/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztexcook/ztexcook.h"
#include <math.h>
#include <string.h>
static int ztc_clampi(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}
static int ztc_img_ok(const void *src, const void *dst, uint32_t w, uint32_t h,
                      size_t dst_len, size_t need)
{
    if (!src || !dst) return ZTC_ERR_NULL;
    if (w == 0 || h == 0 || w > ZTC_MAX_EDGE || h > ZTC_MAX_EDGE) return ZTC_ERR_RANGE;
    if (dst_len < need) return ZTC_ERR_SMALL;
    return ZTC_OK;
}
static void ztc_565_to_888(uint16_t c, uint8_t o[3])
{
    uint32_t r = (c >> 11) & 31u;
    uint32_t g = (c >> 5) & 63u;
    uint32_t b = c & 31u;
    o[0] = (uint8_t)((r << 3) | (r >> 2));
    o[1] = (uint8_t)((g << 2) | (g >> 4));
    o[2] = (uint8_t)((b << 3) | (b >> 2));
}
static uint16_t ztc_888_to_565(int r, int g, int b)
{
    r = ztc_clampi(r, 0, 255);
    g = ztc_clampi(g, 0, 255);
    b = ztc_clampi(b, 0, 255);
    r = (r * 31 + 127) / 255;
    g = (g * 63 + 127) / 255;
    b = (b * 31 + 127) / 255;
    return (uint16_t)(((unsigned)r << 11) | ((unsigned)g << 5) | (unsigned)b);
}
static void ztc_mix3(uint8_t *d, const uint8_t *a, const uint8_t *b, int wa, int wb)
{
    int div = wa + wb;
    d[0] = (uint8_t)((wa * a[0] + wb * b[0]) / div);
    d[1] = (uint8_t)((wa * a[1] + wb * b[1]) / div);
    d[2] = (uint8_t)((wa * a[2] + wb * b[2]) / div);
    d[3] = 255;
}
static void ztc_bc1_palette(uint16_t c0, uint16_t c1, uint8_t pal[4][4])
{
    uint8_t a[3];
    uint8_t b[3];
    ztc_565_to_888(c0, a);
    ztc_565_to_888(c1, b);
    pal[0][0] = a[0];
    pal[0][1] = a[1];
    pal[0][2] = a[2];
    pal[0][3] = 255;
    pal[1][0] = b[0];
    pal[1][1] = b[1];
    pal[1][2] = b[2];
    pal[1][3] = 255;
    if (c0 > c1) {
        ztc_mix3(pal[2], a, b, 2, 1);
        ztc_mix3(pal[3], a, b, 1, 2);
        return;
    }
    ztc_mix3(pal[2], a, b, 1, 1);
    pal[3][0] = pal[3][1] = pal[3][2] = pal[3][3] = 0;
}
static void ztc_emit_bc1(uint16_t c0, uint16_t c1, uint32_t idx, uint8_t block[8])
{
    int i;
    block[0] = (uint8_t)c0; block[1] = (uint8_t)(c0 >> 8);
    block[2] = (uint8_t)c1; block[3] = (uint8_t)(c1 >> 8);
    for (i = 0; i < 4; i++) block[4 + i] = (uint8_t)(idx >> (8 * i));
}
int ztc_bc1_decode_block(const uint8_t block[8], uint8_t rgba[64])
{
    uint16_t c0;
    uint16_t c1;
    uint32_t idx;
    uint8_t pal[4][4];
    int i;
    if (!block || !rgba) return ZTC_ERR_NULL;
    c0 = (uint16_t)(block[0] | (block[1] << 8));
    c1 = (uint16_t)(block[2] | (block[3] << 8));
    idx = (uint32_t)block[4] | ((uint32_t)block[5] << 8) |
          ((uint32_t)block[6] << 16) | ((uint32_t)block[7] << 24);
    ztc_bc1_palette(c0, c1, pal);
    for (i = 0; i < 16; i++) {
        uint32_t k = (idx >> (2 * i)) & 3u;
        rgba[i * 4 + 0] = pal[k][0];
        rgba[i * 4 + 1] = pal[k][1];
        rgba[i * 4 + 2] = pal[k][2];
        rgba[i * 4 + 3] = pal[k][3];
    }
    return ZTC_OK;
}
static int ztc_dist4(const uint8_t *a, const uint8_t *b)
{
    int dr = (int)a[0] - (int)b[0];
    int dg = (int)a[1] - (int)b[1];
    int db = (int)a[2] - (int)b[2];
    int da = (int)a[3] - (int)b[3];
    return dr * dr + dg * dg + db * db + da * da;
}
static uint32_t ztc_bc1_match(const uint8_t rgba[64], const uint8_t pal[4][4],
                              int npal, int punch)
{
    uint32_t bits = 0;
    int i;
    for (i = 0; i < 16; i++) {
        int best = 0;
        int bestd = 0x7fffffff;
        int limit = npal;
        int k;
        if (punch && rgba[i * 4 + 3] < 128) {
            bits |= 3u << (unsigned)(2 * i);
            continue;
        }
        if (punch) limit = 3;
        for (k = 0; k < limit; k++) {
            int d = ztc_dist4(rgba + i * 4, pal[k]);
            if (d < bestd) {
                bestd = d;
                best = k;
            }
        }
        bits |= (uint32_t)best << (unsigned)(2 * i);
    }
    return bits;
}
static int ztc_sse64(const uint8_t *a, const uint8_t *b)
{
    int i;
    int s = 0;
    for (i = 0; i < 64; i++) {
        int d = (int)a[i] - (int)b[i];
        s += d * d;
    }
    return s;
}
static int ztc_any_punch(const uint8_t rgba[64])
{
    int i;
    for (i = 0; i < 16; i++) {
        if (rgba[i * 4 + 3] < 128) return 1;
    }
    return 0;
}
static int ztc_flat565(const uint8_t rgba[64], uint16_t c)
{
    int i;
    for (i = 0; i < 16; i++) {
        uint16_t q = ztc_888_to_565(rgba[i * 4], rgba[i * 4 + 1], rgba[i * 4 + 2]);
        if (q != c) return 0;
    }
    return 1;
}
static uint16_t ztc_nudge_up(uint16_t c)
{
    unsigned r = (c >> 11) & 31u;
    unsigned g = (c >> 5) & 63u;
    unsigned b = c & 31u;
    if (r < 31u) r++;
    else if (g < 63u) g++;
    else if (b < 31u) b++;
    return (uint16_t)((r << 11) | (g << 5) | b);
}
static void ztc_swap16(uint16_t *a, uint16_t *b)
{
    uint16_t t = *a;
    *a = *b;
    *b = t;
}
static int ztc_try_pair(const uint8_t rgba[64], const int e0[3], const int e1[3],
                        int punch, uint8_t block[8])
{
    uint16_t c0 = ztc_888_to_565(e0[0], e0[1], e0[2]);
    uint16_t c1 = ztc_888_to_565(e1[0], e1[1], e1[2]);
    uint8_t pal[4][4];
    uint8_t dec[64];
    uint32_t idx;
    int npal = 4;
    if (punch) {
        if (c0 > c1) ztc_swap16(&c0, &c1);
    } else if (c0 < c1) {
        ztc_swap16(&c0, &c1);
    } else if (c0 == c1 && !ztc_flat565(rgba, c0)) {
        c0 = ztc_nudge_up(c0);
    }
    if (!punch && c0 < c1) ztc_swap16(&c0, &c1);
    ztc_bc1_palette(c0, c1, pal);
    if (c0 <= c1) npal = punch ? 4 : 3;
    idx = ztc_bc1_match(rgba, pal, npal, punch);
    ztc_emit_bc1(c0, c1, idx, block);
    if (ztc_bc1_decode_block(block, dec) != ZTC_OK) return 0x7fffffff;
    return ztc_sse64(rgba, dec);
}
static void ztc_bc1_bbox(const uint8_t rgba[64], int er[2][3])
{
    int lo[3] = {255, 255, 255};
    int hi[3] = {0, 0, 0};
    int i;
    int c;
    for (i = 0; i < 16; i++) {
        for (c = 0; c < 3; c++) {
            int v = rgba[i * 4 + c];
            if (v < lo[c]) lo[c] = v;
            if (v > hi[c]) hi[c] = v;
        }
    }
    for (c = 0; c < 3; c++) {
        er[0][c] = lo[c];
        er[1][c] = hi[c];
    }
}
static void ztc_bc1_mean(const uint8_t rgba[64], float m[3])
{
    int i;
    int c;
    m[0] = m[1] = m[2] = 0.0f;
    for (i = 0; i < 16; i++) {
        for (c = 0; c < 3; c++) m[c] += (float)rgba[i * 4 + c];
    }
    for (c = 0; c < 3; c++) m[c] *= (1.0f / 16.0f);
}
static void ztc_bc1_cov(const uint8_t rgba[64], const float m[3], float cov[6])
{
    int i;
    for (i = 0; i < 6; i++) cov[i] = 0.0f;
    for (i = 0; i < 16; i++) {
        float d0 = (float)rgba[i * 4] - m[0];
        float d1 = (float)rgba[i * 4 + 1] - m[1];
        float d2 = (float)rgba[i * 4 + 2] - m[2];
        cov[0] += d0 * d0;
        cov[1] += d0 * d1;
        cov[2] += d0 * d2;
        cov[3] += d1 * d1;
        cov[4] += d1 * d2;
        cov[5] += d2 * d2;
    }
}
static int ztc_bc1_power(const float cov[6], float v[3])
{
    int iter;
    v[0] = 1.0f;
    v[1] = 1.0f;
    v[2] = 1.0f;
    for (iter = 0; iter < 6; iter++) {
        float n0 = cov[0] * v[0] + cov[1] * v[1] + cov[2] * v[2];
        float n1 = cov[1] * v[0] + cov[3] * v[1] + cov[4] * v[2];
        float n2 = cov[2] * v[0] + cov[4] * v[1] + cov[5] * v[2];
        float len2 = n0 * n0 + n1 * n1 + n2 * n2;
        float inv;
        if (len2 < 1.0e-8f) return 0;
        inv = 1.0f / sqrtf(len2);
        v[0] = n0 * inv;
        v[1] = n1 * inv;
        v[2] = n2 * inv;
    }
    return 1;
}
static void ztc_bc1_axis_ends(const uint8_t rgba[64], const float m[3],
                              const float axis[3], int er[2][3])
{
    int best_lo = 0;
    int best_hi = 0;
    float tlo = 1.0e30f;
    float thi = -1.0e30f;
    int i;
    for (i = 0; i < 16; i++) {
        float t = ((float)rgba[i * 4] - m[0]) * axis[0] +
                  ((float)rgba[i * 4 + 1] - m[1]) * axis[1] +
                  ((float)rgba[i * 4 + 2] - m[2]) * axis[2];
        if (t < tlo) {
            tlo = t;
            best_lo = i;
        }
        if (t > thi) {
            thi = t;
            best_hi = i;
        }
    }
    for (i = 0; i < 3; i++) {
        er[0][i] = rgba[best_lo * 4 + i];
        er[1][i] = rgba[best_hi * 4 + i];
    }
}
int ztc_bc1_encode_block(const uint8_t rgba[64], uint8_t block[8])
{
    int bbox[2][3];
    int pca[2][3];
    float mean[3];
    float cov[6];
    float axis[3];
    uint8_t alt[8];
    int punch;
    int sa;
    int sb;
    if (!rgba || !block) return ZTC_ERR_NULL;
    punch = ztc_any_punch(rgba);
    ztc_bc1_bbox(rgba, bbox);
    sa = ztc_try_pair(rgba, bbox[0], bbox[1], punch, block);
    ztc_bc1_mean(rgba, mean);
    ztc_bc1_cov(rgba, mean, cov);
    if (!ztc_bc1_power(cov, axis)) return ZTC_OK;
    ztc_bc1_axis_ends(rgba, mean, axis, pca);
    sb = ztc_try_pair(rgba, pca[0], pca[1], punch, alt);
    if (sb < sa) memcpy(block, alt, 8);
    return ZTC_OK;
}
static void ztc_gather4(const uint8_t *img, uint32_t w, uint32_t h,
                        uint32_t x0, uint32_t y0, uint8_t tile[64])
{
    uint32_t y;
    uint32_t x;
    for (y = 0; y < 4u; y++) {
        uint32_t sy = y0 + y;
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
    uint32_t x;
    for (y = 0; y < 4u; y++) {
        if (y0 + y >= h) continue;
        for (x = 0; x < 4u; x++) {
            uint32_t c;
            if (x0 + x >= w) continue;
            for (c = 0; c < 4u; c++) img[((size_t)(y0 + y) * w + (x0 + x)) * 4u + c] =
                    tile[(y * 4u + x) * 4u + c];
        }
    }
}
int ztc_bc1_encode(const uint8_t *rgba, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len)
{
    uint32_t bw = (width + 3u) / 4u;
    uint32_t bh = (height + 3u) / 4u;
    uint32_t by;
    uint32_t bx;
    int rc = ztc_img_ok(rgba, dst, width, height, dst_len, (size_t)bw * bh * 8u);
    if (rc != ZTC_OK) return rc;
    for (by = 0; by < bh; by++) {
        for (bx = 0; bx < bw; bx++) {
            uint8_t tile[64];
            ztc_gather4(rgba, width, height, bx * 4u, by * 4u, tile);
            ztc_bc1_encode_block(tile, dst + ((size_t)by * bw + bx) * 8u);
        }
    }
    return ZTC_OK;
}
int ztc_bc1_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *rgba, size_t dst_len)
{
    uint32_t bw = (width + 3u) / 4u;
    uint32_t bh = (height + 3u) / 4u;
    uint32_t by;
    uint32_t bx;
    int rc = ztc_img_ok(src, rgba, width, height, dst_len,
                        (size_t)width * height * 4u);
    if (rc != ZTC_OK) return rc;
    if (src_len < (size_t)bw * bh * 8u) return ZTC_ERR_TRUNC;
    for (by = 0; by < bh; by++) {
        for (bx = 0; bx < bw; bx++) {
            uint8_t tile[64];
            if (ztc_bc1_decode_block(src + ((size_t)by * bw + bx) * 8u, tile) != ZTC_OK) return ZTC_ERR_FORMAT;
            ztc_scatter4(tile, rgba, width, height, bx * 4u, by * 4u);
        }
    }
    return ZTC_OK;
}
