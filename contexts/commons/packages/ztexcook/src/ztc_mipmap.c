/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztexcook/ztexcook.h"
#include <math.h>
static int ztc_ptrs(const void *a, const void *b, const void *c, const void *d)
{
    if (!a || !b || !c || !d) return ZTC_ERR_NULL;
    return ZTC_OK;
}
static int ztc_edge_ok(uint32_t w, uint32_t h)
{
    if (w == 0 || h == 0) return 0;
    if (w > ZTC_MAX_EDGE || h > ZTC_MAX_EDGE) return 0;
    return 1;
}
uint32_t ztc_mip_count(uint32_t width, uint32_t height)
{
    uint32_t n = 1;
    if (width == 0 || height == 0) return 0;
    while (width > 1 || height > 1) {
        width = width > 1 ? width / 2u : 1u;
        height = height > 1 ? height / 2u : 1u;
        n++;
        if (n >= 16u) break;
    }
    return n;
}
int ztc_mip_dim(uint32_t width, uint32_t height, uint32_t level,
                uint32_t *out_w, uint32_t *out_h)
{
    uint32_t i;
    if (ztc_ptrs(out_w, out_h, out_w, out_h) != ZTC_OK) return ZTC_ERR_NULL;
    if (!ztc_edge_ok(width, height)) return ZTC_ERR_RANGE;
    for (i = 0; i < level; i++) {
        if (width == 1u && height == 1u) return ZTC_ERR_RANGE;
        width = width > 1u ? width / 2u : 1u;
        height = height > 1u ? height / 2u : 1u;
    }
    *out_w = width;
    *out_h = height;
    return ZTC_OK;
}
size_t ztc_mip_offset(uint32_t width, uint32_t height, uint32_t level,
                      uint32_t bpp)
{
    size_t off = 0;
    uint32_t i;
    if (bpp == 0 || bpp > 4u || !ztc_edge_ok(width, height)) return 0;
    for (i = 0; i < level; i++) {
        off += (size_t)width * (size_t)height * (size_t)bpp;
        if (width > 1u) width /= 2u;
        if (height > 1u) height /= 2u;
    }
    return off;
}
size_t ztc_mip_bytes(uint32_t width, uint32_t height, uint32_t levels,
                     uint32_t bpp)
{
    uint32_t last_w = 0;
    uint32_t last_h = 0;
    if (levels == 0 || ztc_mip_dim(width, height, levels - 1u, &last_w, &last_h) != ZTC_OK) return 0;
    return ztc_mip_offset(width, height, levels, bpp);
}
static float ztc_srgb_to_lin(uint8_t c)
{
    float s = (float)c / 255.0f;
    if (s <= 0.04045f) return s / 12.92f;
    return powf((s + 0.055f) / 1.055f, 2.4f);
}
static uint8_t ztc_u8_unit(float v)
{
    int q;
    if (v < 0.0f) v = 0.0f;
    if (v > 1.0f) v = 1.0f;
    q = (int)(v * 255.0f + 0.5f);
    if (q < 0) return 0;
    if (q > 255) return 255;
    return (uint8_t)q;
}
static uint8_t ztc_lin_to_srgb(float v)
{
    float s;
    if (v < 0.0f) v = 0.0f;
    if (v > 1.0f) v = 1.0f;
    if (v <= 0.0031308f) s = v * 12.92f;
    else
        s = 1.055f * powf(v, 1.0f / 2.4f) - 0.055f;
    return ztc_u8_unit(s);
}
static void ztc_load_srgb(const uint8_t *p, uint32_t ch, float *o)
{
    o[0] = ztc_srgb_to_lin(p[0]);
    o[1] = ztc_srgb_to_lin(p[1]);
    o[2] = ztc_srgb_to_lin(p[2]);
    o[3] = ch > 3u ? (float)p[3] / 255.0f : 1.0f;
}
static void ztc_load_normal4(const uint8_t *p, uint32_t ch, float *o)
{
    o[0] = (float)p[0] / 255.0f * 2.0f - 1.0f;
    o[1] = (float)p[1] / 255.0f * 2.0f - 1.0f;
    o[2] = (float)p[2] / 255.0f * 2.0f - 1.0f;
    o[3] = ch > 3u ? (float)p[3] / 255.0f : 1.0f;
}
static void ztc_load_normal2(const uint8_t *p, float *o)
{
    float z2;
    o[0] = (float)p[0] / 255.0f * 2.0f - 1.0f;
    o[1] = (float)p[1] / 255.0f * 2.0f - 1.0f;
    z2 = 1.0f - o[0] * o[0] - o[1] * o[1];
    o[2] = z2 > 0.0f ? sqrtf(z2) : 0.0f;
    o[3] = 1.0f;
}
static void ztc_load(const uint8_t *p, int space, uint32_t ch, float *o)
{
    uint32_t i;
    o[0] = o[1] = o[2] = o[3] = 0.0f;
    if (space == ZTC_SPACE_SRGB && ch >= 3u) {
        ztc_load_srgb(p, ch, o);
        return;
    }
    if (space == ZTC_SPACE_NORMAL && ch >= 3u) {
        ztc_load_normal4(p, ch, o);
        return;
    }
    if (space == ZTC_SPACE_NORMAL && ch == 2u) {
        ztc_load_normal2(p, o);
        return;
    }
    for (i = 0; i < ch && i < 4u; i++) o[i] = (float)p[i] / 255.0f;
}
static void ztc_store_normal(const float *o, uint32_t ch, uint8_t *p)
{
    float x = o[0];
    float y = o[1];
    float z = o[2];
    float len2 = x * x + y * y + z * z;
    float inv;
    if (len2 < 1.0e-12f) {
        x = 0.0f;
        y = 0.0f;
        z = 1.0f;
    } else {
        inv = 1.0f / sqrtf(len2);
        x *= inv;
        y *= inv;
        z *= inv;
    }
    p[0] = ztc_u8_unit(x * 0.5f + 0.5f);
    p[1] = ztc_u8_unit(y * 0.5f + 0.5f);
    if (ch >= 3u) p[2] = ztc_u8_unit(z * 0.5f + 0.5f);
    if (ch > 3u) p[3] = ztc_u8_unit(o[3]);
}
static void ztc_store(const float *o, int space, uint32_t ch, uint8_t *p)
{
    uint32_t i;
    if (space == ZTC_SPACE_SRGB && ch >= 3u) {
        p[0] = ztc_lin_to_srgb(o[0]);
        p[1] = ztc_lin_to_srgb(o[1]);
        p[2] = ztc_lin_to_srgb(o[2]);
        if (ch > 3u) p[3] = ztc_u8_unit(o[3]);
        return;
    }
    if (space == ZTC_SPACE_NORMAL) {
        ztc_store_normal(o, ch, p);
        return;
    }
    for (i = 0; i < ch; i++) p[i] = ztc_u8_unit(o[i]);
}
static void ztc_add4(float *a, const float *b, float w)
{
    a[0] += b[0] * w;
    a[1] += b[1] * w;
    a[2] += b[2] * w;
    a[3] += b[3] * w;
}
static void ztc_clear4(float *o, float *wsum)
{
    o[0] = o[1] = o[2] = o[3] = 0.0f;
    *wsum = 0.0f;
}
static void ztc_box_at(const uint8_t *src, uint32_t sw, uint32_t sh,
                       uint32_t ch, int space, uint32_t x, uint32_t y,
                       uint32_t dw, uint32_t dh, float *out, float *wsum)
{
    uint32_t x0 = (uint32_t)(((uint64_t)x * sw) / dw);
    uint32_t x1 = (uint32_t)(((uint64_t)(x + 1u) * sw) / dw);
    uint32_t y0 = (uint32_t)(((uint64_t)y * sh) / dh);
    uint32_t y1 = (uint32_t)(((uint64_t)(y + 1u) * sh) / dh);
    uint32_t yy;
    uint32_t xx;
    if (x1 <= x0) x1 = x0 + 1u;
    if (y1 <= y0) y1 = y0 + 1u;
    if (x1 > sw) x1 = sw;
    if (y1 > sh) y1 = sh;
    ztc_clear4(out, wsum);
    for (yy = y0; yy < y1; yy++) {
        for (xx = x0; xx < x1; xx++) {
            float s[4];
            ztc_load(src + ((size_t)yy * sw + xx) * ch, space, ch, s);
            ztc_add4(out, s, 1.0f);
            *wsum += 1.0f;
        }
    }
}
static float ztc_tent(float radius, float center, int sample)
{
    float w = radius - fabsf((float)sample - center);
    if (w < 0.0f) return 0.0f;
    return w;
}
static void ztc_tri_span(float center, float radius, int limit, int *a, int *b)
{
    int lo = (int)floorf(center - radius);
    int hi = (int)ceilf(center + radius);
    if (lo < 0) lo = 0;
    if (hi > limit) hi = limit;
    if (lo > hi) lo = hi;
    *a = lo;
    *b = hi;
}
static void ztc_tri_at(const uint8_t *src, uint32_t sw, uint32_t sh,
                       uint32_t ch, int space, uint32_t x, uint32_t y,
                       uint32_t dw, uint32_t dh, float *out, float *wsum)
{
    float cx = ((float)x + 0.5f) * (float)sw / (float)dw - 0.5f;
    float cy = ((float)y + 0.5f) * (float)sh / (float)dh - 0.5f;
    float rx = (float)sw / (float)dw;
    float ry = (float)sh / (float)dh;
    int x0, x1, y0, y1, yy, xx;
    if (rx < 1.0f) rx = 1.0f;
    if (ry < 1.0f) ry = 1.0f;
    ztc_tri_span(cx, rx, (int)sw, &x0, &x1);
    ztc_tri_span(cy, ry, (int)sh, &y0, &y1);
    ztc_clear4(out, wsum);
    for (yy = y0; yy < y1; yy++) {
        float wy = ztc_tent(ry, cy, yy);
        if (wy == 0.0f) continue;
        for (xx = x0; xx < x1; xx++) {
            float wx = ztc_tent(rx, cx, xx);
            float s[4];
            if (wx == 0.0f) continue;
            ztc_load(src + ((size_t)yy * (int)sw + xx) * ch, space, ch, s);
            ztc_add4(out, s, wx * wy);
            *wsum += wx * wy;
        }
    }
}
static void ztc_scale4(float *o, float w)
{
    float inv;
    if (w <= 0.0f) return;
    inv = 1.0f / w;
    o[0] *= inv;
    o[1] *= inv;
    o[2] *= inv;
    o[3] *= inv;
}
static int ztc_mip_args(uint32_t sw, uint32_t sh, uint32_t channels,
                        int space, int filter)
{
    if (!ztc_edge_ok(sw, sh) || channels == 0 || channels > 4u) return ZTC_ERR_RANGE;
    if (sw == 1u && sh == 1u) return ZTC_ERR_RANGE;
    if (space != ZTC_SPACE_LINEAR && space != ZTC_SPACE_SRGB &&
        space != ZTC_SPACE_NORMAL)
        return ZTC_ERR_FORMAT;
    if (filter != ZTC_FILTER_BOX && filter != ZTC_FILTER_TRIANGLE) return ZTC_ERR_FORMAT;
    return ZTC_OK;
}
int ztc_mip_down(const uint8_t *src, uint32_t sw, uint32_t sh, uint8_t *dst,
                 size_t dst_cap, int space, int filter, uint32_t channels,
                 uint32_t *out_w, uint32_t *out_h)
{
    uint32_t dw;
    uint32_t dh;
    uint32_t y;
    uint32_t x;
    int rc;
    if (ztc_ptrs(src, dst, out_w, out_h) != ZTC_OK) return ZTC_ERR_NULL;
    rc = ztc_mip_args(sw, sh, channels, space, filter);
    if (rc != ZTC_OK) return rc;
    dw = sw > 1u ? sw / 2u : 1u;
    dh = sh > 1u ? sh / 2u : 1u;
    if (dst_cap < (size_t)dw * (size_t)dh * (size_t)channels) return ZTC_ERR_SMALL;
    for (y = 0; y < dh; y++) {
        for (x = 0; x < dw; x++) {
            float acc[4];
            float wsum = 0.0f;
            uint8_t *dp = dst + ((size_t)y * dw + x) * channels;
            if (filter == ZTC_FILTER_BOX) ztc_box_at(src, sw, sh, channels, space, x, y, dw, dh, acc, &wsum);
            else
                ztc_tri_at(src, sw, sh, channels, space, x, y, dw, dh, acc, &wsum);
            ztc_scale4(acc, wsum);
            ztc_store(acc, space, channels, dp);
        }
    }
    *out_w = dw;
    *out_h = dh;
    return ZTC_OK;
}
