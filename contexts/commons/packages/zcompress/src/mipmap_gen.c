/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompress/zcompress.h"

#include <math.h>

static uint32_t next_dim(uint32_t n) {
    if (n <= 1u) return 1u;
    return n / 2u;
}

uint32_t zcomp_mip_level_count(uint32_t width, uint32_t height) {
    uint32_t n = 0;
    if (width == 0u || height == 0u) return 0u;
    while (width > 1u || height > 1u) {
        width = next_dim(width);
        height = next_dim(height);
        n++;
    }
    return n;
}

static int add_texels(size_t *total, uint32_t w, uint32_t h) {
    size_t cell;
    if (w != 0u && h > SIZE_MAX / w) return 0;
    cell = (size_t)w * (size_t)h;
    if (*total > SIZE_MAX - cell) return 0;
    *total += cell;
    return 1;
}

static size_t texel_count(uint32_t w, uint32_t h) {
    size_t total = 0;
    uint32_t guard = 0;
    if (w == 0u || h == 0u) return 0u;
    while ((w > 1u || h > 1u) && guard < 32u) {
        w = next_dim(w);
        h = next_dim(h);
        if (!add_texels(&total, w, h)) return 0u;
        guard++;
    }
    return total;
}

static size_t scale_count(uint32_t w, uint32_t h) {
    size_t t = texel_count(w, h);
    if (t > SIZE_MAX / 4u) return 0u;
    return t * 4u;
}

size_t zcomp_mip_srgb8_bytes(uint32_t width, uint32_t height) {
    return scale_count(width, height);
}

size_t zcomp_mip_float4_count(uint32_t width, uint32_t height) {
    return scale_count(width, height);
}

/* One axis of an output texel, in units of 1/dst_n of a source texel:
 * it covers [lo, hi) and source texel i covers [i*dst_n, (i+1)*dst_n).
 * The integer overlaps sum to src_n, and every source texel gets dst_n in
 * total across the outputs, so the image average is preserved. */
typedef struct area_span {
    uint64_t lo;
    uint64_t hi;
    uint32_t first;
    uint32_t end;
} area_span;

static area_span area_axis(uint32_t i, uint32_t src_n, uint32_t dst_n) {
    area_span s;
    s.lo = (uint64_t)i * src_n;
    s.hi = s.lo + src_n;
    s.first = (uint32_t)(s.lo / dst_n);
    s.end = (uint32_t)((s.hi - 1u) / dst_n) + 1u;
    return s;
}

static double area_weight(const area_span *s, uint32_t i, uint32_t dst_n) {
    uint64_t a = (uint64_t)i * dst_n;
    uint64_t b = a + dst_n;
    if (a < s->lo) a = s->lo;
    if (b > s->hi) b = s->hi;
    return (double)(b - a);
}

static float srgb_to_lin(uint8_t c) {
    float s = (float)c / 255.f;
    if (s <= 0.04045f) return s / 12.92f;
    return powf((s + 0.055f) / 1.055f, 2.4f);
}

static uint8_t lin_to_srgb(float lin) {
    float s;
    if (lin <= 0.f) return 0;
    if (lin >= 1.f) return 255;
    if (lin <= 0.0031308f)
        s = 12.92f * lin;
    else
        s = 1.055f * powf(lin, 1.f / 2.4f) - 0.055f;
    s = s * 255.f + 0.5f;
    if (s <= 0.f) return 0;
    if (s >= 255.f) return 255;
    return (uint8_t)s;
}

static void texel_to_lin(const uint8_t *p, float out[4]) {
    out[0] = srgb_to_lin(p[0]);
    out[1] = srgb_to_lin(p[1]);
    out[2] = srgb_to_lin(p[2]);
    out[3] = (float)p[3] / 255.f;
}

static void lin_to_texel(const float in[4], uint8_t *p) {
    float a = in[3] * 255.f + 0.5f;
    p[0] = lin_to_srgb(in[0]);
    p[1] = lin_to_srgb(in[1]);
    p[2] = lin_to_srgb(in[2]);
    if (a <= 0.f)
        p[3] = 0;
    else if (a >= 255.f)
        p[3] = 255;
    else
        p[3] = (uint8_t)a;
}

/* Exactly one of f32 (linear float4) and srgb8 is non-NULL. */
typedef struct mip_image {
    const float *f32;
    const uint8_t *srgb8;
    uint32_t width;
    uint32_t height;
} mip_image;

static void load_linear(const mip_image *img, size_t texel, float out[4]) {
    const float *f;
    if (img->srgb8) {
        texel_to_lin(img->srgb8 + texel * 4u, out);
        return;
    }
    f = img->f32 + texel * 4u;
    out[0] = f[0];
    out[1] = f[1];
    out[2] = f[2];
    out[3] = f[3];
}

static void add_weighted(double acc[4], const float v[4], double w) {
    acc[0] += w * (double)v[0];
    acc[1] += w * (double)v[1];
    acc[2] += w * (double)v[2];
    acc[3] += w * (double)v[3];
}

static void area_texel(const mip_image *img, uint32_t x, uint32_t dw,
                       uint32_t y, uint32_t dh, float out[4]) {
    area_span sx = area_axis(x, img->width, dw);
    area_span sy = area_axis(y, img->height, dh);
    double acc[4] = {0.0, 0.0, 0.0, 0.0};
    double total = (double)img->width * (double)img->height;
    uint32_t i;
    uint32_t j;
    for (j = sy.first; j < sy.end; j++) {
        double wy = area_weight(&sy, j, dh);
        for (i = sx.first; i < sx.end; i++) {
            float v[4];
            load_linear(img, (size_t)j * img->width + i, v);
            add_weighted(acc, v, wy * area_weight(&sx, i, dw));
        }
    }
    for (i = 0; i < 4u; i++) out[i] = (float)(acc[i] / total);
}

static void down_float(const float *src, uint32_t sw, uint32_t sh, float *dst,
                       uint32_t dw, uint32_t dh) {
    mip_image img = {src, NULL, sw, sh};
    uint32_t y;
    uint32_t x;
    for (y = 0; y < dh; y++) {
        for (x = 0; x < dw; x++)
            area_texel(&img, x, dw, y, dh, dst + ((size_t)y * dw + x) * 4u);
    }
}

static void down_srgb(const uint8_t *src, uint32_t sw, uint32_t sh, uint8_t *dst,
                      uint32_t dw, uint32_t dh) {
    mip_image img = {NULL, src, sw, sh};
    uint32_t y;
    uint32_t x;
    for (y = 0; y < dh; y++) {
        for (x = 0; x < dw; x++) {
            float acc[4];
            area_texel(&img, x, dw, y, dh, acc);
            lin_to_texel(acc, dst + ((size_t)y * dw + x) * 4u);
        }
    }
}

static void note_level(zcomp_mip_level *levels, uint32_t i, uint32_t w,
                       uint32_t h, size_t off, size_t texels) {
    if (!levels) return;
    levels[i].width = w;
    levels[i].height = h;
    levels[i].elem_offset = off;
    levels[i].texel_count = texels;
}

static int mip_args(const void *src, uint32_t w, uint32_t h, const void *dst,
                    size_t need, size_t cap, const zcomp_mip_level *levels,
                    uint32_t levels_cap, uint32_t n) {
    if (!src || w == 0u || h == 0u) return ZCOMP_ERR_ARG;
    if (cap && !dst) return ZCOMP_ERR_ARG;
    if (levels && levels_cap < n) return ZCOMP_ERR_NOSPACE;
    if (n && need == 0u) return ZCOMP_ERR_RANGE;
    if (need > cap) return ZCOMP_ERR_NOSPACE;
    return ZCOMP_OK;
}

static void step_float(const float **cur, uint32_t *cw, uint32_t *ch, float *dst,
                       size_t *off, zcomp_mip_level *levels, uint32_t i) {
    uint32_t dw = next_dim(*cw);
    uint32_t dh = next_dim(*ch);
    size_t tex = (size_t)dw * (size_t)dh;
    down_float(*cur, *cw, *ch, dst + *off, dw, dh);
    note_level(levels, i, dw, dh, *off, tex);
    *cur = dst + *off;
    *off += tex * 4u;
    *cw = dw;
    *ch = dh;
}

static void step_srgb(const uint8_t **cur, uint32_t *cw, uint32_t *ch,
                      uint8_t *dst, size_t *off, zcomp_mip_level *levels,
                      uint32_t i) {
    uint32_t dw = next_dim(*cw);
    uint32_t dh = next_dim(*ch);
    size_t tex = (size_t)dw * (size_t)dh;
    down_srgb(*cur, *cw, *ch, dst + *off, dw, dh);
    note_level(levels, i, dw, dh, *off, tex);
    *cur = dst + *off;
    *off += tex * 4u;
    *cw = dw;
    *ch = dh;
}

int zcomp_mipmap_float4(const float *src, uint32_t width, uint32_t height,
                        float *dst, size_t dst_floats, zcomp_mip_level *levels,
                        uint32_t levels_cap) {
    const float *cur;
    uint32_t cw;
    uint32_t ch;
    uint32_t n;
    uint32_t i;
    size_t off = 0;
    size_t need;
    int rc;
    n = zcomp_mip_level_count(width, height);
    need = zcomp_mip_float4_count(width, height);
    rc = mip_args(src, width, height, dst, need, dst_floats, levels, levels_cap,
                  n);
    if (rc) return rc;
    cur = src;
    cw = width;
    ch = height;
    for (i = 0; i < n; i++)
        step_float(&cur, &cw, &ch, dst, &off, levels, i);
    return ZCOMP_OK;
}

int zcomp_mipmap_srgb8(const uint8_t *src, uint32_t width, uint32_t height,
                       uint8_t *dst, size_t dst_bytes, zcomp_mip_level *levels,
                       uint32_t levels_cap) {
    const uint8_t *cur;
    uint32_t cw;
    uint32_t ch;
    uint32_t n;
    uint32_t i;
    size_t off = 0;
    size_t need;
    int rc;
    n = zcomp_mip_level_count(width, height);
    need = zcomp_mip_srgb8_bytes(width, height);
    rc = mip_args(src, width, height, dst, need, dst_bytes, levels, levels_cap,
                  n);
    if (rc) return rc;
    cur = src;
    cw = width;
    ch = height;
    for (i = 0; i < n; i++)
        step_srgb(&cur, &cw, &ch, dst, &off, levels, i);
    return ZCOMP_OK;
}
