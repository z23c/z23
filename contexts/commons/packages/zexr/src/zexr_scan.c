/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexr_internal.h"

#include <string.h>

static int file_to_mem(uint8_t ch, uint32_t ord)
{
    if (ch == ZEXR_RGBA && ord == 0u) return 3;
    if (ch == ZEXR_RGBA) return (int)(3u - ord);
    return (int)(2u - ord);
}

static void pack_row(struct zexr_wr *w, const float *row, uint32_t width,
                     uint8_t ch, uint8_t pixel)
{
    uint32_t ord, x;
    for (ord = 0; ord < ch; ord++) {
        int mi = file_to_mem(ch, ord);
        for (x = 0; x < width; x++) {
            float s = row[(size_t)x * ch + (size_t)mi];
            if (pixel == ZEXR_HALF)
                zexr_wr_u16(w, zexr_f32_to_f16(s));
            else
                zexr_wr_u32(w, zexr_f32_bits(s));
        }
    }
}

static uint32_t ld_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t ld_u64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void unpack_row(const uint8_t *s, float *dst, uint32_t width, uint8_t ch,
                       uint8_t pixel)
{
    uint32_t ord, x;
    for (ord = 0; ord < ch; ord++) {
        int mi = file_to_mem(ch, ord);
        for (x = 0; x < width; x++) {
            float f;
            if (pixel == ZEXR_HALF) {
                uint16_t h = (uint16_t)s[0] | (uint16_t)((uint16_t)s[1] << 8);
                s += 2;
                f = zexr_f16_to_f32(h);
            } else {
                f = zexr_bits_f32(ld_u32(s));
                s += 4;
            }
            dst[(size_t)x * ch + (size_t)mi] = f;
        }
    }
}

int zexr_write_body(struct zexr_wr *w, const float *pix, const struct zexr_view *v,
                    uint32_t width, uint32_t height, uint32_t row)
{
    size_t table = w->i;
    size_t data;
    uint32_t chunk, y;
    uint64_t bytes;
    if (row > 0xffffffffu - 8u) return ZEXR_ERR_OVERFLOW;
    chunk = row + 8u;
    if (height > (SIZE_MAX - table) / 8u) return ZEXR_ERR_OVERFLOW;
    data = table + (size_t)height * 8u;
    if (height > 0u && chunk > (SIZE_MAX - data) / height) return ZEXR_ERR_OVERFLOW;
    bytes = data;
    for (y = 0; y < height; y++) {
        zexr_wr_u64(w, bytes);
        bytes += chunk;
    }
    for (y = 0; y < height; y++) {
        int32_t yy = (int32_t)((int64_t)v->data_y0 + (int64_t)y);
        const float *rp = pix + (size_t)y * (size_t)width * v->channels;
        zexr_wr_i32(w, yy);
        zexr_wr_i32(w, (int32_t)row);
        pack_row(w, rp, width, v->channels, v->pixel);
        if (w->err != ZEXR_OK) return w->err;
    }
    if (w->err != ZEXR_OK) return w->err;
    return ZEXR_OK;
}

static int read_off(const uint8_t *in, size_t n, size_t table, uint32_t index,
                    uint32_t height, uint64_t *off)
{
    size_t pos, table_end;
    uint64_t v;
    if (table > n || (n - table) / 8u <= index) return ZEXR_ERR_TRUNC;
    pos = table + (size_t)index * 8u;
    v = ld_u64(in + pos);
    if ((v >> 63) != 0u) return ZEXR_ERR_FORMAT;
    table_end = table + (size_t)height * 8u;
    if (v < table_end) return ZEXR_ERR_FORMAT;
    *off = v;
    return ZEXR_OK;
}

static int scan_match(const uint8_t *s, size_t avail, int32_t expect, uint32_t row)
{
    uint32_t ybits, sz, want;
    if (avail < 8u) return ZEXR_ERR_TRUNC;
    ybits = ld_u32(s);
    sz = ld_u32(s + 4);
    memcpy(&want, &expect, 4);
    if (ybits != want) return ZEXR_ERR_FORMAT;
    if (sz != row) return ZEXR_ERR_FORMAT;
    if (avail - 8u < row) return ZEXR_ERR_TRUNC;
    return ZEXR_OK;
}

static int take_row(const uint8_t *in, size_t n, size_t table, uint32_t height,
                    uint32_t index, uint32_t row, int32_t y0, uint8_t ch,
                    uint8_t pixel, uint32_t width, uint64_t *prev, int *have,
                    float *dst)
{
    uint64_t off = 0;
    int32_t expect;
    int rc = read_off(in, n, table, index, height, &off);
    if (rc != ZEXR_OK) return rc;
    if (*have && off < *prev) return ZEXR_ERR_FORMAT;
    if (off > n) return ZEXR_ERR_TRUNC;
    expect = (int32_t)((int64_t)y0 + (int64_t)index);
    rc = scan_match(in + (size_t)off, n - (size_t)off, expect, row);
    if (rc != ZEXR_OK) return rc;
    if (dst != NULL)
        unpack_row(in + (size_t)off + 8, dst, width, ch, pixel);
    *prev = off + 8u + row;
    *have = 1;
    return ZEXR_OK;
}

int zexr_load_body(const uint8_t *in, size_t n, size_t table, float *pix,
                   size_t pix_n, const struct zexr_view *v, uint32_t width,
                   uint32_t height, uint32_t row)
{
    uint64_t prev = 0, need = 0;
    uint32_t y;
    int have = 0;
    int rc = zexr_float_count(width, height, v->channels, &need);
    if (rc != ZEXR_OK) return rc;
    if (table > n || (n - table) / 8u < height) return ZEXR_ERR_TRUNC;
    if (pix != NULL && pix_n < need) return ZEXR_ERR_SMALL;
    for (y = 0; y < height; y++) {
        float *dst = NULL;
        if (pix != NULL) dst = pix + (size_t)y * (size_t)width * v->channels;
        rc = take_row(in, n, table, height, y, row, v->data_y0, v->channels,
                      v->pixel, width, &prev, &have, dst);
        if (rc != ZEXR_OK) return rc;
    }
    return ZEXR_OK;
}
