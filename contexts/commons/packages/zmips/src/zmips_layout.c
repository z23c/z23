/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips_internal.h"

enum { ZMIPS_EDGE_MAX = 65535 };

const char *zmips_err_str(int err)
{
    switch (err) {
    case ZMIPS_OK: return "ok";
    case ZMIPS_ERR_NULL: return "null";
    case ZMIPS_ERR_RANGE: return "range";
    case ZMIPS_ERR_OVERFLOW: return "overflow";
    case ZMIPS_ERR_SMALL: return "small";
    case ZMIPS_ERR_ALIAS: return "alias";
    case ZMIPS_ERR_FORMAT: return "format";
    default: return "error";
    }
}

uint32_t zmips_next_dim(uint32_t n)
{
    uint32_t h;
    if (n == 0u) return 0u;
    h = n / 2u;
    if (h == 0u) return 1u;
    return h;
}

static int bpp_of(int32_t format, uint64_t *bpp)
{
    if (format == ZMIPS_RGBA8) {
        *bpp = 4u;
        return ZMIPS_OK;
    }
    if (format == ZMIPS_RGBA32F) {
        *bpp = 16u;
        return ZMIPS_OK;
    }
    return ZMIPS_ERR_FORMAT;
}

int zmips_image_bytes(uint32_t width, uint32_t height, int32_t format,
                      uint64_t *out)
{
    uint64_t bpp = 0;
    uint64_t px;
    int rc;
    if (!out) return ZMIPS_ERR_NULL;
    if (width == 0u || height == 0u) return ZMIPS_ERR_RANGE;
    rc = bpp_of(format, &bpp);
    if (rc) return rc;
    if (height != 0u && width > UINT64_MAX / height) return ZMIPS_ERR_OVERFLOW;
    px = (uint64_t)width * (uint64_t)height;
    if (bpp != 0u && px > UINT64_MAX / bpp) return ZMIPS_ERR_OVERFLOW;
    if (width > (uint32_t)ZMIPS_EDGE_MAX || height > (uint32_t)ZMIPS_EDGE_MAX)
        return ZMIPS_ERR_RANGE;
    *out = px * bpp;
    return ZMIPS_OK;
}

static int mul4(uint32_t a, uint32_t b, uint64_t *out)
{
    uint64_t p;
    if (b != 0u && a > UINT64_MAX / b) return ZMIPS_ERR_OVERFLOW;
    p = (uint64_t)a * (uint64_t)b;
    if (p > UINT64_MAX / 4u) return ZMIPS_ERR_OVERFLOW;
    *out = p * 4u;
    return ZMIPS_OK;
}

int zmips_scratch_bytes(uint32_t src_w, uint32_t src_h,
                        uint32_t dst_w, uint32_t dst_h, size_t *out)
{
    uint64_t rows = 0;
    uint64_t tile = 0;
    uint64_t n;
    int rc;
    if (!out) return ZMIPS_ERR_NULL;
    if (src_w == 0u || src_h == 0u || dst_w == 0u || dst_h == 0u)
        return ZMIPS_ERR_RANGE;
    if (src_w > (uint32_t)ZMIPS_EDGE_MAX || src_h > (uint32_t)ZMIPS_EDGE_MAX)
        return ZMIPS_ERR_RANGE;
    if (dst_w > (uint32_t)ZMIPS_EDGE_MAX || dst_h > (uint32_t)ZMIPS_EDGE_MAX)
        return ZMIPS_ERR_RANGE;
    rc = mul4(dst_w, src_h, &rows);
    if (rc) return rc;
    rc = mul4(dst_w, dst_h, &tile);
    if (rc) return rc;
    if (rows > UINT64_MAX - tile) return ZMIPS_ERR_OVERFLOW;
    n = rows + tile;
    if (n > SIZE_MAX / sizeof(float)) return ZMIPS_ERR_OVERFLOW;
    *out = (size_t)n * sizeof(float);
    return ZMIPS_OK;
}

int zmips_layout(uint32_t width, uint32_t height, int32_t format,
                 struct zmips_layout *out)
{
    uint32_t w = width;
    uint32_t h = height;
    uint32_t n = 0;
    uint64_t off = 0;
    int done = 0;
    if (!out) return ZMIPS_ERR_NULL;
    out->count = 0;
    out->total = 0;
    if (width == 0u || height == 0u) return ZMIPS_ERR_RANGE;
    while (n < (uint32_t)ZMIPS_LEVEL_CAP) {
        uint64_t bytes = 0;
        int rc = zmips_image_bytes(w, h, format, &bytes);
        if (rc) return rc;
        if (off > UINT64_MAX - bytes) return ZMIPS_ERR_OVERFLOW;
        out->level[n].width = w;
        out->level[n].height = h;
        out->level[n].offset = off;
        out->level[n].nbytes = bytes;
        off += bytes;
        n++;
        if (w == 1u && h == 1u) {
            done = 1;
            break;
        }
        w = zmips_next_dim(w);
        h = zmips_next_dim(h);
    }
    if (!done) return ZMIPS_ERR_OVERFLOW;
    out->count = n;
    out->total = off;
    return ZMIPS_OK;
}

uint64_t zmips_digest(const void *data, size_t nbytes)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = UINT64_C(14695981039346656037);
    size_t i;
    if (!data) return nbytes == 0 ? h : 0;
    for (i = 0; i < nbytes; i++) {
        h ^= p[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}
