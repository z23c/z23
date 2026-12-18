/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Image driver, size checks, and the deterministic digest.
 */
#include "zbcdecode/zbcdecode.h"

#include <stdint.h>
#include <string.h>

struct zbcd_cursor { // hardening-ok: standalone zero-dep capsule cursor
    const uint8_t *data;
    size_t len;
    size_t at;
};

static int zbd_layout(int format, size_t *block, size_t *pixel)
{
    if (format == ZBCDECODE_BC1) {
        *block = 8;
        *pixel = 4;
        return 1;
    }
    if (format == ZBCDECODE_BC3) {
        *block = 16;
        *pixel = 4;
        return 1;
    }
    if (format == ZBCDECODE_BC4 || format == ZBCDECODE_BC4_SNORM) {
        *block = 8;
        *pixel = 1;
        return 1;
    }
    if (format == ZBCDECODE_BC5) {
        *block = 16;
        *pixel = sizeof(float) * 3u;
        return 1;
    }
    return 0;
}

static int zbd_tiles(uint32_t width, uint32_t height, size_t *tx, size_t *ty)
{
    if (width == 0 || height == 0)
        return 0;
    *tx = (size_t)(width / 4u) + (size_t)((width % 4u) != 0u);
    *ty = (size_t)(height / 4u) + (size_t)((height % 4u) != 0u);
    return 1;
}

static int zbd_mul(size_t a, size_t b, size_t *out)
{
    if (a != 0 && b > SIZE_MAX / a)
        return 0;
    *out = a * b;
    return 1;
}

static int zbd_measure(int format, uint32_t width, uint32_t height,
                       size_t *need, size_t *outn, size_t *bsz, size_t *bpp)
{
    size_t tx = 0;
    size_t ty = 0;
    size_t tiles = 0;
    if (!zbd_layout(format, bsz, bpp))
        return ZBCDECODE_ERR_FORMAT;
    if (!zbd_tiles(width, height, &tx, &ty))
        return ZBCDECODE_ERR_RANGE;
    if (!zbd_mul(tx, ty, &tiles) || !zbd_mul(tiles, *bsz, need))
        return ZBCDECODE_ERR_RANGE;
    if (!zbd_mul((size_t)width, (size_t)height, outn) ||
        !zbd_mul(*outn, *bpp, outn))
        return ZBCDECODE_ERR_RANGE;
    return ZBCDECODE_OK;
}

static int zbd_span_bad(uintptr_t u, size_t n)
{
    return n > 0 && u > UINTPTR_MAX - n;
}

static int zbd_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t ua;
    uintptr_t ub;
    if (!a || !b || an == 0 || bn == 0)
        return 0;
    ua = (uintptr_t)a;
    ub = (uintptr_t)b;
    if (zbd_span_bad(ua, an) || zbd_span_bad(ub, bn))
        return 1;
    if (ua <= ub)
        return ub < ua + an;
    return ua < ub + bn;
}

static int zbd_guard(const void *src, size_t src_len, const void *dst,
                     size_t dst_len, size_t need, size_t outn)
{
    if (!src || !dst)
        return ZBCDECODE_ERR_NULL;
    if (src_len < need)
        return ZBCDECODE_ERR_TRUNC;
    if (dst_len < outn)
        return ZBCDECODE_ERR_SMALL;
    if (zbd_overlap(src, need, dst, outn))
        return ZBCDECODE_ERR_ALIAS;
    return ZBCDECODE_OK;
}

static void zbd_cursor_init(struct zbcd_cursor *cur, const uint8_t *data,
                            size_t len)
{
    cur->data = data;
    cur->len = len;
    cur->at = 0;
}

static int zbd_take(struct zbcd_cursor *cur, size_t n, const uint8_t **out)
{
    if (cur->at > cur->len || n > cur->len - cur->at)
        return 0;
    *out = cur->data + cur->at;
    cur->at += n;
    return 1;
}

static void zbd_fill(int format, const uint8_t *blk, uint8_t *raw)
{
    if (format == ZBCDECODE_BC1) {
        uint8_t px[64];
        (void)zbcdecode_decode_bc1_block(blk, px);
        memcpy(raw, px, 64);
        return;
    }
    if (format == ZBCDECODE_BC3) {
        uint8_t px[64];
        (void)zbcdecode_decode_bc3_block(blk, px);
        memcpy(raw, px, 64);
        return;
    }
    if (format == ZBCDECODE_BC4) {
        uint8_t ch[16];
        (void)zbcdecode_decode_bc4_block(blk, ch);
        memcpy(raw, ch, 16);
        return;
    }
    if (format == ZBCDECODE_BC4_SNORM) {
        int8_t ch[16];
        (void)zbcdecode_decode_bc4_snorm_block(blk, ch);
        memcpy(raw, ch, 16);
        return;
    }
    {
        float xyz[48];
        (void)zbcdecode_decode_bc5_block(blk, xyz);
        memcpy(raw, xyz, sizeof xyz);
    }
}

static void zbd_blit_row(const uint8_t *tile, size_t bpp, uint32_t width,
                         uint32_t y, unsigned py, size_t tx, uint8_t *dst)
{
    unsigned px;
    for (px = 0; px < 4u; px++) {
        uint32_t x = (uint32_t)(tx * 4u + px);
        size_t si;
        size_t di;
        if (x >= width)
            continue;
        si = ((size_t)py * 4u + px) * bpp;
        di = ((size_t)y * (size_t)width + x) * bpp;
        memcpy(dst + di, tile + si, bpp);
    }
}

static void zbd_blit(const uint8_t *tile, size_t bpp, uint32_t width,
                     uint32_t height, size_t tx, size_t ty, uint8_t *dst)
{
    unsigned py;
    for (py = 0; py < 4u; py++) {
        uint32_t y = (uint32_t)(ty * 4u + py);
        if (y >= height)
            continue;
        zbd_blit_row(tile, bpp, width, y, py, tx, dst);
    }
}

static void zbd_decode_surface(int format, const uint8_t *src, size_t need,
                               uint32_t width, uint32_t height, size_t bsz,
                               size_t bpp, uint8_t *dst)
{
    struct zbcd_cursor cur;
    size_t tiles_x = (size_t)(width / 4u) + (size_t)((width % 4u) != 0u);
    size_t tiles_y = (size_t)(height / 4u) + (size_t)((height % 4u) != 0u);
    size_t ty;
    size_t tx;
    zbd_cursor_init(&cur, src, need);
    for (ty = 0; ty < tiles_y; ty++) {
        for (tx = 0; tx < tiles_x; tx++) {
            const uint8_t *blk = NULL;
            uint8_t raw[192];
            if (!zbd_take(&cur, bsz, &blk))
                return;
            zbd_fill(format, blk, raw);
            zbd_blit(raw, bpp, width, height, tx, ty, dst);
        }
    }
}

static void zbd_gather(const uint8_t *src, uint32_t w, uint32_t h,
                       uint32_t ox, uint32_t oy, size_t bpp, uint8_t *tile)
{
    unsigned py;
    unsigned px;
    for (py = 0; py < 4u; py++) {
        uint32_t y = oy + py;
        if (y >= h)
            y = h - 1u;
        for (px = 0; px < 4u; px++) {
            uint32_t x = ox + px;
            const uint8_t *s;
            if (x >= w)
                x = w - 1u;
            s = src + ((size_t)y * (size_t)w + x) * bpp;
            memcpy(tile + ((size_t)py * 4u + px) * bpp, s, bpp);
        }
    }
}

static void zbd_encode_surface(int format, const uint8_t *src, uint32_t width,
                               uint32_t height, size_t bsz, uint8_t *dst)
{
    size_t tiles_x = (size_t)(width / 4u) + (size_t)((width % 4u) != 0u);
    size_t tiles_y = (size_t)(height / 4u) + (size_t)((height % 4u) != 0u);
    size_t bpp = format == ZBCDECODE_BC1 ? 4u : 1u;
    size_t ty;
    size_t tx;
    for (ty = 0; ty < tiles_y; ty++) {
        for (tx = 0; tx < tiles_x; tx++) {
            uint8_t tile[64];
            uint8_t block[8];
            uint32_t ox = (uint32_t)(tx * 4u);
            uint32_t oy = (uint32_t)(ty * 4u);
            zbd_gather(src, width, height, ox, oy, bpp, tile);
            if (format == ZBCDECODE_BC1)
                (void)zbcdecode_encode_bc1_block(tile, block);
            else
                (void)zbcdecode_encode_bc4_block(tile, block);
            memcpy(dst + (ty * tiles_x + tx) * bsz, block, bsz);
        }
    }
}

size_t zbcdecode_compressed_bytes(int format, uint32_t width, uint32_t height)
{
    size_t need = 0;
    size_t outn = 0;
    size_t bsz = 0;
    size_t bpp = 0;
    if (zbd_measure(format, width, height, &need, &outn, &bsz, &bpp) !=
        ZBCDECODE_OK)
        return 0;
    return need;
}

size_t zbcdecode_decoded_bytes(int format, uint32_t width, uint32_t height)
{
    size_t need = 0;
    size_t outn = 0;
    size_t bsz = 0;
    size_t bpp = 0;
    if (zbd_measure(format, width, height, &need, &outn, &bsz, &bpp) !=
        ZBCDECODE_OK)
        return 0;
    return outn;
}

int zbcdecode_decode(int format, const uint8_t *src, size_t src_len,
                     uint32_t width, uint32_t height, void *dst, size_t dst_len)
{
    size_t need = 0;
    size_t outn = 0;
    size_t bsz = 0;
    size_t bpp = 0;
    int st = zbd_measure(format, width, height, &need, &outn, &bsz, &bpp);
    if (st != ZBCDECODE_OK)
        return st;
    st = zbd_guard(src, src_len, dst, dst_len, need, outn);
    if (st != ZBCDECODE_OK)
        return st;
    zbd_decode_surface(format, src, need, width, height, bsz, bpp, dst);
    return ZBCDECODE_OK;
}

int zbcdecode_encode(int format, const void *src, size_t src_len,
                     uint32_t width, uint32_t height, uint8_t *dst,
                     size_t dst_len)
{
    size_t need = 0;
    size_t outn = 0;
    size_t bsz = 0;
    size_t bpp = 0;
    int st;
    if (format != ZBCDECODE_BC1 && format != ZBCDECODE_BC4)
        return ZBCDECODE_ERR_FORMAT;
    st = zbd_measure(format, width, height, &need, &outn, &bsz, &bpp);
    if (st != ZBCDECODE_OK)
        return st;
    st = zbd_guard(src, src_len, dst, dst_len, outn, need);
    if (st != ZBCDECODE_OK)
        return st;
    zbd_encode_surface(format, src, width, height, bsz, dst);
    return ZBCDECODE_OK;
}

uint64_t zbcdecode_digest(const void *data, size_t n)
{
    const uint8_t *p = data;
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    size_t i;
    if (!p && n)
        return 0;
    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= UINT64_C(0x100000001b3);
    }
    return h;
}

const char *zbcdecode_status_str(int status)
{
    switch (status) {
    case ZBCDECODE_OK:
        return "ok";
    case ZBCDECODE_ERR_NULL:
        return "null";
    case ZBCDECODE_ERR_RANGE:
        return "range";
    case ZBCDECODE_ERR_TRUNC:
        return "truncated";
    case ZBCDECODE_ERR_ALIAS:
        return "alias";
    case ZBCDECODE_ERR_FORMAT:
        return "format";
    case ZBCDECODE_ERR_SMALL:
        return "small";
    default:
        return "unknown";
    }
}
