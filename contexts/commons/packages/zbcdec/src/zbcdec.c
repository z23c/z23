/* SPDX-License-Identifier: Apache-2.0
 *
 * BC3 tile, full-surface driver, and deterministic digest.
 */
#include "zbcd_internal.h"

#include <string.h>

static int zbcd_layout(int format, size_t *block, size_t *pixel)
{
    if (format == ZBCDEC_BC1) {
        *block = 8;
        *pixel = 4;
        return 1;
    }
    if (format == ZBCDEC_BC3) {
        *block = 16;
        *pixel = 4;
        return 1;
    }
    if (format == ZBCDEC_BC4) {
        *block = 8;
        *pixel = 1;
        return 1;
    }
    if (format == ZBCDEC_BC5) {
        *block = 16;
        *pixel = sizeof(float) * 3u;
        return 1;
    }
    return 0;
}

static int zbcd_mul3(size_t a, size_t b, size_t c, size_t *out)
{
    if (b != 0 && a > SIZE_MAX / b)
        return 0;
    a *= b;
    if (c != 0 && a > SIZE_MAX / c)
        return 0;
    *out = a * c;
    return 1;
}

static int zbcd_measure(int format, uint32_t width, uint32_t height,
                        size_t *need, size_t *outn, size_t *bsz, size_t *bpp)
{
    size_t tiles_x;
    size_t tiles_y;
    if (width == 0 || height == 0)
        return ZBCDEC_ERR_RANGE;
    if (!zbcd_layout(format, bsz, bpp))
        return ZBCDEC_ERR_FORMAT;
    tiles_x = ((size_t)width + 3u) / 4u;
    tiles_y = ((size_t)height + 3u) / 4u;
    if (!zbcd_mul3(tiles_x, tiles_y, *bsz, need))
        return ZBCDEC_ERR_RANGE;
    if (!zbcd_mul3((size_t)width, (size_t)height, *bpp, outn))
        return ZBCDEC_ERR_RANGE;
    return ZBCDEC_OK;
}

static int zbcd_guard(const uint8_t *src, size_t src_len, const void *dst,
                      size_t dst_len, size_t need, size_t outn)
{
    if (!src || !dst)
        return ZBCDEC_ERR_NULL;
    if (src_len < need)
        return ZBCDEC_ERR_TRUNC;
    if (dst_len < outn)
        return ZBCDEC_ERR_SMALL;
    if (zbcd_overlap(src, need, dst, outn))
        return ZBCDEC_ERR_ALIAS;
    return ZBCDEC_OK;
}

static void zbcd_fill_tile(int format, const uint8_t *blk, uint8_t *raw)
{
    if (format == ZBCDEC_BC1 || format == ZBCDEC_BC3) {
        uint8_t rgba[64];
        if (format == ZBCDEC_BC1)
            (void)zbcdec_decode_bc1_block(blk, rgba);
        else
            (void)zbcdec_decode_bc3_block(blk, rgba);
        memcpy(raw, rgba, sizeof rgba);
        return;
    }
    if (format == ZBCDEC_BC4) {
        uint8_t channel[16];
        (void)zbcdec_decode_bc4_block(blk, channel);
        memcpy(raw, channel, sizeof channel);
        return;
    }
    {
        float xyz[48];
        (void)zbcdec_decode_bc5_block(blk, xyz);
        memcpy(raw, xyz, sizeof xyz);
    }
}

static void zbcd_blit_span(const uint8_t *tile, size_t bpp, uint32_t width,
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

static void zbcd_blit(const uint8_t *tile, size_t bpp, uint32_t width,
                      uint32_t height, size_t tx, size_t ty, uint8_t *dst)
{
    unsigned py;
    for (py = 0; py < 4u; py++) {
        uint32_t y = (uint32_t)(ty * 4u + py);
        if (y >= height)
            continue;
        zbcd_blit_span(tile, bpp, width, y, py, tx, dst);
    }
}

static void zbcd_decode_surface(int format, const uint8_t *src, uint32_t width,
                                uint32_t height, size_t bsz, size_t bpp,
                                uint8_t *dst)
{
    size_t tiles_x = ((size_t)width + 3u) / 4u;
    size_t tiles_y = ((size_t)height + 3u) / 4u;
    size_t ty;
    size_t tx;
    for (ty = 0; ty < tiles_y; ty++) {
        for (tx = 0; tx < tiles_x; tx++) {
            uint8_t raw[192];
            const uint8_t *blk = src + (ty * tiles_x + tx) * bsz;
            zbcd_fill_tile(format, blk, raw);
            zbcd_blit(raw, bpp, width, height, tx, ty, dst);
        }
    }
}

size_t zbcdec_compressed_bytes(int format, uint32_t width, uint32_t height)
{
    size_t need = 0;
    size_t outn = 0;
    size_t bsz = 0;
    size_t bpp = 0;
    if (zbcd_measure(format, width, height, &need, &outn, &bsz, &bpp) != ZBCDEC_OK)
        return 0;
    return need;
}

size_t zbcdec_decoded_bytes(int format, uint32_t width, uint32_t height)
{
    size_t need = 0;
    size_t outn = 0;
    size_t bsz = 0;
    size_t bpp = 0;
    if (zbcd_measure(format, width, height, &need, &outn, &bsz, &bpp) != ZBCDEC_OK)
        return 0;
    return outn;
}

int zbcdec_decode(int format, const uint8_t *src, size_t src_len,
                  uint32_t width, uint32_t height, void *dst, size_t dst_len)
{
    size_t need = 0;
    size_t outn = 0;
    size_t bsz = 0;
    size_t bpp = 0;
    int st = zbcd_measure(format, width, height, &need, &outn, &bsz, &bpp);
    if (st != ZBCDEC_OK)
        return st;
    st = zbcd_guard(src, src_len, dst, dst_len, need, outn);
    if (st != ZBCDEC_OK)
        return st;
    zbcd_decode_surface(format, src, width, height, bsz, bpp, dst);
    return ZBCDEC_OK;
}

int zbcdec_decode_bc3_block(const uint8_t *block, uint8_t *rgba)
{
    uint8_t alpha[16];
    unsigned i;
    int st;
    if (!block || !rgba)
        return ZBCDEC_ERR_NULL;
    st = zbcdec_decode_bc4_block(block, alpha);
    if (st != ZBCDEC_OK)
        return st;
    st = zbcd_bc1_decode_mode(block + 8, rgba, 1);
    if (st != ZBCDEC_OK)
        return st;
    for (i = 0; i < 16u; i++)
        rgba[i * 4u + 3u] = alpha[i];
    return ZBCDEC_OK;
}

uint64_t zbcd_digest(const void *data, size_t n)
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

const char *zbcdec_status_str(int status)
{
    switch (status) {
    case ZBCDEC_OK:
        return "ok";
    case ZBCDEC_ERR_NULL:
        return "null";
    case ZBCDEC_ERR_RANGE:
        return "range";
    case ZBCDEC_ERR_TRUNC:
        return "truncated";
    case ZBCDEC_ERR_ALIAS:
        return "alias";
    case ZBCDEC_ERR_FORMAT:
        return "format";
    case ZBCDEC_ERR_SMALL:
        return "small";
    default:
        return "unknown";
    }
}
