/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBMPTGA_H
#define ZBMPTGA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned value record. The library does not retain it. */
enum zbmptga_status {
    ZBMPTGA_OK = 0,
    ZBMPTGA_ERR_NULL = 1,
    ZBMPTGA_ERR_RANGE = 2,
    ZBMPTGA_ERR_FORMAT = 3,
    ZBMPTGA_ERR_TRUNC = 4,
    ZBMPTGA_ERR_OVERFLOW = 5,
    ZBMPTGA_ERR_SMALL = 6,
    ZBMPTGA_ERR_ALIAS = 7
};

enum zbmptga_orient {
    ZBMPTGA_BOTTOM_UP = 0,
    ZBMPTGA_TOP_DOWN = 1
};

enum zbmptga_depth {
    ZBMPTGA_RGB24 = 24,
    ZBMPTGA_RGBA32 = 32
};

enum zbmptga_kind {
    ZBMPTGA_KIND_BMP = 1,
    ZBMPTGA_KIND_TGA_RAW = 2,
    ZBMPTGA_KIND_TGA_RLE = 10
};

struct zbmptga_info {
    uint32_t width;
    uint32_t height;
    uint8_t depth;
    uint8_t channels;
    uint8_t orient;
    uint8_t kind;
};

/* Canonical pixels are packed RGB (24) or RGBA (32), top row first.
 * On disk the same samples are BGR or BGRA. Buffers are caller-owned.
 * out_len is written only on success. Overlapping spans return ALIAS.
 */

int zbmptga_bmp_encode(const uint8_t *pix, uint32_t w, uint32_t h,
                       int depth, int orient,
                       uint8_t *out, size_t cap, size_t *out_len);

int zbmptga_bmp_decode(const uint8_t *in, size_t in_len,
                       uint8_t *pix, size_t cap, struct zbmptga_info *info);

int zbmptga_tga_encode(const uint8_t *pix, uint32_t w, uint32_t h,
                       int depth, int rle, int orient,
                       uint8_t *out, size_t cap, size_t *out_len);

int zbmptga_tga_decode(const uint8_t *in, size_t in_len,
                       uint8_t *pix, size_t cap, struct zbmptga_info *info);

uint64_t zbmptga_digest(const uint8_t *data, size_t n);

#ifdef __cplusplus
}
#endif

#endif
