/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZQOICODEC_H
#define ZQOICODEC_H

#include <stddef.h>
#include <stdint.h>

/* Lossless RGB/RGBA codec for the qoif byte layout.
 * Caller-owned buffers only. Chunk bytes are independent of colorspace.
 * Colorspace 0 is sRGB (alpha linear). Colorspace 1 is linear.
 * Channels 3 is RGB and 4 is RGBA. */

enum {
    ZQOI_HEADER_BYTES = 14,
    ZQOI_END_BYTES = 8,
    ZQOI_OVERHEAD = 22,
    ZQOI_INDEX_SIZE = 64,
    ZQOI_RUN_MAX = 62,
    ZQOI_OP_INDEX = 0x00,
    ZQOI_OP_DIFF = 0x40,
    ZQOI_OP_LUMA = 0x80,
    ZQOI_OP_RUN = 0xc0,
    ZQOI_OP_RGB = 0xfe,
    ZQOI_OP_RGBA = 0xff,
    ZQOI_SRGB = 0,
    ZQOI_LINEAR = 1
};

enum zqoicodec_status {
    ZQOI_OK = 0,
    ZQOI_ERR_ARG = 1,
    ZQOI_ERR_RANGE = 2,
    ZQOI_ERR_OVERFLOW = 3,
    ZQOI_ERR_SMALL = 4,
    ZQOI_ERR_MAGIC = 5,
    ZQOI_ERR_TRUNC = 6,
    ZQOI_ERR_FORMAT = 7,
    ZQOI_ERR_TRAIL = 8,
    ZQOI_ERR_COUNT = 9
};

typedef struct zqoicodec_desc {
    uint32_t width;
    uint32_t height;
    uint8_t channels;
    uint8_t colorspace;
} zqoicodec_desc;

/* Pixel count. 0 when either side is 0 or the product does not fit. */
size_t zqoicodec_pixel_count(uint32_t width, uint32_t height);

/* Packed byte count for channels 3 or 4. 0 on a bad count or overflow. */
size_t zqoicodec_raw_size(uint32_t width, uint32_t height, uint8_t channels);

/* Worst encoded size: 14-byte header, channels+1 bytes per pixel, 8-byte end.
 * 0 when that size does not fit in size_t or the arguments are unusable. */
size_t zqoicodec_max_encoded(uint32_t width, uint32_t height, uint8_t channels);

/* Index slot (r*3 + g*5 + b*7 + a*11) % 64. */
unsigned zqoicodec_hash(uint8_t r, uint8_t g, uint8_t b, uint8_t a);

/* Encode packed pixels. *out_len is set only on success.
 * Width and height must be non-zero. Channels is 3 or 4.
 * Colorspace is 0 or 1. Overlapping pixel and output ranges are rejected. */
int zqoicodec_encode(const uint8_t *pixels, const zqoicodec_desc *desc,
                     uint8_t *out, size_t cap, size_t *out_len);

/* Decode a whole buffer. out_channels 0 keeps the file stride.
 * 3 or 4 converts: added alpha is 255, dropped alpha is discarded.
 * *desc receives the file header, not the converted stride.
 * *out_len is the number of bytes written and is set only on success.
 * Pixel bytes are stored only after the whole stream is accepted.
 * The last 8 bytes must be the end marker. No byte may follow it.
 * Every chunk byte before that marker must produce exactly width*height
 * pixels, with no truncated opcode. */
int zqoicodec_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap,
                     uint8_t out_channels, zqoicodec_desc *desc, size_t *out_len);

/* Same acceptance rules as decode, without writing pixels. */
int zqoicodec_validate(const uint8_t *in, size_t in_len, zqoicodec_desc *desc);

const char *zqoicodec_status_name(int status);

#endif
