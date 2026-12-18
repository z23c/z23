/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBCDECODE_H
#define ZBCDECODE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zbcdecode_status {
    ZBCDECODE_OK = 0,
    ZBCDECODE_ERR_NULL = 1,
    ZBCDECODE_ERR_RANGE = 2,
    ZBCDECODE_ERR_TRUNC = 3,
    ZBCDECODE_ERR_ALIAS = 4,
    ZBCDECODE_ERR_FORMAT = 5,
    ZBCDECODE_ERR_SMALL = 6
};

enum zbcdecode_format {
    ZBCDECODE_BC1 = 1,
    ZBCDECODE_BC3 = 3,
    ZBCDECODE_BC4 = 4,
    ZBCDECODE_BC5 = 5,
    ZBCDECODE_BC4_SNORM = 6
};

/* Packed and expanded byte counts. Returns 0 when the format is unknown,
 * a dimension is zero, or the product does not fit in size_t. */
size_t zbcdecode_compressed_bytes(int format, uint32_t width, uint32_t height);
size_t zbcdecode_decoded_bytes(int format, uint32_t width, uint32_t height);

/* One 4x4 tile. rgba is 64 bytes. channel is 16 samples.
 * xyz is 16 normals stored as x, y, z native floats. */
int zbcdecode_decode_bc1_block(const uint8_t *block, uint8_t *rgba);
int zbcdecode_encode_bc1_block(const uint8_t *rgba, uint8_t *block);
int zbcdecode_decode_bc3_block(const uint8_t *block, uint8_t *rgba);
int zbcdecode_decode_bc4_block(const uint8_t *block, uint8_t *channel);
int zbcdecode_decode_bc4_snorm_block(const uint8_t *block, int8_t *channel);
int zbcdecode_encode_bc4_block(const uint8_t *channel, uint8_t *block);
int zbcdecode_decode_bc5_block(const uint8_t *block, float *xyz);

/* Row-major image with no padding. BC1 and BC3 write R, G, B, A.
 * BC4 writes one UNORM byte per sample. BC4_SNORM writes one int8 sample.
 * BC5 writes three floats per sample. x and y come from UNORM bytes mapped
 * by n = c/255*2-1, and z is sqrt(max(0, 1-x*x-y*y)).
 * Edges that are not multiples of 4 are clipped to the image.
 * On any error the destination is left unchanged. */
int zbcdecode_decode(int format, const uint8_t *src, size_t src_len,
                     uint32_t width, uint32_t height,
                     void *dst, size_t dst_len);

/* Bounding-box encode of a whole image. BC1 reads tightly packed RGBA.
 * BC4 reads one UNORM byte per sample. Other formats are refused. */
int zbcdecode_encode(int format, const void *src, size_t src_len,
                     uint32_t width, uint32_t height,
                     uint8_t *dst, size_t dst_len);

/* Deterministic 64-bit mix. A null pointer with length zero is empty. */
uint64_t zbcdecode_digest(const void *data, size_t n);

const char *zbcdecode_status_str(int status);

#ifdef __cplusplus
}
#endif

#endif
