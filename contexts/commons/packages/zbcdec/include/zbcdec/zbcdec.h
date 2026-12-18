/* SPDX-License-Identifier: Apache-2.0
 *
 * zbcdec: caller-owned BC1, BC3, BC4, and BC5 block texture codec.
 * Decoders expand 4x4 tiles. The BC1 encoder is an opaque reference
 * quantizer. This package never allocates.
 */
#ifndef ZBCDEC_H
#define ZBCDEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zbcdec_status {
    ZBCDEC_OK = 0,
    ZBCDEC_ERR_NULL = 1,
    ZBCDEC_ERR_RANGE = 2,
    ZBCDEC_ERR_TRUNC = 3,
    ZBCDEC_ERR_ALIAS = 4,
    ZBCDEC_ERR_FORMAT = 5,
    ZBCDEC_ERR_SMALL = 6
};

enum zbcdec_format {
    ZBCDEC_BC1 = 1,
    ZBCDEC_BC3 = 3,
    ZBCDEC_BC4 = 4,
    ZBCDEC_BC5 = 5
};

/* Byte counts for a packed surface. Returns 0 when the format is unknown,
 * a dimension is zero, or the product does not fit in size_t. */
size_t zbcdec_compressed_bytes(int format, uint32_t width, uint32_t height);
size_t zbcdec_decoded_bytes(int format, uint32_t width, uint32_t height);

/* One 4x4 tile. rgba is 64 bytes, channel is 16 bytes, xyz is 48 floats
 * stored as x, y, z per texel. */
int zbcdec_decode_bc1_block(const uint8_t *block, uint8_t *rgba);
int zbcdec_encode_bc1_block(const uint8_t *rgba, uint8_t *block);
int zbcdec_decode_bc3_block(const uint8_t *block, uint8_t *rgba);
int zbcdec_decode_bc4_block(const uint8_t *block, uint8_t *channel);
int zbcdec_decode_bc5_block(const uint8_t *block, float *xyz);

/* Row-major surface with no padding. BC1 and BC3 write R, G, B, A.
 * BC4 writes one byte per texel. BC5 writes three native floats per texel,
 * with z reconstructed as a non-negative unit component. On any error the
 * destination is left unchanged. */
int zbcdec_decode(int format, const uint8_t *src, size_t src_len,
                  uint32_t width, uint32_t height,
                  void *dst, size_t dst_len);

/* Deterministic 64-bit mix. A null pointer with length zero is empty. */
uint64_t zbcd_digest(const void *data, size_t n);

const char *zbcdec_status_str(int status);

#ifdef __cplusplus
}
#endif

#endif
