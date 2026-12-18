/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOMPRESS_H
#define ZCOMPRESS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZCOMP_OK = 0,
    ZCOMP_ERR_ARG = 1,
    ZCOMP_ERR_RANGE = 2,
    ZCOMP_ERR_NOSPACE = 3,
    ZCOMP_ERR_FORMAT = 4,
    ZCOMP_ERR_CHECK = 5
};

enum { ZCOMP_HASH_SLOTS = 4096 };
enum { ZCOMP_FRAME_BYTES = 20 };
enum { ZCOMP_MAGIC = 0x315A };
enum { ZCOMP_FLAG_STORE = 1 };
enum { ZCOMP_FLAG_RLE = 2 };

/* pos[i] is 0 when empty, otherwise the source index plus one.
 * A block larger than UINT32_MAX is rejected. */
typedef struct zcomp_hash {
    uint32_t pos[ZCOMP_HASH_SLOTS];
} zcomp_hash;

/* hash may be NULL; compress then uses a stack table of ZCOMP_HASH_SLOTS.
 * dst and src must not overlap. *out_n is set only on ZCOMP_OK. */
int zcomp_lz_compress(const uint8_t *src, size_t src_n,
                      uint8_t *dst, size_t dst_cap, size_t *out_n,
                      zcomp_hash *hash);

int zcomp_lz_decompress(const uint8_t *src, size_t src_n,
                        uint8_t *dst, size_t dst_cap, size_t *out_n);

int zcomp_rle_compress(const uint8_t *src, size_t src_n,
                       uint8_t *dst, size_t dst_cap, size_t *out_n);

int zcomp_rle_decompress(const uint8_t *src, size_t src_n,
                         uint8_t *dst, size_t dst_cap, size_t *out_n);

/* Frame needs room for the 20-byte header. Store fallback needs
 * dst_cap >= ZCOMP_FRAME_BYTES + src_n when compression does not shrink.
 * hash may be NULL. */
int zcomp_frame_encode(const uint8_t *src, size_t src_n,
                       uint8_t *dst, size_t dst_cap, size_t *out_n,
                       zcomp_hash *hash);

int zcomp_frame_decode(const uint8_t *src, size_t src_n,
                       uint8_t *dst, size_t dst_cap, size_t *out_n);

uint64_t zcomp_fnv1a64(const uint8_t *data, size_t n);


/* KTX 2.0 prologue is 80 bytes, little-endian:
 *   0  u8[12]  identifier
 *  12  u32[9]  vk_format, type_size, pixel_width, pixel_height, pixel_depth,
 *              layer_count, face_count, level_count, supercompression
 *  48  u32     dfd_byte_offset, dfd_byte_length
 *  56  u32     kvd_byte_offset, kvd_byte_length
 *  64  u64     sgd_byte_offset
 *  72  u64     sgd_byte_length
 * The level index follows at once: level_count records of three u64
 * values (byte_offset, byte_length, uncompressed_byte_length).
 * Every range is checked against input_bytes. Overflow and truncation
 * fail closed. No allocation. */
enum {
    ZCOMP_KTX2_IDENT_BYTES = 12,
    ZCOMP_KTX2_HEADER_BYTES = 80,
    ZCOMP_KTX2_LEVEL_BYTES = 24
};

typedef struct zcomp_ktx2_header {
    uint32_t vk_format;
    uint32_t type_size;
    uint32_t pixel_width;
    uint32_t pixel_height;
    uint32_t pixel_depth;
    uint32_t layer_count;
    uint32_t face_count;
    uint32_t level_count;
    uint32_t supercompression;
    uint32_t dfd_byte_offset;
    uint32_t dfd_byte_length;
    uint32_t kvd_byte_offset;
    uint32_t kvd_byte_length;
    uint64_t sgd_byte_offset;
    uint64_t sgd_byte_length;
} zcomp_ktx2_header;

typedef struct zcomp_ktx2_level {
    uint64_t byte_offset;
    uint64_t byte_length;
    uint64_t uncompressed_byte_length;
} zcomp_ktx2_level;

int zcomp_ktx2_build_header(const zcomp_ktx2_header *hdr, uint8_t *dst,
                            size_t dst_cap);

int zcomp_ktx2_build_level(const zcomp_ktx2_level *level, uint8_t *dst,
                           size_t dst_cap);

/* levels may be NULL to validate only. On success the header and, when
 * levels is non-NULL, every level record are written. */
int zcomp_ktx2_parse(const uint8_t *input, size_t input_bytes,
                     zcomp_ktx2_header *hdr, zcomp_ktx2_level *levels,
                     uint32_t levels_cap);

/* ZigZag maps signed values onto unsigned ones without a branch.
 * Varints are little-endian LEB128, at most five bytes. A truncated
 * or overflowing group returns 0. Mesh indices are a high-water-mark
 * predictor: the residual from the next new index is ZigZag + varint.
 * Round-trip is bit-identical. Residuals outside int32 fail closed. */
uint32_t zcomp_zigzag_encode(int32_t value);
int32_t zcomp_zigzag_decode(uint32_t value);

size_t zcomp_varint_encode(uint32_t value, uint8_t *dst, size_t cap);
size_t zcomp_varint_decode(const uint8_t *src, size_t src_n, uint32_t *value);

int zcomp_mesh_encode_indices(const uint32_t *indices, size_t count,
                              uint8_t *dst, size_t dst_cap, size_t *out_n);

int zcomp_mesh_decode_indices(const uint8_t *src, size_t src_n,
                              uint32_t *indices, size_t count, size_t *out_n);

/* Generated levels only: width/height halve (integer, at least 1)
 * until 1x1. The base image stays in src. elem_offset indexes dst in
 * bytes (srgb8) or floats (float4). sRGB texels are decoded to linear
 * light, area-weighted, then encoded, so a black/white checker does not
 * collapse to code 127. Alpha is linear. Float texels average in
 * linear light. An output texel covers [x*W_in/W_out, (x+1)*W_in/W_out]
 * and weights each source texel by its overlap, so odd sizes keep the
 * average radiance. Buffers are caller-owned. */
typedef struct zcomp_mip_level {
    uint32_t width;
    uint32_t height;
    size_t elem_offset;
    size_t texel_count;
} zcomp_mip_level;

uint32_t zcomp_mip_level_count(uint32_t width, uint32_t height);
size_t zcomp_mip_srgb8_bytes(uint32_t width, uint32_t height);
size_t zcomp_mip_float4_count(uint32_t width, uint32_t height);

int zcomp_mipmap_srgb8(const uint8_t *src, uint32_t width, uint32_t height,
                       uint8_t *dst, size_t dst_bytes, zcomp_mip_level *levels,
                       uint32_t levels_cap);

int zcomp_mipmap_float4(const float *src, uint32_t width, uint32_t height,
                        float *dst, size_t dst_floats, zcomp_mip_level *levels,
                        uint32_t levels_cap);

#ifdef __cplusplus
}
#endif

#endif /* ZCOMPRESS_H */
