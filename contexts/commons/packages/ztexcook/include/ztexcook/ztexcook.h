/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTEXCOOK_H
#define ZTEXCOOK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum ztc_status {
    ZTC_OK = 0,
    ZTC_ERR_NULL = 1,
    ZTC_ERR_RANGE = 2,
    ZTC_ERR_SMALL = 3,
    ZTC_ERR_FORMAT = 4,
    ZTC_ERR_TRUNC = 5,
    ZTC_ERR_TAMPER = 6
};

/* Wire format ids. BC1 and BC4 are 8 bytes per 4x4 block.
 * BC5 and BC7 mode 6 are 16 bytes per 4x4 block. */
enum ztc_format {
    ZTC_BC1 = 1,
    ZTC_BC4 = 4,
    ZTC_BC5 = 5,
    ZTC_BC7 = 7
};

/* ZTC_SPACE_SRGB filters RGB in linear light and leaves alpha linear.
 * ZTC_SPACE_NORMAL filters tangent-space vectors and renormalizes.
 * Two-channel normals reconstruct Z = sqrt(max(0, 1-x*x-y*y)) first.
 * ZTC_SPACE_LINEAR filters every channel in stored units. */
enum ztc_space {
    ZTC_SPACE_LINEAR = 0,
    ZTC_SPACE_SRGB = 1,
    ZTC_SPACE_NORMAL = 2
};

enum ztc_filter {
    ZTC_FILTER_BOX = 0,
    ZTC_FILTER_TRIANGLE = 1
};

enum {
    ZTC_FLAG_SRGB = 1u,
    ZTC_FLAG_NORMAL = 2u,
    ZTC_FLAG_LINEAR = 4u,
    ZTC_FLAG_BOX = 8u,
    ZTC_FLAG_TRIANGLE = 16u,
    ZTC_HEADER_BYTES = 32,
    ZTC_BC1_BLOCK = 8,
    ZTC_BC4_BLOCK = 8,
    ZTC_BC5_BLOCK = 16,
    ZTC_BC7_BLOCK = 16,
    ZTC_MAX_EDGE = 16384
};

/* Host-endian view of the little-endian "ZTC1" container header.
 * content_hash is FNV-1a 64 of the payload bytes that follow the header. */
struct ztc_header {
    uint32_t format;
    uint32_t width;
    uint32_t height;
    uint32_t mip_count;
    uint32_t flags;
    uint64_t content_hash;
};

uint32_t ztc_mip_count(uint32_t width, uint32_t height);
int ztc_mip_dim(uint32_t width, uint32_t height, uint32_t level,
                uint32_t *out_w, uint32_t *out_h);
size_t ztc_mip_offset(uint32_t width, uint32_t height, uint32_t level,
                      uint32_t bpp);
size_t ztc_mip_bytes(uint32_t width, uint32_t height, uint32_t levels,
                     uint32_t bpp);

/* One downsample step. dst receives max(1, sw/2) by max(1, sh/2) texels.
 * channels is 1..4. The source and destination must not overlap. */
int ztc_mip_down(const uint8_t *src, uint32_t sw, uint32_t sh,
                 uint8_t *dst, size_t dst_cap, int space, int filter,
                 uint32_t channels, uint32_t *out_w, uint32_t *out_h);

uint32_t ztc_format_channels(int format);
size_t ztc_compressed_bytes(int format, uint32_t width, uint32_t height);
size_t ztc_cooked_bytes(int format, uint32_t width, uint32_t height,
                        uint32_t mip_count);
/* Two ping-pong planes of the first reduced mip. Zero when no mip is built. */
size_t ztc_cook_scratch_bytes(uint32_t width, uint32_t height,
                              uint32_t channels);

int ztc_bc1_encode_block(const uint8_t rgba[64], uint8_t block[8]);
int ztc_bc1_decode_block(const uint8_t block[8], uint8_t rgba[64]);
int ztc_bc1_encode(const uint8_t *rgba, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len);
int ztc_bc1_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *rgba, size_t dst_len);

int ztc_bc4_encode_block(const uint8_t channel[16], uint8_t block[8]);
int ztc_bc4_decode_block(const uint8_t block[8], uint8_t channel[16]);
int ztc_bc4_encode(const uint8_t *channel, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len);
int ztc_bc4_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *channel, size_t dst_len);

int ztc_bc5_encode_block(const uint8_t rg[32], uint8_t block[16]);
int ztc_bc5_decode_block(const uint8_t block[16], uint8_t rg[32]);
int ztc_bc5_encode(const uint8_t *rg, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len);
int ztc_bc5_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *rg, size_t dst_len);

int ztc_bc7_encode_block(const uint8_t rgba[64], uint8_t block[16]);
int ztc_bc7_decode_block(const uint8_t block[16], uint8_t rgba[64]);
int ztc_bc7_encode(const uint8_t *rgba, uint32_t width, uint32_t height,
                   uint8_t *dst, size_t dst_len);
int ztc_bc7_decode(const uint8_t *src, size_t src_len, uint32_t width,
                   uint32_t height, uint8_t *rgba, size_t dst_len);

/* 10*log10(255^2 / mse). Identical inputs return 99. A null pointer or a
 * zero count returns 0. */
double ztc_psnr(const uint8_t *a, const uint8_t *b, size_t n);

uint64_t ztc_fnv1a64(const void *data, size_t n);

/* Full mip pyramid, each level block-compressed, wrapped in a ZTC1 header.
 * scratch may be null only when ztc_cook_scratch_bytes returns 0.
 * On ZTC_ERR_SMALL and ZTC_ERR_NULL the destination is left unchanged.
 * Partial blocks clamp to the edge texel. */
int ztc_cook_texture(int format, const uint8_t *src, size_t src_len,
                     uint32_t width, uint32_t height, int space, int filter,
                     uint8_t *dst, size_t dst_cap, size_t *out_bytes,
                     uint8_t *scratch, size_t scratch_len);

/* Fail closed. On any error *out is left unchanged. len must be exactly
 * the header plus the declared mip payload, and the FNV-1a hash must match. */
int ztc_parse_header(const uint8_t *buf, size_t len, struct ztc_header *out);

const char *ztc_status_str(int status);

#ifdef __cplusplus
}
#endif

#endif
