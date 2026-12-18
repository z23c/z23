/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDDS_H
#define ZDDS_H

#include <stddef.h>
#include <stdint.h>

/* Caller-owned value types. The parser keeps no private buffer.
 * A file is a 4-byte little-endian magic, a 124-byte header, and an
 * optional 20-byte extended header. Payload bytes follow immediately.
 * Cubemaps use six faces in +X -X +Y -Y +Z -Z order. Each face or array
 * layer holds its mip chain from largest to smallest. Block formats are
 * 4 by 4 blocks. Linear formats are tightly packed. */

enum {
    ZDDS_MAGIC_BYTES = 4,
    ZDDS_HEADER_BYTES = 124,
    ZDDS_DX10_BYTES = 20,
    ZDDS_PREAMBLE_BYTES = 128,
    ZDDS_DX10_PREAMBLE_BYTES = 148
};

enum zdds_status {
    ZDDS_OK = 0,
    ZDDS_ERR_ARG = 1,
    ZDDS_ERR_MAGIC = 2,
    ZDDS_ERR_TRUNC = 3,
    ZDDS_ERR_HEADER = 4,
    ZDDS_ERR_FORMAT = 5,
    ZDDS_ERR_DIM = 6,
    ZDDS_ERR_OVERFLOW = 7,
    ZDDS_ERR_RANGE = 8,
    ZDDS_ERR_PAYLOAD = 9
};

enum zdds_format {
    ZDDS_FMT_NONE = 0,
    ZDDS_FMT_BC1 = 1,
    ZDDS_FMT_BC1_SRGB = 2,
    ZDDS_FMT_BC2 = 3,
    ZDDS_FMT_BC2_SRGB = 4,
    ZDDS_FMT_BC3 = 5,
    ZDDS_FMT_BC3_SRGB = 6,
    ZDDS_FMT_BC4 = 7,
    ZDDS_FMT_BC4_SNORM = 8,
    ZDDS_FMT_BC5 = 9,
    ZDDS_FMT_BC5_SNORM = 10,
    ZDDS_FMT_BC6H_UF16 = 11,
    ZDDS_FMT_BC6H_SF16 = 12,
    ZDDS_FMT_BC7 = 13,
    ZDDS_FMT_BC7_SRGB = 14,
    ZDDS_FMT_R8G8B8A8_UNORM = 15,
    ZDDS_FMT_R8G8B8A8_SRGB = 16,
    ZDDS_FMT_R16G16B16A16_FLOAT = 17,
    ZDDS_FMT_R32G32B32A32_FLOAT = 18
};

typedef struct zdds_desc {
    uint32_t width;
    uint32_t height;
    uint32_t depth;
    uint32_t mips;
    uint32_t layers;
    uint32_t faces;
    uint32_t format;
    uint32_t dxgi;
    uint32_t dx10;
    uint32_t unit;
    uint32_t block;
    uint64_t data_off;
    uint64_t data_len;
} zdds_desc;

typedef struct zdds_span {
    const uint8_t *ptr;
    uint64_t offset;
    uint64_t length;
    uint32_t width;
    uint32_t height;
    uint32_t depth;
} zdds_span;

static_assert(ZDDS_MAGIC_BYTES + ZDDS_HEADER_BYTES == ZDDS_PREAMBLE_BYTES);
static_assert(ZDDS_PREAMBLE_BYTES + ZDDS_DX10_BYTES == ZDDS_DX10_PREAMBLE_BYTES);

/* On failure *out is zeroed. src is not retained. */
int zdds_inspect(const uint8_t *src, uint64_t n, zdds_desc *out);

/* Byte size of one mip of one face or layer. Depth is included. */
int zdds_mip_bytes(const zdds_desc *desc, uint32_t mip, uint64_t *bytes);

/* Zero-copy slice of one layer, face, and mip. offset is absolute. */
int zdds_subresource(const uint8_t *src, uint64_t n, const zdds_desc *desc,
                     uint32_t layer, uint32_t face, uint32_t mip,
                     zdds_span *out);

const char *zdds_status_name(int status);

#endif
