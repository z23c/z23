/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZKTX2_H
#define ZKTX2_H

#include <stddef.h>
#include <stdint.h>

/*
 * Little-endian texture container view. The caller owns the byte buffer.
 * The reader allocates nothing and returns mip levels as slices of that
 * buffer. image->level_count is the number of index records (one when the
 * header count is zero).
 */

enum zktx2_status {
    ZKTX2_OK = 0,
    ZKTX2_ERR_ARG,
    ZKTX2_ERR_TRUNC,
    ZKTX2_ERR_IDENT,
    ZKTX2_ERR_HEADER,
    ZKTX2_ERR_LEVEL,
    ZKTX2_ERR_DFD
};

enum {
    ZKTX2_IDENT_BYTES = 12,
    ZKTX2_HEADER_BYTES = 80,
    ZKTX2_LEVEL_BYTES = 24,
    ZKTX2_MAX_CHANNELS = 8
};

typedef struct zktx2_channel {
    uint16_t bit_offset;
    uint16_t bit_count;
    uint8_t sample_type;
} zktx2_channel;

typedef struct zktx2_dfd {
    uint8_t color_model;
    uint8_t primaries;
    uint8_t transfer;
    uint8_t flags;
    uint8_t channel_count;
    zktx2_channel channels[ZKTX2_MAX_CHANNELS];
} zktx2_dfd;

typedef struct zktx2_image {
    const uint8_t *bytes;
    size_t size;
    uint32_t format_id;
    uint32_t type_size;
    uint32_t width;
    uint32_t height;
    uint32_t depth;
    uint32_t layers;
    uint32_t faces;
    uint32_t level_count;
    uint32_t scheme;
    uint64_t global_offset;
    uint64_t global_size;
    zktx2_dfd dfd;
} zktx2_image;

typedef struct zktx2_slice {
    const uint8_t *data;
    size_t size;
    uint64_t unpacked_size;
} zktx2_slice;

unsigned zktx2_value(unsigned x);

/* Parse bytes[0..size). On failure image is zeroed. */
int zktx2_read(const uint8_t *bytes, size_t size, zktx2_image *image);

/* Zero-copy mip slice. level is an index in [0, level_count). */
int zktx2_mip(const zktx2_image *image, uint32_t level, zktx2_slice *slice);

/* 1 when scheme is a stored supercompression id in 1..3. */
int zktx2_scheme_compressed(uint32_t scheme);

const char *zktx2_status_text(int status);

#endif
