/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Caller-owned GLB 2.0 container walker and accessor copier. */
#ifndef ZGLBPACK_H
#define ZGLBPACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZGLBPACK_OK = 0,
    ZGLBPACK_ERR_ARG = 1,
    ZGLBPACK_ERR_MAGIC = 2,
    ZGLBPACK_ERR_VERSION = 3,
    ZGLBPACK_ERR_LENGTH = 4,
    ZGLBPACK_ERR_ALIGN = 5,
    ZGLBPACK_ERR_TRUNC = 6,
    ZGLBPACK_ERR_CHUNK = 7,
    ZGLBPACK_ERR_ORDER = 8,
    ZGLBPACK_ERR_PAD = 9,
    ZGLBPACK_ERR_RANGE = 10,
    ZGLBPACK_ERR_STRIDE = 11,
    ZGLBPACK_ERR_TYPE = 12,
    ZGLBPACK_ERR_FLOAT = 13,
    ZGLBPACK_ERR_ALIAS = 14,
    ZGLBPACK_ERR_OVERFLOW = 15
};

enum {
    ZGLBPACK_MAGIC = 0x46546C67u,
    ZGLBPACK_VERSION = 2u,
    ZGLBPACK_CHUNK_JSON = 0x4E4F534Au,
    ZGLBPACK_CHUNK_BIN = 0x004E4942u,
    ZGLBPACK_PAD_JSON = 0x20u,
    ZGLBPACK_PAD_BIN = 0x00u
};

enum { ZGLBPACK_F_REJECT_UNKNOWN = 1u, ZGLBPACK_MAX_CHUNKS = 8u };

enum {
    ZGLBPACK_SCALAR = 1,
    ZGLBPACK_VEC2 = 2,
    ZGLBPACK_VEC3 = 3,
    ZGLBPACK_VEC4 = 4,
    ZGLBPACK_MAT4 = 16
};

enum {
    ZGLBPACK_S8 = 5120,
    ZGLBPACK_U8 = 5121,
    ZGLBPACK_S16 = 5122,
    ZGLBPACK_U16 = 5123,
    ZGLBPACK_U32 = 5125,
    ZGLBPACK_F32 = 5126
};

typedef struct {
    uint32_t type;
    uint32_t data_off;
    uint32_t length;
    uint32_t payload;
} zglbpack_chunk;

typedef struct {
    const uint8_t *bytes;
    size_t size;
    const uint8_t *json;
    size_t json_len;
    const uint8_t *bin;
    size_t bin_len;
    int bin_present;
    uint32_t chunk_count;
    zglbpack_chunk chunks[ZGLBPACK_MAX_CHUNKS];
} zglbpack_doc;

typedef struct {
    uint64_t byte_offset;
    uint64_t byte_length;
    uint64_t byte_stride;
} zglbpack_view;

typedef struct {
    uint64_t byte_offset;
    uint64_t count;
    uint64_t byte_stride;
    uint16_t component_type;
    uint16_t components;
} zglbpack_accessor;

/* Walk a whole buffer. JSON must be chunk 0. BIN, if any, must be chunk 1.
 * A later chunk of another type is skipped, or rejected when flags contains
 * ZGLBPACK_F_REJECT_UNKNOWN. Overlapping out and buf are rejected without writes.
 * Other failures zero a non-null output. */
int zglbpack_parse(const uint8_t *buf, size_t len, uint32_t flags, zglbpack_doc *out);

/* Write one container. bin NULL omits the BIN chunk. dst must not overlap
 * json or bin. JSON pad byte is 0x20. BIN pad byte is 0x00. */
int zglbpack_pack(const uint8_t *json, size_t json_len, const uint8_t *bin, size_t bin_len,
                  uint8_t *dst, size_t cap, size_t *written);

/* Copy acc->count elements into dst, dropping stride gaps. finite rejects
 * non-finite float components. dst must not overlap bin. */
int zglbpack_read(const uint8_t *bin, size_t bin_len, const zglbpack_view *view,
                  const zglbpack_accessor *acc, uint8_t *dst, size_t dst_cap, bool finite);

#endif
