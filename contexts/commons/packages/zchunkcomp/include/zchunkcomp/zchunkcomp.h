/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCHUNKCOMP_H
#define ZCHUNKCOMP_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZCCMP_MAX_FILES = 32,
    ZCCMP_MAX_PATH = 255,
    ZCCMP_HEADER = 16,
    ZCCMP_SMALL = 4096,
    ZCCMP_BULK = 65536,
    ZCCMP_RAW = 1
};

typedef struct {
    const char *path;
    const uint8_t *bytes;
    size_t len;
} zccmp_file;

typedef struct {
    size_t count;
    size_t used_bytes;
    size_t padded_bytes;
} zccmp_buckets;

/* All pointers required, even for empty data. Supply valid disjoint input
 * and output storage. On failure all supplied outputs are cleared through
 * capacity. Paths are terminated strings. Unpacked views borrow the archive. */
bool zccmp_pack_files(const zccmp_file *files, size_t count,
                      uint8_t *out, size_t cap, size_t *written);
bool zccmp_unpack_files(const uint8_t *archive, size_t len,
                        zccmp_file *files, size_t slots, size_t *count);

/* Allocate len + ZCCMP_HEADER for worst case. Byte 3 is ZCCMP_RAW or 0. */
bool zccmp_compress(const uint8_t *src, size_t len,
                    uint8_t *out, size_t cap, size_t *written);
bool zccmp_decompress(const uint8_t *src, size_t len,
                      uint8_t *out, size_t cap, size_t *written);
bool zccmp_slice_buckets(const uint8_t *src, size_t len, size_t width,
                         uint8_t *out, size_t cap, zccmp_buckets *stats);

#endif
