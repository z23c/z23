/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTARPACK_H
#define ZTARPACK_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZTARPACK_BLOCK = 512,
    ZTARPACK_TRAILER = 1024,
    ZTARPACK_NAME_MAX = 100,
    ZTARPACK_PREFIX_MAX = 155,
    ZTARPACK_PATH_MAX = 256,
    ZTARPACK_ENTRY_MAX = 32
};

enum ztarpack_status {
    ZTARPACK_OK = 0,
    ZTARPACK_ERR_ARG = 1,
    ZTARPACK_ERR_PATH = 2,
    ZTARPACK_ERR_RANGE = 3,
    ZTARPACK_ERR_CHECKSUM = 4,
    ZTARPACK_ERR_TRUNC = 5,
    ZTARPACK_ERR_DUP = 6,
    ZTARPACK_ERR_ALIAS = 7,
    ZTARPACK_ERR_NOSPACE = 8,
    ZTARPACK_ERR_FORMAT = 9
};

enum ztarpack_flag {
    ZTARPACK_CANON = 1u
};

typedef struct ztarpack_file {
    const char *path;
    const uint8_t *data;
    size_t size;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t mtime;
} ztarpack_file;

typedef struct ztarpack_entry {
    char path[ZTARPACK_PATH_MAX + 1];
    size_t path_len;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    uint64_t mtime;
    const uint8_t *payload;
} ztarpack_entry;

typedef struct ztarpack_index {
    const uint8_t *bytes;
    size_t size;
    size_t count;
    ztarpack_entry entries[ZTARPACK_ENTRY_MAX];
} ztarpack_table;

unsigned ztarpack_value(unsigned x);

/* Relative asset paths only. Rejects an empty span, a leading slash,
 * a drive-letter colon, a control byte, an empty segment, and "..". */
int ztarpack_path_check(const char *path, size_t len);

/* Unsigned sum of 512 header bytes. Bytes 148..155 count as spaces. */
uint32_t ztarpack_checksum(const uint8_t block[ZTARPACK_BLOCK]);

int ztarpack_header_write(const ztarpack_file *file, uint32_t flags,
                          uint8_t out[ZTARPACK_BLOCK]);
int ztarpack_header_read(const uint8_t block[ZTARPACK_BLOCK],
                         ztarpack_entry *out);

/* Sorts members by path bytes. ZTARPACK_CANON stores zero uid, gid, and mtime.
 * out_len receives the archive size, including the 1024-byte zero trailer. */
int ztarpack_pack(const ztarpack_file *files, size_t count, uint32_t flags,
                  uint8_t *out, size_t cap, size_t *out_len);

/* Zero-copy table. Payloads point into bytes. */
int ztarpack_index(const uint8_t *bytes, size_t size, ztarpack_table *index);

int ztarpack_extract(const ztarpack_table *index, const char *path,
                     const uint8_t **data, size_t *size);

#endif
