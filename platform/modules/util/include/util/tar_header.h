/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Allocation-free strict POSIX ustar header codec and safe paths. */
#ifndef ZCL_UTIL_TAR_HEADER_H
#define ZCL_UTIL_TAR_HEADER_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { ZCL_TAR_BLOCK_SIZE = 512, ZCL_TAR_PATH_MAX = 256 };
typedef enum {
    ZCL_TAR_OK = 0, ZCL_TAR_EOF = 1, ZCL_TAR_ERR_INVALID = -1,
    ZCL_TAR_ERR_CHECKSUM = -2, ZCL_TAR_ERR_SYNTAX = -3,
    ZCL_TAR_ERR_UNSAFE_PATH = -4, ZCL_TAR_ERR_RANGE = -5,
    ZCL_TAR_ERR_UNSUPPORTED = -6
} zcl_tar_err_t;
typedef enum { ZCL_TAR_TYPE_FILE = '0', ZCL_TAR_TYPE_DIR = '5' } zcl_tar_type_t;
typedef struct {
    char path[ZCL_TAR_PATH_MAX + 1];
    size_t path_len;
    zcl_tar_type_t type;
    uint32_t mode;
    uint64_t size;
    uint64_t mtime;
} zcl_tar_entry_t;

bool zcl_tar_is_zero_block(const uint8_t block[512]);
/* NULL returns zero. Checksum bytes 148..155 are treated as spaces. */
uint32_t zcl_tar_checksum(const uint8_t block[512]);
/* Length-delimited canonical relative paths: no trailing slash, even on dirs.
 * NULL is INVALID; malformed/unsafe paths are UNSAFE_PATH. */
zcl_tar_err_t zcl_tar_validate_path(const char *path, size_t len);
zcl_tar_err_t zcl_tar_encode_header(const zcl_tar_entry_t *entry, uint8_t out_block[512]);
/* Accepts a single trailing slash on directories and removes it. On every
 * failure (including EOF), a non-NULL output is entirely zero. No aliases
 * between the input block and output entry are supported. */
zcl_tar_err_t zcl_tar_decode_header(const uint8_t block[512], zcl_tar_entry_t *out);
zcl_tar_err_t zcl_tar_padded_size(uint64_t payload_size, uint64_t *padded_out);
#endif
