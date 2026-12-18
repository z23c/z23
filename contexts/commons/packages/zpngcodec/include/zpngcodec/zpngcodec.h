/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPNGCODEC_H
#define ZPNGCODEC_H

#include <stddef.h>
#include <stdint.h>

enum zpng_status {
    ZPNG_OK = 0,
    ZPNG_ERR_NULL = 1,
    ZPNG_ERR_RANGE = 2,
    ZPNG_ERR_FORMAT = 3,
    ZPNG_ERR_TRUNC = 4,
    ZPNG_ERR_OVERFLOW = 5,
    ZPNG_ERR_SMALL = 6,
    ZPNG_ERR_CRC = 7,
    ZPNG_ERR_ADLER = 8,
    ZPNG_ERR_FILTER = 9,
    ZPNG_ERR_ALIAS = 10
};

enum zpng_filter_id {
    ZPNG_FILT_NONE = 0,
    ZPNG_FILT_SUB = 1,
    ZPNG_FILT_UP = 2,
    ZPNG_FILT_AVG = 3,
    ZPNG_FILT_PAETH = 4,
    ZPNG_FILT_OPT = 5
};

enum zpng_method {
    ZPNG_STORE = 0,
    ZPNG_FIXED = 1
};

struct zpng_info {
    uint32_t width;
    uint32_t height;
    uint8_t channels;
};

const char *zpng_status_str(int status);
uint32_t zpng_crc32(const uint8_t *data, size_t len);
uint32_t zpng_adler32(const uint8_t *data, size_t len);
uint64_t zpng_fnv1a64(const uint8_t *data, size_t len);

int zpng_deflate(const uint8_t *src, size_t src_len, int method,
                 uint8_t *dst, size_t dst_cap, size_t *dst_len);
int zpng_inflate(const uint8_t *src, size_t src_len,
                 uint8_t *dst, size_t dst_cap, size_t *dst_len);

int zpng_encode(const uint8_t *pixels, uint32_t width, uint32_t height,
                uint8_t channels, int filter, int method,
                uint8_t *out, size_t out_cap, size_t *out_len);
int zpng_decode(const uint8_t *in, size_t in_len,
                uint8_t *pixels, size_t pix_cap, struct zpng_info *info);

#endif
