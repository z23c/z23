/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLAC_H
#define ZFLAC_H

#include <stddef.h>
#include <stdint.h>

/* Caller-owned value types. The decoder keeps no private buffer.
 * PCM is interleaved signed samples, one int32 per channel per time step.
 * A stream is the 4-byte marker, metadata blocks, then frames.
 * The first metadata block is STREAMINFO. */

enum {
    ZFLAC_MAX_CHANNELS = 8,
    ZFLAC_MIN_BPS = 4,
    ZFLAC_MAX_BPS = 24,
    ZFLAC_MAX_BLOCK = 65535,
    ZFLAC_MAX_ORDER = 32,
    ZFLAC_MARKER_BYTES = 4,
    ZFLAC_STREAMINFO_BYTES = 34
};

enum zflac_status {
    ZFLAC_OK = 0,
    ZFLAC_ERR_ARG = 1,
    ZFLAC_ERR_MAGIC = 2,
    ZFLAC_ERR_TRUNC = 3,
    ZFLAC_ERR_INFO = 4,
    ZFLAC_ERR_SYNC = 5,
    ZFLAC_ERR_HEADER = 6,
    ZFLAC_ERR_CRC = 7,
    ZFLAC_ERR_UTF8 = 8,
    ZFLAC_ERR_SUBFRAME = 9,
    ZFLAC_ERR_RESIDUAL = 10,
    ZFLAC_ERR_ORDER = 11,
    ZFLAC_ERR_OVERFLOW = 12,
    ZFLAC_ERR_RANGE = 13,
    ZFLAC_ERR_CAPACITY = 14
};

enum zflac_assign {
    ZFLAC_INDEPENDENT = 0,
    ZFLAC_LEFT_SIDE = 8,
    ZFLAC_RIGHT_SIDE = 9,
    ZFLAC_MID_SIDE = 10
};

typedef struct zflac_info {
    uint32_t sample_rate;
    uint32_t channels;
    uint32_t bits_per_sample;
    uint32_t min_block;
    uint32_t max_block;
    uint32_t min_frame;
    uint32_t max_frame;
    uint64_t total_samples;
    uint8_t md5[16];
} zflac_info;

static_assert(ZFLAC_MIN_BPS >= 4);
static_assert(ZFLAC_MAX_BPS <= 24);
static_assert(ZFLAC_MAX_CHANNELS == 8);
static_assert(ZFLAC_MAX_ORDER == 32);

/* On failure *info is zeroed when info is non-NULL.
 * pcm holds channels * sample_count interleaved int32 values.
 * frame_count and sample_count may be NULL. */
int zflac_decode(const uint8_t *src, size_t n,
                 int32_t *pcm, size_t pcm_cap,
                 zflac_info *info,
                 uint32_t *frame_count,
                 uint64_t *sample_count);

const char *zflac_status_name(int status);

#endif
