/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMT_INTERNAL_H
#define ZMT_INTERNAL_H

#include "zmetal/zmetal.h"

#include <limits.h>
#include <string.h>

static_assert(CHAR_BIT == 8);
static_assert(SIZE_MAX <= UINT64_MAX);

#define ZMT_FNV_OFFSET UINT64_C(14695981039346656037)
#define ZMT_FNV_PRIME UINT64_C(1099511628211)

bool zmt_span(const void *, size_t count, size_t stride);
bool zmt_overlap(const void *, size_t, const void *, size_t);
bool zmt_add(uint64_t, uint64_t, uint64_t *);
bool zmt_mul(uint64_t, uint64_t, uint64_t *);
bool zmt_accesses_valid(const zmt_access *, size_t, size_t passes, size_t resources);
bool zmt_icb_valid(const zmt_icb *);
uint64_t zmt_hash_bytes(uint64_t, const unsigned char *, size_t);

static inline void zmt_put32(unsigned char *dst, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        dst[i] = (unsigned char)(value >> (8 * i));
}

static inline uint32_t zmt_get32(const unsigned char *src)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)src[i] << (8 * i);
    return value;
}

#endif
