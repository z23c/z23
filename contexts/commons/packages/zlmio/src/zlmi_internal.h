// SPDX-License-Identifier: Apache-2.0
#ifndef ZLMI_INTERNAL_H
#define ZLMI_INTERNAL_H
#include "zlmio/zlmio.h"
#include <float.h>
#include <string.h>

static_assert(sizeof(float) == 4 && FLT_RADIX == 2 && FLT_MANT_DIG == 24 &&
              FLT_MAX_EXP == 128, "binary32 required");

static inline uint32_t zlmi_bits(float f)
{
    uint32_t u;
    memcpy(&u, &f, sizeof u);
    return u;
}

static inline float zlmi_value(uint32_t u)
{
    float f;
    memcpy(&f, &u, sizeof f);
    return f;
}

static inline void zlmi_put(uint8_t *p, uint64_t n, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i)
        p[i] = (uint8_t)(n >> (8*i));
}

void zlmi_checksum(const uint8_t *src, size_t bytes, uint8_t out[32]);
#endif
