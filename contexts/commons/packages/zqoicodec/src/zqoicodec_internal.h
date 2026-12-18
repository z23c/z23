/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZQOICODEC_INTERNAL_H
#define ZQOICODEC_INTERNAL_H

#include "zqoicodec/zqoicodec.h"

typedef struct zq_px {
    uint8_t r, g, b, a;
} zq_px;

static inline int zq_put(uint8_t *o, size_t cap, size_t *p, uint8_t v)
{
    if (*p >= cap)
        return -1;
    o[(*p)++] = v;
    return 0;
}

static inline void zq_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline uint32_t zq_get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline int zq_eq(zq_px a, zq_px b)
{
    if (a.r != b.r)
        return 0;
    if (a.g != b.g)
        return 0;
    if (a.b != b.b)
        return 0;
    if (a.a != b.a)
        return 0;
    return 1;
}

/* 8-bit two's-complement delta, matching a wrapping channel add. */
static inline int zq_wrap(uint8_t cur, uint8_t prev)
{
    unsigned d = ((unsigned)cur - (unsigned)prev) & 255u;
    if (d > 127u)
        return (int)d - 256;
    return (int)d;
}

static inline int zq_magic(const uint8_t *p)
{
    if (p[0] != (uint8_t)'q')
        return 0;
    if (p[1] != (uint8_t)'o')
        return 0;
    if (p[2] != (uint8_t)'i')
        return 0;
    return p[3] == (uint8_t)'f';
}

static inline int zq_marker(const uint8_t *p)
{
    int i;
    for (i = 0; i < 7; i++) {
        if (p[i] != 0)
            return 0;
    }
    return p[7] == 1;
}

int zqoicodec_overlap(const void *a, size_t an, const void *b, size_t bn);

#endif
