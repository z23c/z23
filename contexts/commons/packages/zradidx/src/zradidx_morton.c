/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zri_internal.h"
#include <math.h>

/* Spreads 10 bits to every third bit of a 30-bit word: bit i moves to bit 3i. */
static uint32_t spread10(uint32_t x)
{
    x &= 0x3FFu;
    x = (x | x << 16) & 0x030000FFu;
    x = (x | x << 8) & 0x0300F00Fu;
    x = (x | x << 4) & 0x030C30C3u;
    return (x | x << 2) & 0x09249249u;
}

/* Inverse of spread10: gathers bits 0, 3, ..., 27 into bits 0..9. */
static uint32_t gather10(uint32_t x)
{
    x &= 0x09249249u;
    x = (x ^ x >> 2) & 0x030C30C3u;
    x = (x ^ x >> 4) & 0x0300F00Fu;
    x = (x ^ x >> 8) & 0x030000FFu;
    return (x ^ x >> 16) & 0x3FFu;
}

/* Spreads 21 bits to every third bit of a 63-bit word: bit i moves to bit 3i. */
static uint64_t spread21(uint64_t x)
{
    x &= UINT64_C(0x1FFFFF);
    x = (x | x << 32) & UINT64_C(0x1F00000000FFFF);
    x = (x | x << 16) & UINT64_C(0x1F0000FF0000FF);
    x = (x | x << 8) & UINT64_C(0x100F00F00F00F00F);
    x = (x | x << 4) & UINT64_C(0x10C30C30C30C30C3);
    return (x | x << 2) & UINT64_C(0x1249249249249249);
}

/* Inverse of spread21: gathers bits 0, 3, ..., 60 into bits 0..20. */
static uint64_t gather21(uint64_t x)
{
    x &= UINT64_C(0x1249249249249249);
    x = (x ^ x >> 2) & UINT64_C(0x10C30C30C30C30C3);
    x = (x ^ x >> 4) & UINT64_C(0x100F00F00F00F00F);
    x = (x ^ x >> 8) & UINT64_C(0x1F0000FF0000FF);
    x = (x ^ x >> 16) & UINT64_C(0x1F00000000FFFF);
    return (x ^ x >> 32) & UINT64_C(0x1FFFFF);
}

uint32_t zradidx_morton30_encode(uint32_t x, uint32_t y, uint32_t z)
{
    return spread10(x) | spread10(y) << 1 | spread10(z) << 2;
}

void zradidx_morton30_decode(uint32_t code, uint32_t axis[3])
{
    if (!axis) return;
    axis[0] = gather10(code);
    axis[1] = gather10(code >> 1);
    axis[2] = gather10(code >> 2);
}

uint64_t zradidx_morton63_encode(uint32_t x, uint32_t y, uint32_t z)
{
    return spread21(x) | spread21(y) << 1 | spread21(z) << 2;
}

void zradidx_morton63_decode(uint64_t code, uint32_t axis[3])
{
    if (!axis) return;
    axis[0] = gather21(code);
    axis[1] = gather21(code >> 1);
    axis[2] = gather21(code >> 2);
}

static unsigned cells_of(unsigned bits)
{
    if (bits == ZRADIDX_BITS_63) return ZRADIDX_CELLS_63;
    return bits == ZRADIDX_BITS_30 ? ZRADIDX_CELLS_30 : 0;
}

bool zradidx_quantize(struct zradidx_box domain, const double point[3], unsigned bits,
                      uint32_t cell[3])
{
    unsigned cells = cells_of(bits);
    if (!point || !cell || !cells || !zri_box_valid(domain)) return false;
    for (unsigned k = 0; k < 3; ++k) {
        /* Halved first: even the widest finite domain gives a finite span and
           a finite ratio, never an infinity divided by an infinity. */
        double span = 0.5 * domain.hi[k] - 0.5 * domain.lo[k];
        double t = 0;
        if (!isfinite(point[k])) return false;
        if (span > 0) t = (0.5 * point[k] - 0.5 * domain.lo[k]) / span;
        if (t < 0) t = 0;
        if (t > 1) t = 1;
        cell[k] = (uint32_t)(t * (double)(cells - 1));
    }
    return true;
}

bool zri_morton_of(struct zradidx_box domain, struct zradidx_box object, unsigned bits,
                   uint64_t *code)
{
    double centre[3];
    uint32_t cell[3];
    for (unsigned k = 0; k < 3; ++k) centre[k] = 0.5 * object.lo[k] + 0.5 * object.hi[k];
    if (!zradidx_quantize(domain, centre, bits, cell)) return false;
    if (bits == ZRADIDX_BITS_63)
        *code = zradidx_morton63_encode(cell[0], cell[1], cell[2]);
    else
        *code = zradidx_morton30_encode(cell[0], cell[1], cell[2]);
    return true;
}
