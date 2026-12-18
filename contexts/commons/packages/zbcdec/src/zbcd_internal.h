/* SPDX-License-Identifier: Apache-2.0
 *
 * Internal helpers for the block codec. Not installed.
 */
#ifndef ZBCD_INTERNAL_H
#define ZBCD_INTERNAL_H

#include "zbcdec/zbcdec.h"

#include <stddef.h>
#include <stdint.h>

[[maybe_unused]] static inline uint16_t zbcd_load_u16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

[[maybe_unused]] static inline uint32_t zbcd_load_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

[[maybe_unused]] static inline void zbcd_store_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

[[maybe_unused]] static inline void zbcd_store_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* 5-bit channels replicate with (v << 3) | (v >> 2).
 * The 6-bit channel replicates with (v << 2) | (v >> 4). */
[[maybe_unused]] static inline void zbcd_rgb565(uint16_t c, uint8_t rgb[3])
{
    unsigned r = (c >> 11) & 31u;
    unsigned g = (c >> 5) & 63u;
    unsigned b = c & 31u;
    rgb[0] = (uint8_t)((r << 3) | (r >> 2));
    rgb[1] = (uint8_t)((g << 2) | (g >> 4));
    rgb[2] = (uint8_t)((b << 3) | (b >> 2));
}

[[maybe_unused]] static inline uint16_t zbcd_to565(uint8_t r, uint8_t g, uint8_t b)
{
    unsigned rv = ((unsigned)r * 31u + 127u) / 255u;
    unsigned gv = ((unsigned)g * 63u + 127u) / 255u;
    unsigned bv = ((unsigned)b * 31u + 127u) / 255u;
    return (uint16_t)((rv << 11) | (gv << 5) | bv);
}

/* force_four selects the four-color palette even when c0 <= c1. */
[[maybe_unused]] static inline void zbcd_bc1_palette(uint16_t c0, uint16_t c1,
                                                     int force_four,
                                                     uint8_t pal[4][4])
{
    unsigned ch;
    zbcd_rgb565(c0, pal[0]);
    zbcd_rgb565(c1, pal[1]);
    pal[0][3] = 255;
    pal[1][3] = 255;
    if (force_four || c0 > c1) {
        for (ch = 0; ch < 3u; ch++) {
            unsigned a = pal[0][ch];
            unsigned b = pal[1][ch];
            pal[2][ch] = (uint8_t)((2u * a + b) / 3u);
            pal[3][ch] = (uint8_t)((a + 2u * b) / 3u);
        }
        pal[2][3] = 255;
        pal[3][3] = 255;
        return;
    }
    for (ch = 0; ch < 3u; ch++)
        pal[2][ch] = (uint8_t)(((unsigned)pal[0][ch] + pal[1][ch]) / 2u);
    pal[2][3] = 255;
    pal[3][0] = 0;
    pal[3][1] = 0;
    pal[3][2] = 0;
    pal[3][3] = 0;
}

[[maybe_unused]] static inline void zbcd_splat16(const uint8_t pal[4][4],
                                                 uint32_t bits, uint8_t rgba[64])
{
    unsigned i;
    for (i = 0; i < 16u; i++) {
        unsigned idx = (bits >> (2u * i)) & 3u;
        rgba[i * 4u] = pal[idx][0];
        rgba[i * 4u + 1u] = pal[idx][1];
        rgba[i * 4u + 2u] = pal[idx][2];
        rgba[i * 4u + 3u] = pal[idx][3];
    }
}

[[maybe_unused]] static inline void zbcd_bc4_palette(uint8_t a0, uint8_t a1,
                                                     uint8_t p[8])
{
    p[0] = a0;
    p[1] = a1;
    if (a0 > a1) {
        p[2] = (uint8_t)((6u * a0 + a1) / 7u);
        p[3] = (uint8_t)((5u * a0 + 2u * a1) / 7u);
        p[4] = (uint8_t)((4u * a0 + 3u * a1) / 7u);
        p[5] = (uint8_t)((3u * a0 + 4u * a1) / 7u);
        p[6] = (uint8_t)((2u * a0 + 5u * a1) / 7u);
        p[7] = (uint8_t)((a0 + 6u * a1) / 7u);
        return;
    }
    p[2] = (uint8_t)((4u * a0 + a1) / 5u);
    p[3] = (uint8_t)((3u * a0 + 2u * a1) / 5u);
    p[4] = (uint8_t)((2u * a0 + 3u * a1) / 5u);
    p[5] = (uint8_t)((a0 + 4u * a1) / 5u);
    p[6] = 0;
    p[7] = 255;
}

/* 48 index bits, texel 0 in the least significant bits. */
[[maybe_unused]] static inline unsigned zbcd_bc4_index(const uint8_t *idx,
                                                       unsigned texel)
{
    unsigned bit = texel * 3u;
    unsigned byte = bit >> 3;
    unsigned shift = bit & 7u;
    unsigned v = idx[byte];
    if (shift > 5u)
        v |= (unsigned)idx[byte + 1u] << 8;
    return (v >> shift) & 7u;
}

[[maybe_unused]] static inline int zbcd_overlap(const void *a, size_t an,
                                                const void *b, size_t bn)
{
    uintptr_t ua;
    uintptr_t ub;
    if (a == NULL || b == NULL || an == 0 || bn == 0)
        return 0;
    ua = (uintptr_t)a;
    ub = (uintptr_t)b;
    if (ua > UINTPTR_MAX - an || ub > UINTPTR_MAX - bn)
        return 1;
    if (ua <= ub)
        return ub < ua + an;
    return ua < ub + bn;
}

/* force_four is nonzero for the BC3 color tile. */
int zbcd_bc1_decode_mode(const uint8_t *block, uint8_t *rgba, int force_four);

#endif
