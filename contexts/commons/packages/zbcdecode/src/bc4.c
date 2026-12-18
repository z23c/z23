/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * BC4 UNORM and SNORM tiles, plus the UNORM bounding-box encoder.
 */
#include "zbcdecode/zbcdecode.h"

#include <string.h>

static unsigned zbd_idx3(const uint8_t *idx, unsigned texel)
{
    unsigned bit = texel * 3u;
    unsigned byte = bit >> 3;
    unsigned shift = bit & 7u;
    unsigned v = idx[byte];
    if (shift > 5u)
        v |= (unsigned)idx[byte + 1u] << 8;
    return (v >> shift) & 7u;
}

static void zbd_unorm_palette(unsigned a0, unsigned a1, uint8_t p[8])
{
    unsigned i;
    p[0] = (uint8_t)a0;
    p[1] = (uint8_t)a1;
    if (a0 > a1) {
        for (i = 1u; i <= 6u; i++)
            p[i + 1u] = (uint8_t)((a0 * (7u - i) + a1 * i) / 7u);
        return;
    }
    for (i = 1u; i <= 4u; i++)
        p[i + 1u] = (uint8_t)((a0 * (5u - i) + a1 * i) / 5u);
    p[6] = 0;
    p[7] = 255;
}

static int zbd_snorm_end(uint8_t b)
{
    int v = b < 128u ? (int)b : (int)b - 256;
    if (v < -127)
        v = -127;
    return v;
}

static void zbd_snorm_palette(int a0, int a1, int p[8])
{
    int i;
    p[0] = a0;
    p[1] = a1;
    if (a0 > a1) {
        for (i = 1; i <= 6; i++)
            p[i + 1] = (a0 * (7 - i) + a1 * i) / 7;
        return;
    }
    for (i = 1; i <= 4; i++)
        p[i + 1] = (a0 * (5 - i) + a1 * i) / 5;
    p[6] = -127;
    p[7] = 127;
}

int zbcdecode_decode_bc4_block(const uint8_t *block, uint8_t *channel)
{
    uint8_t pal[8];
    unsigned i;
    if (!block || !channel)
        return ZBCDECODE_ERR_NULL;
    zbd_unorm_palette(block[0], block[1], pal);
    for (i = 0; i < 16u; i++)
        channel[i] = pal[zbd_idx3(block + 2, i)];
    return ZBCDECODE_OK;
}

int zbcdecode_decode_bc4_snorm_block(const uint8_t *block, int8_t *channel)
{
    int pal[8];
    unsigned i;
    if (!block || !channel)
        return ZBCDECODE_ERR_NULL;
    zbd_snorm_palette(zbd_snorm_end(block[0]), zbd_snorm_end(block[1]), pal);
    for (i = 0; i < 16u; i++)
        channel[i] = (int8_t)pal[zbd_idx3(block + 2, i)];
    return ZBCDECODE_OK;
}

static unsigned zbd_absdiff(unsigned a, unsigned b)
{
    if (a > b)
        return a - b;
    return b - a;
}

static unsigned zbd_best8(const uint8_t pal[8], uint8_t v)
{
    unsigned i;
    unsigned best = 0;
    unsigned best_e = 0xffffffffu;
    for (i = 0; i < 8u; i++) {
        unsigned d = zbd_absdiff(pal[i], v);
        if (d * d < best_e) {
            best_e = d * d;
            best = i;
        }
    }
    return best;
}

static void zbd_store_idx3(uint8_t *idx, unsigned texel, unsigned value)
{
    unsigned bit = texel * 3u;
    unsigned byte = bit >> 3;
    unsigned shift = bit & 7u;
    unsigned cur = idx[byte];
    if (shift > 5u)
        cur |= (unsigned)idx[byte + 1u] << 8;
    cur &= ~(7u << shift);
    cur |= (value & 7u) << shift;
    idx[byte] = (uint8_t)cur;
    if (shift > 5u)
        idx[byte + 1u] = (uint8_t)(cur >> 8);
}

int zbcdecode_encode_bc4_block(const uint8_t *channel, uint8_t *block)
{
    unsigned i;
    unsigned mn;
    unsigned mx;
    uint8_t pal[8];
    if (!channel || !block)
        return ZBCDECODE_ERR_NULL;
    mn = channel[0];
    mx = mn;
    for (i = 1u; i < 16u; i++) {
        if (channel[i] < mn)
            mn = channel[i];
        if (channel[i] > mx)
            mx = channel[i];
    }
    block[0] = (uint8_t)mx;
    block[1] = (uint8_t)mn;
    memset(block + 2, 0, 6);
    zbd_unorm_palette(mx, mn, pal);
    for (i = 0; i < 16u; i++)
        zbd_store_idx3(block + 2, i, zbd_best8(pal, channel[i]));
    return ZBCDECODE_OK;
}
