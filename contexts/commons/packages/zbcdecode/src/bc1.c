/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * BC1 tile decoder and bounding-box encoder.
 */
#include "zbcd_internal.h"

static uint16_t zbd_load_u16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t zbd_load_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void zbd_store_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void zbd_store_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* 5-bit channels replicate with (v << 3) | (v >> 2).
 * The 6-bit channel replicates with (v << 2) | (v >> 4). */
static void zbd_rgb565(uint16_t c, uint8_t rgb[3])
{
    unsigned r = (c >> 11) & 31u;
    unsigned g = (c >> 5) & 63u;
    unsigned b = c & 31u;
    rgb[0] = (uint8_t)((r << 3) | (r >> 2));
    rgb[1] = (uint8_t)((g << 2) | (g >> 4));
    rgb[2] = (uint8_t)((b << 3) | (b >> 2));
}

static uint16_t zbd_to565(uint8_t r, uint8_t g, uint8_t b)
{
    unsigned rv = ((unsigned)r * 31u + 127u) / 255u;
    unsigned gv = ((unsigned)g * 63u + 127u) / 255u;
    unsigned bv = ((unsigned)b * 31u + 127u) / 255u;
    return (uint16_t)((rv << 11) | (gv << 5) | bv);
}

static void zbd_bc1_palette(uint16_t c0, uint16_t c1, int force_four,
                            uint8_t pal[4][4])
{
    unsigned ch;
    zbd_rgb565(c0, pal[0]);
    zbd_rgb565(c1, pal[1]);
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

static void zbd_splat16(const uint8_t pal[4][4], uint32_t bits, uint8_t rgba[64])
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

int zbd_bc1_decode(const uint8_t *block, uint8_t *rgba, int force_four)
{
    uint16_t c0;
    uint16_t c1;
    uint32_t bits;
    uint8_t pal[4][4];
    if (!block || !rgba)
        return ZBCDECODE_ERR_NULL;
    c0 = zbd_load_u16(block);
    c1 = zbd_load_u16(block + 2);
    bits = zbd_load_u32(block + 4);
    zbd_bc1_palette(c0, c1, force_four, pal);
    zbd_splat16(pal, bits, rgba);
    return ZBCDECODE_OK;
}

int zbcdecode_decode_bc1_block(const uint8_t *block, uint8_t *rgba)
{
    return zbd_bc1_decode(block, rgba, 0);
}

static void zbd_bbox_rgb(const uint8_t *rgba, uint8_t lo[3], uint8_t hi[3])
{
    unsigned c;
    for (c = 0; c < 3u; c++) {
        unsigned i;
        unsigned mn = rgba[c];
        unsigned mx = mn;
        for (i = 1u; i < 16u; i++) {
            unsigned v = rgba[i * 4u + c];
            if (v < mn)
                mn = v;
            if (v > mx)
                mx = v;
        }
        lo[c] = (uint8_t)mn;
        hi[c] = (uint8_t)mx;
    }
}

/* Four opaque colors require the first endpoint to be strictly greater. */
static void zbd_order565(uint16_t *c0, uint16_t *c1)
{
    uint16_t a = *c0;
    uint16_t b = *c1;
    uint16_t t;
    if (a == b) {
        if (a > 0)
            b = (uint16_t)(a - 1u);
        else
            a = 1u;
    }
    if (a < b) {
        t = a;
        a = b;
        b = t;
    }
    *c0 = a;
    *c1 = b;
}

static unsigned zbd_dist(const uint8_t *pal, const uint8_t *px)
{
    int dr = (int)pal[0] - (int)px[0];
    int dg = (int)pal[1] - (int)px[1];
    int db = (int)pal[2] - (int)px[2];
    return (unsigned)(dr * dr + dg * dg + db * db);
}

static unsigned zbd_best4(const uint8_t pal[4][4], const uint8_t *px)
{
    unsigned i;
    unsigned best = 0;
    unsigned best_e = 0xffffffffu;
    for (i = 0; i < 4u; i++) {
        unsigned err = zbd_dist(pal[i], px);
        if (err < best_e) {
            best_e = err;
            best = i;
        }
    }
    return best;
}

int zbcdecode_encode_bc1_block(const uint8_t *rgba, uint8_t *block)
{
    uint8_t lo[3];
    uint8_t hi[3];
    uint8_t pal[4][4];
    uint16_t c0;
    uint16_t c1;
    uint32_t bits = 0;
    unsigned i;
    if (!rgba || !block)
        return ZBCDECODE_ERR_NULL;
    zbd_bbox_rgb(rgba, lo, hi);
    c0 = zbd_to565(hi[0], hi[1], hi[2]);
    c1 = zbd_to565(lo[0], lo[1], lo[2]);
    zbd_order565(&c0, &c1);
    zbd_bc1_palette(c0, c1, 0, pal);
    for (i = 0; i < 16u; i++) {
        unsigned idx = zbd_best4(pal, rgba + (size_t)i * 4u);
        bits |= (uint32_t)idx << (2u * i);
    }
    zbd_store_u16(block, c0);
    zbd_store_u16(block + 2, c1);
    zbd_store_u32(block + 4, bits);
    return ZBCDECODE_OK;
}
