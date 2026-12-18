/* SPDX-License-Identifier: Apache-2.0
 *
 * BC1 tile decoder and opaque reference encoder.
 */
#include "zbcd_internal.h"

int zbcd_bc1_decode_mode(const uint8_t *block, uint8_t *rgba, int force_four)
{
    uint16_t c0;
    uint16_t c1;
    uint32_t bits;
    uint8_t pal[4][4];
    if (!block || !rgba)
        return ZBCDEC_ERR_NULL;
    c0 = zbcd_load_u16(block);
    c1 = zbcd_load_u16(block + 2);
    bits = zbcd_load_u32(block + 4);
    zbcd_bc1_palette(c0, c1, force_four, pal);
    zbcd_splat16(pal, bits, rgba);
    return ZBCDEC_OK;
}

int zbcdec_decode_bc1_block(const uint8_t *block, uint8_t *rgba)
{
    return zbcd_bc1_decode_mode(block, rgba, 0);
}

static void zbcd_pick_ends(const uint8_t *rgba, uint8_t lo[3], uint8_t hi[3])
{
    unsigned i;
    unsigned i_lo = 0;
    unsigned i_hi = 0;
    unsigned lum_lo = (unsigned)rgba[0] + rgba[1] + rgba[2];
    unsigned lum_hi = lum_lo;
    for (i = 1; i < 16u; i++) {
        unsigned L = (unsigned)rgba[i * 4u] + rgba[i * 4u + 1u] +
                     rgba[i * 4u + 2u];
        if (L < lum_lo) {
            lum_lo = L;
            i_lo = i;
        }
        if (L > lum_hi) {
            lum_hi = L;
            i_hi = i;
        }
    }
    lo[0] = rgba[i_lo * 4u];
    lo[1] = rgba[i_lo * 4u + 1u];
    lo[2] = rgba[i_lo * 4u + 2u];
    hi[0] = rgba[i_hi * 4u];
    hi[1] = rgba[i_hi * 4u + 1u];
    hi[2] = rgba[i_hi * 4u + 2u];
}

static void zbcd_force_opaque(uint16_t *c0, uint16_t *c1)
{
    uint16_t a = *c0;
    uint16_t b = *c1;
    uint16_t t;
    if (a == b) {
        if (a > 0)
            b = (uint16_t)(a - 1u);
        else
            a = 1;
    }
    if (a < b) {
        t = a;
        a = b;
        b = t;
    }
    *c0 = a;
    *c1 = b;
}

static unsigned zbcd_dist(const uint8_t *pal, const uint8_t *px)
{
    int dr = (int)pal[0] - (int)px[0];
    int dg = (int)pal[1] - (int)px[1];
    int db = (int)pal[2] - (int)px[2];
    return (unsigned)(dr * dr + dg * dg + db * db);
}

static unsigned zbcd_best(const uint8_t pal[4][4], const uint8_t *px)
{
    unsigned i;
    unsigned best = 0;
    unsigned best_e = 0xffffffffu;
    for (i = 0; i < 4u; i++) {
        unsigned err = zbcd_dist(pal[i], px);
        if (err < best_e) {
            best_e = err;
            best = i;
        }
    }
    return best;
}

int zbcdec_encode_bc1_block(const uint8_t *rgba, uint8_t *block)
{
    uint8_t lo[3];
    uint8_t hi[3];
    uint8_t pal[4][4];
    uint16_t c0;
    uint16_t c1;
    uint32_t bits = 0;
    unsigned i;
    if (!rgba || !block)
        return ZBCDEC_ERR_NULL;
    zbcd_pick_ends(rgba, lo, hi);
    c0 = zbcd_to565(hi[0], hi[1], hi[2]);
    c1 = zbcd_to565(lo[0], lo[1], lo[2]);
    zbcd_force_opaque(&c0, &c1);
    zbcd_bc1_palette(c0, c1, 0, pal);
    for (i = 0; i < 16u; i++) {
        unsigned idx = zbcd_best(pal, rgba + (size_t)i * 4u);
        bits |= (uint32_t)idx << (2u * i);
    }
    zbcd_store_u16(block, c0);
    zbcd_store_u16(block + 2, c1);
    zbcd_store_u32(block + 4, bits);
    return ZBCDEC_OK;
}
