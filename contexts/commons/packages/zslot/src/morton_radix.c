/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: 3D Morton codes and a stable 8-bit LSD radix sort
 * (see include/zslot/zslot.h). */

#include "zslot/zslot.h"

#include <math.h>
#include <string.h>

/* ---- 3D Morton codes ------------------------------------------------ */

/* Binary-magic bit spread: each step separates adjacent blocks of
 * bits one level further until every bit sits 3 positions apart.
 * The XORed copies never overlap inside the mask, so each input
 * bit lands on exactly one output position (a pure permutation). */

/* Low 10 bits of n -> positions 0, 3, 6, ..., 27. */
static uint32_t spread10(uint32_t n)
{
    n &= 0x3ffu;
    n = (n ^ (n << 16)) & 0xff0000ffu;
    n = (n ^ (n << 8)) & 0x0300f00fu;
    n = (n ^ (n << 4)) & 0x030c30c3u;
    n = (n ^ (n << 2)) & 0x09249249u;
    return n;
}

/* Inverse of spread10: positions 0, 3, ..., 27 -> bits 0..9. */
static uint32_t compact10(uint32_t n)
{
    n &= 0x09249249u;
    n = (n ^ (n >> 2)) & 0x030c30c3u;
    n = (n ^ (n >> 4)) & 0x0300f00fu;
    n = (n ^ (n >> 8)) & 0xff0000ffu;
    n = (n ^ (n >> 16)) & 0x3ffu;
    return n;
}

/* Low 21 bits of n -> positions 0, 3, 6, ..., 60. */
static uint64_t spread21(uint64_t n)
{
    n &= 0x1fffffULL;
    n = (n ^ (n << 32)) & 0x001f00000000ffffULL;
    n = (n ^ (n << 16)) & 0x001f0000ff0000ffULL;
    n = (n ^ (n << 8)) & 0x100f00f00f00f00fULL;
    n = (n ^ (n << 4)) & 0x10c30c30c30c30c3ULL;
    n = (n ^ (n << 2)) & 0x1249249249249249ULL;
    return n;
}

/* Inverse of spread21: positions 0, 3, ..., 60 -> bits 0..20. */
static uint64_t compact21(uint64_t n)
{
    n &= 0x1249249249249249ULL;
    n = (n ^ (n >> 2)) & 0x10c30c30c30c30c3ULL;
    n = (n ^ (n >> 4)) & 0x100f00f00f00f00fULL;
    n = (n ^ (n >> 8)) & 0x001f0000ff0000ffULL;
    n = (n ^ (n >> 16)) & 0x001f00000000ffffULL;
    n = (n ^ (n >> 32)) & 0x1fffffULL;
    return n;
}

uint32_t zslot_morton3d_encode32(uint32_t x, uint32_t y, uint32_t z)
{
    return spread10(x) | (spread10(y) << 1) | (spread10(z) << 2);
}

void zslot_morton3d_decode32(uint32_t code, uint32_t *x, uint32_t *y,
                             uint32_t *z)
{
    if (x)
        *x = compact10(code);
    if (y)
        *y = compact10(code >> 1);
    if (z)
        *z = compact10(code >> 2);
}

uint64_t zslot_morton3d_encode64(uint32_t x, uint32_t y, uint32_t z)
{
    return spread21(x) | (spread21(y) << 1) | (spread21(z) << 2);
}

void zslot_morton3d_decode64(uint64_t code, uint32_t *x, uint32_t *y,
                             uint32_t *z)
{
    if (x)
        *x = (uint32_t)compact21(code);
    if (y)
        *y = (uint32_t)compact21(code >> 1);
    if (z)
        *z = (uint32_t)compact21(code >> 2);
}

/* 2^21 cells per axis. pos == max_b gives t == 1.0, which the clamp
 * folds into the last cell. */
#define QUANT_CELLS 2097152.0
#define QUANT_LAST 2097151.0

static bool quantize_axis(double p, double lo, double hi, uint32_t *cell)
{
    double span = hi - lo, offset = p - lo;
    /* A non-finite p or bound makes one of these non-finite, and so does
     * a finite box whose width overflows to +inf. */
    if (!isfinite(span) || span <= 0.0 || !isfinite(offset))
        return false;
    double t = offset / span;
    /* NaN fails both comparisons, so overflowed intermediates and
     * out-of-box positions are rejected the same way. */
    if (!(t >= 0.0 && t <= 1.0))
        return false;
    double scaled = floor(t * QUANT_CELLS);
    *cell = scaled > QUANT_LAST ? 2097151u : (uint32_t)scaled;
    return true;
}

bool zslot_morton3d_quantize(const double pos[3], const double min_b[3],
                             const double max_b[3], uint64_t *out_code)
{
    if (!pos || !min_b || !max_b || !out_code)
        return false;
    uint32_t cell[3];
    for (unsigned i = 0; i < 3u; i++) {
        if (!quantize_axis(pos[i], min_b[i], max_b[i], &cell[i]))
            return false;
    }
    *out_code = zslot_morton3d_encode64(cell[0], cell[1], cell[2]);
    return true;
}

/* ---- Stable radix sort ---------------------------------------------- */

/* One stable counting pass over the 8-bit digit of each key at
 * `shift`. Returns false, with `src` untouched, when every item
 * shares the same digit and the pass can be skipped. */
static bool radix_pass(const struct zslot_sort_item *src,
                       struct zslot_sort_item *dst, size_t count,
                       unsigned shift)
{
    size_t counts[256] = {0};
    for (size_t i = 0; i < count; i++)
        counts[(src[i].key >> shift) & 0xffu]++;
    if (counts[(src[0].key >> shift) & 0xffu] == count)
        return false;
    size_t sum = 0;
    for (unsigned digit = 0; digit < 256u; digit++) {
        size_t c = counts[digit];
        counts[digit] = sum;
        sum += c;
    }
    for (size_t i = 0; i < count; i++)
        dst[counts[(src[i].key >> shift) & 0xffu]++] = src[i];
    return true;
}

bool zslot_radix_sort64(struct zslot_sort_item *items,
                         struct zslot_sort_item *scratch, size_t count)
{
    if (count == 0)
        return true;
    if (!items || !scratch || items == scratch)
        return false;
    struct zslot_sort_item *cur = items, *other = scratch;
    for (unsigned pass = 0; pass < 8u; pass++) {
        if (!radix_pass(cur, other, count, pass * 8u))
            continue;
        struct zslot_sort_item *swapped = cur;
        cur = other;
        other = swapped;
    }
    /* An odd number of real passes leaves the result in scratch. */
    if (cur != items)
        memcpy(items, cur, count * sizeof(*items));
    return true;
}
