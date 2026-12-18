/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspatialidx_internal.h"

#include <string.h>

enum { ZSI_DIGITS = 256, ZSI_DIGIT_BITS = 8 };

/* ---------- Morton codec ---------- */

/* Lifts a copy of the bits by one block width; the mask keeps one copy of
 * each bit. Repeated with halving widths, the gaps grow until bits are three
 * apart. */
static uint64_t zsi_lift(uint64_t x, unsigned bits, uint64_t mask)
{
    return (x | (x << bits)) & mask;
}

/* Reverse step: folds each remaining bit down to its packed place. */
static uint64_t zsi_fold(uint64_t x, unsigned bits, uint64_t mask)
{
    return (x ^ (x >> bits)) & mask;
}

uint64_t zsi_spread(uint32_t v)
{
    uint64_t x = v & ZSPATIALIDX_CELL_MAX;
    x = zsi_lift(x, 32, UINT64_C(0x1f00000000ffff));
    x = zsi_lift(x, 16, UINT64_C(0x1f0000ff0000ff));
    x = zsi_lift(x, 8, UINT64_C(0x100f00f00f00f00f));
    x = zsi_lift(x, 4, UINT64_C(0x10c30c30c30c30c3));
    return zsi_lift(x, 2, UINT64_C(0x1249249249249249));
}

uint32_t zsi_compact(uint64_t v)
{
    v &= UINT64_C(0x1249249249249249);
    v = zsi_fold(v, 2, UINT64_C(0x10c30c30c30c30c3));
    v = zsi_fold(v, 4, UINT64_C(0x100f00f00f00f00f));
    v = zsi_fold(v, 8, UINT64_C(0x1f0000ff0000ff));
    v = zsi_fold(v, 16, UINT64_C(0x1f00000000ffff));
    return (uint32_t)zsi_fold(v, 32, UINT64_C(0x1fffff));
}

/* ---------- cells ---------- */

bool zspatialidx_cell_valid(struct zspatialidx_cell cell)
{
    return cell.x <= ZSPATIALIDX_CELL_MAX && cell.y <= ZSPATIALIDX_CELL_MAX &&
           cell.z <= ZSPATIALIDX_CELL_MAX;
}

uint64_t zspatialidx_encode(struct zspatialidx_cell cell)
{
    uint64_t x = zsi_spread(cell.x);
    uint64_t y = zsi_spread(cell.y);
    uint64_t z = zsi_spread(cell.z);
    return x | (y << 1) | (z << 2);
}

struct zspatialidx_cell zspatialidx_decode(uint64_t code)
{
    struct zspatialidx_cell cell = {
        zsi_compact(code), zsi_compact(code >> 1), zsi_compact(code >> 2)
    };
    return cell;
}

/* ---------- storage checks ---------- */

bool zsi_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t pa = (uintptr_t)a, pb = (uintptr_t)b;
    return pa < pb + b_bytes && pb < pa + a_bytes;
}

/* ---------- radix sort ---------- */

static unsigned zsi_digit(uint64_t code, unsigned shift)
{
    return (unsigned)((code >> shift) & (ZSI_DIGITS - 1));
}

/* One stable counting pass over the eight code bits at shift. Returns false
 * for an identity pass, which has every entry in one digit and moves nothing;
 * otherwise dst now holds the entries. */
static bool zsi_radix_pass(const struct zspatialidx_entry *src,
                           struct zspatialidx_entry *dst, uint32_t count,
                           unsigned shift)
{
    uint32_t hist[ZSI_DIGITS] = {0};
    uint32_t start[ZSI_DIGITS];
    bool identity = true;
    uint32_t sum = 0;
    for (uint32_t i = 0; i < count; ++i)
        ++hist[zsi_digit(src[i].morton_code, shift)];
    for (unsigned d = 0; d < ZSI_DIGITS; ++d) {
        start[d] = sum;
        sum += hist[d];
        identity = identity && (hist[d] == 0 || hist[d] == count);
    }
    if (identity)
        return false;
    for (uint32_t i = 0; i < count; ++i) {
        unsigned d = zsi_digit(src[i].morton_code, shift);
        memcpy(&dst[start[d]++], &src[i], sizeof *src);
    }
    return true;
}

bool zspatialidx_sort(struct zspatialidx_entry *entries, uint32_t entries_cap,
                      struct zspatialidx_entry *scratch, uint32_t scratch_cap,
                      uint32_t count)
{
    if (!count)
        return true;
    size_t bytes = (size_t)count * sizeof *entries;
    if (count > entries_cap || count > scratch_cap || !entries || !scratch ||
        zsi_overlap(entries, bytes, scratch, bytes))
        return false;

    /* Passes ping-pong between the arrays; src follows the current data. */
    struct zspatialidx_entry *src = entries;
    for (unsigned shift = 0; shift < 64; shift += ZSI_DIGIT_BITS) {
        struct zspatialidx_entry *dst = src == entries ? scratch : entries;
        if (zsi_radix_pass(src, dst, count, shift))
            src = dst;
    }
    if (src != entries)
        memcpy(entries, src, bytes);
    return true;
}

/* ---------- range lookup ---------- */

uint32_t zsi_search(const struct zspatialidx_entry *entries, uint32_t first,
                    uint32_t last, uint64_t key, bool above)
{
    uint32_t lo = first, hi = last;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        uint64_t code = entries[mid].morton_code;
        if (code < key || (above && code == key))
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

bool zspatialidx_range(const struct zspatialidx_index *index, uint64_t lo,
                       uint64_t hi, uint32_t *begin, uint32_t *end)
{
    if (!index || !begin || !end || (!index->entries && index->count))
        return false;
    *begin = zsi_search(index->entries, 0, index->count, lo, false);
    *end = lo <= hi ? zsi_search(index->entries, 0, index->count, hi, true) : *begin;
    return true;
}

/* ---------- neighbors ---------- */

/* Places code among the ascending codes[0, n) and returns n + 1. */
static uint32_t zsi_insert_sorted(uint64_t *codes, uint32_t n, uint64_t code)
{
    uint32_t i = n;
    while (i > 0 && codes[i - 1] > code) {
        codes[i] = codes[i - 1];
        --i;
    }
    codes[i] = code;
    return n + 1;
}

static uint32_t zsi_neighbor_codes(struct zspatialidx_cell cell,
                                   uint64_t codes[ZSPATIALIDX_NEIGHBORS])
{
    uint32_t n = 0;
    for (uint32_t dz = 0; dz < 3; ++dz)
        for (uint32_t dy = 0; dy < 3; ++dy)
            for (uint32_t dx = 0; dx < 3; ++dx) {
                /* Offsets 0, 1 and 2 step down, hold and step up; a step past
                 * an axis end wraps out of the domain. */
                struct zspatialidx_cell at = {
                    cell.x + dx - 1, cell.y + dy - 1, cell.z + dz - 1
                };
                if ((dx == 1 && dy == 1 && dz == 1) ||
                    !zspatialidx_cell_valid(at))
                    continue;
                n = zsi_insert_sorted(codes, n, zspatialidx_encode(at));
            }
    return n;
}

uint32_t zspatialidx_neighbors(struct zspatialidx_cell cell, uint64_t *out,
                               uint32_t out_cap)
{
    uint64_t codes[ZSPATIALIDX_NEIGHBORS];
    /* A round trip reduces the cell to the domain. */
    struct zspatialidx_cell at = zspatialidx_decode(zspatialidx_encode(cell));
    uint32_t n = zsi_neighbor_codes(at, codes);
    if (out)
        for (uint32_t i = 0; i < n && i < out_cap; ++i)
            out[i] = codes[i];
    return n;
}
