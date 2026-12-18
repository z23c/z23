/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zri_internal.h"
#include <string.h>

struct zrs_width {
    unsigned key_bytes; /* morton digits, after the four id digits */
    uint64_t mask; /* the bits of morton that count */
};

/* Digit d of the composite key (morton, id), least significant first. */
static unsigned zrs_digit(const struct zradidx_entry *e, unsigned d, const struct zrs_width *w)
{
    if (d < 4) return (unsigned)(e->id >> (8 * d)) & 255u;
    return (unsigned)((e->morton & w->mask) >> (8 * (d - 4))) & 255u;
}

/* One stable pass: a 256-bucket histogram, exclusive prefix sums, then an
   ordered scatter that keeps equal digits in input order. */
static void zrs_pass(const struct zradidx_entry *from, struct zradidx_entry *to, uint32_t count,
                     unsigned d, const struct zrs_width *w)
{
    uint32_t prefix[256] = {0};
    uint32_t sum = 0;
    for (uint32_t i = 0; i < count; ++i) ++prefix[zrs_digit(&from[i], d, w)];
    for (unsigned b = 0; b < 256; ++b) {
        uint32_t held = prefix[b];
        prefix[b] = sum;
        sum += held;
    }
    for (uint32_t i = 0; i < count; ++i) to[prefix[zrs_digit(&from[i], d, w)]++] = from[i];
}

static void zrs_measure(struct zrs_width *w, unsigned bits)
{
    w->key_bytes = (bits + 7) / 8;
    w->mask = bits >= 64 ? UINT64_MAX : (UINT64_C(1) << bits) - 1;
}

bool zradidx_radix_sort(struct zradidx_entry *entries, uint32_t count, unsigned bits,
                        struct zradidx_entry *temp, uint32_t temp_capacity)
{
    struct zrs_width w;
    size_t bytes;
    struct zradidx_entry *from = entries, *to = temp;
    if (!count) return true;
    if (!entries || !temp || !bits || bits > 64 || temp_capacity < count) return false;
    if (count > ZRADIDX_MAX_OBJECTS) return false;
    bytes = count * sizeof *entries;
    if (!zri_disjoint(entries, bytes, temp, bytes)) return false;
    zrs_measure(&w, bits);
    for (unsigned d = 0; d < 4 + w.key_bytes; ++d) {
        struct zradidx_entry *swap = from;
        zrs_pass(from, to, count, d, &w);
        from = to;
        to = swap;
    }
    if (from != entries) memcpy(entries, from, bytes);
    return true;
}
