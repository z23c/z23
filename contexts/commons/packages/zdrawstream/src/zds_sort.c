/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrawstream/zdrawstream.h"

#include <string.h>

enum { RADIX_BYTES = 8, BYTE_VALUES = 256 };

uint64_t zds_sort_rank(zds_key key)
{
    const uint64_t blend = (key >> 56) & 3;
    if (!blend)
        return key;

    const uint64_t opaque_span = UINT64_C(1) << 56;
    const uint64_t state = (key >> 28) & ZDS_DEPTH_MAX;
    const uint64_t far_first = ZDS_DEPTH_MAX - (key & ZDS_DEPTH_MAX);
    const uint64_t pass_layer = key & (UINT64_C(63) << 58);

    /* Reserve one 56-bit interval for opaque and interleave the three
     * transparent modes by depth and state in the other three intervals. */
    return pass_layer | (opaque_span + 3 * ((far_first << 28) | state) + blend - 1);
}

static unsigned digit(uint64_t rank, unsigned byte)
{
    return (unsigned)((rank >> (byte * 8)) & 255);
}

static void scatter(const zds_draw_item *src, zds_draw_item *dst, size_t count,
                    unsigned byte, size_t offsets[BYTE_VALUES])
{
    size_t prefix = 0;
    for (unsigned value = 0; value < BYTE_VALUES; ++value) {
        const size_t frequency = offsets[value];
        offsets[value] = prefix;
        prefix += frequency;
    }

    for (size_t i = 0; i < count; ++i) {
        const unsigned value = digit(zds_sort_rank(src[i].key), byte);
        dst[offsets[value]++] = src[i];
    }
}

bool zds_sort(zds_draw_item *items, size_t count,
              zds_draw_item *scratch, size_t scratch_capacity)
{
    if ((count && !items) || count > SIZE_MAX / sizeof(*items))
        return false;
    if (count < 2)
        return true;
    if (!scratch || items == scratch || scratch_capacity < count)
        return false;

    size_t hist[RADIX_BYTES][BYTE_VALUES] = {0};
    const uint64_t first = zds_sort_rank(items[0].key);
    uint64_t varying = 0;
    for (size_t i = 0; i < count; ++i) {
        const uint64_t rank = zds_sort_rank(items[i].key);
        varying |= first ^ rank;
        for (unsigned byte = 0; byte < RADIX_BYTES; ++byte)
            ++hist[byte][digit(rank, byte)];
    }

    zds_draw_item *src = items;
    zds_draw_item *dst = scratch;
    for (unsigned byte = 0; byte < RADIX_BYTES; ++byte) {
        if (digit(varying, byte)) {
            scatter(src, dst, count, byte, hist[byte]);
            zds_draw_item *swap = src;
            src = dst;
            dst = swap;
        }
    }
    if (src != items)
        memcpy(items, src, count * sizeof(*items));
    return true;
}
