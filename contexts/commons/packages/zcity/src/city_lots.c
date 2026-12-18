/* SPDX-License-Identifier: Apache-2.0 */
#include "zcity_internal.h"

/* Bisect the number of frontages, carrying any odd millimeters into
 * the right child. All leaves have floor or ceil of the mean width. */
static bool split(const struct zcity_layout_cfg *c, struct zcity_layout *out,
                  struct zcity_lot lot, uint32_t n)
{
    if (n == 1) {
        if (!zcity_mass(c, out, &lot)) return false;
        out->lots[out->lot_count++] = lot;
        return true;
    }
    struct zcity_lot left = lot;
    uint64_t span = lot.max_x - lot.min_x;
    left.max_x = lot.min_x + (uint32_t)(span * (n / 2) / n);
    lot.min_x = left.max_x;
    return split(c, out, left, n / 2) && split(c, out, lot, n - n / 2);
}

bool zcity_subdivide(const struct zcity_layout_cfg *c, struct zcity_layout *out,
                     uint32_t block)
{
    struct zcity_block *b = &out->plan.blocks[block];
    uint32_t span = b->max_x - b->min_x;
    uint32_t n = 1 + (span - 1) / (uint32_t)c->max_lot_w;
    uint32_t pad = 2 * (uint32_t)c->setback_mm;
    uint32_t depth = b->max_z - b->min_z;
    if (n > (out->lot_cap - out->lot_count) / 2 || span / n < c->min_lot_w
        || span / n < pad + 2 || depth / 2 < pad + 3) return false;
    b->parcel_count = 2 * n;
    uint32_t mid = b->min_z + depth / 2;
    struct zcity_lot band = {.block_id = block, .min_x = b->min_x, .max_x = b->max_x,
                             .min_z = b->min_z, .max_z = mid, .front = ZCITY_NORTH};
    if (!split(c, out, band, n)) return false;
    band.min_z = mid;
    band.max_z = b->max_z;
    band.front = ZCITY_SOUTH;
    return split(c, out, band, n);
}
