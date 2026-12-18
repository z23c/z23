/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zinterval_internal.h"

/* Closed boxes overlap when every used axis overlaps; touching counts. */
static bool zi_overlaps(const struct zinterval *ix, uint32_t a, uint32_t b)
{
    const struct zinterval_slot *x = &ix->slots[a], *y = &ix->slots[b];
    uint32_t k;
    for (k = 0; k < ix->dims; ++k)
        if (x->min[k] > y->max[k] || x->max[k] < y->min[k])
            return false;
    return true;
}

/* Sweep one sorted row. Every entry after i whose minimum lies within the
 * reach of i is a candidate; the row order lets the scan stop at the first
 * entry that starts too late, and the full box test prunes the rest. Each
 * found pair is counted and, when out is given, stored with a < b. */
static uint64_t zi_sweep(const struct zinterval *ix, uint32_t axis, struct zinterval_pair *out,
                         uint32_t out_cap)
{
    const uint32_t *row = ix->order + (size_t)axis * ix->cap;
    const struct zinterval_slot *slots = ix->slots;
    uint32_t i, j;
    uint64_t written = 0;
    for (i = 0; i < ix->live; ++i) {
        uint32_t a = row[i];
        zinterval_handle ha = zi_handle(ix, a);
        float reach = slots[a].max[axis];
        for (j = i + 1; j < ix->live; ++j) {
            uint32_t b = row[j];
            zinterval_handle hb;
            if (slots[b].min[axis] > reach)
                break;
            if (!zi_overlaps(ix, a, b))
                continue;
            if (out && written < out_cap) {
                hb = zi_handle(ix, b);
                out[written] = ha < hb ? (struct zinterval_pair){ ha, hb }
                                       : (struct zinterval_pair){ hb, ha };
            }
            ++written;
        }
    }
    return written;
}

enum zinterval_status zinterval_pairs(struct zinterval *ix, struct zinterval_pair *out,
                                      uint32_t out_cap, uint32_t *count)
{
    enum zinterval_status guard;
    uint32_t axis;
    if (!ix || !count || (!out && out_cap))
        return ZINTERVAL_E_ARG;
    guard = zi_out_ok(ix, out, (size_t)out_cap * sizeof *out, count);
    if (guard != ZINTERVAL_OK)
        return guard;
    zi_prepare(ix);
    axis = zi_pick_axis(ix);
    /* Count first. A NULL output only counts; otherwise the output is
     * written only once it is known to fit, so an overflow can never leave
     * a partial result behind. */
    uint64_t total = zi_sweep(ix, axis, NULL, 0);
    if (total > UINT32_MAX) {
        *count = UINT32_MAX;
        return ZINTERVAL_E_OVERFLOW;
    }
    *count = (uint32_t)total;
    if (!out)
        return ZINTERVAL_OK;
    if (total > out_cap)
        return ZINTERVAL_E_OVERFLOW;
    if (zi_sweep(ix, axis, out, out_cap) != total)
        return ZINTERVAL_E_OVERFLOW;
    zi_heapsort((uint64_t *)(void *)out, (uint32_t)total, 2, zi_less_pair);
    return ZINTERVAL_OK;
}
