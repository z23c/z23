/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zinterval_internal.h"

struct zi_frame {
    uint32_t node, lo, hi; /* tree node and the row positions [lo, hi) below it */
};

/* First axis-0 row position whose minimum exceeds hi. The row is sorted,
 * so every interval that can touch hi starts before this position. */
static uint32_t zi_upper(const struct zinterval *ix, float hi)
{
    uint32_t lo = 0, hi_pos = ix->live;
    while (lo < hi_pos) {
        uint32_t mid = lo + (hi_pos - lo) / 2;
        if (ix->slots[ix->order[mid]].min[0] > hi)
            hi_pos = mid;
        else
            lo = mid + 1;
    }
    return lo;
}

bool zi_hits_box(const struct zinterval *ix, uint32_t index, const struct zinterval_box *q)
{
    const struct zinterval_slot *slot = &ix->slots[index];
    uint32_t k;
    for (k = 0; k < ix->dims; ++k)
        if (slot->min[k] > q->max[k] || slot->max[k] < q->min[k])
            return false;
    return true;
}

/* Walk the tree for every entry that starts at or before q.max[0] and
 * reaches q.min[0] on x, then apply the full box test. Leaves come in row
 * order. Each hit is counted and, when out is given, stored. The walk uses
 * no recursion: at most one node per level waits on the stack. */
static void zi_stab(const struct zinterval *ix, const struct zinterval_box *q,
                    zinterval_handle *out, uint32_t *n)
{
    struct zi_frame stack[ZI_STACK];
    uint32_t upper = zi_upper(ix, q->max[0]);
    int sp = 0;
    if (ix->live == 0)
        return;
    stack[sp++] = (struct zi_frame){ 1, 0, ix->span };
    while (sp > 0) {
        struct zi_frame f = stack[--sp];
        uint32_t mid;
        if (f.lo >= upper || ix->tree[f.node] < q->min[0])
            continue;
        if (f.hi - f.lo == 1) {
            uint32_t entry = ix->order[f.lo];
            if (zi_hits_box(ix, entry, q)) {
                if (out)
                    out[*n] = zi_handle(ix, entry);
                *n += 1;
            }
            continue;
        }
        mid = f.lo + (f.hi - f.lo) / 2;
        stack[sp++] = (struct zi_frame){ 2 * f.node + 1, mid, f.hi };
        stack[sp++] = (struct zi_frame){ 2 * f.node, f.lo, mid };
    }
}

static enum zinterval_status zi_query(struct zinterval *ix, const struct zinterval_box *q,
                                      zinterval_handle *out, uint32_t out_cap, uint32_t *count)
{
    enum zinterval_status guard;
    uint32_t total = 0;
    if (!ix || !count || (!out && out_cap) || !zi_box_ok(ix->dims, q))
        return ZINTERVAL_E_ARG;
    guard = zi_out_ok(ix, out, (size_t)out_cap * sizeof *out, count);
    if (guard != ZINTERVAL_OK)
        return guard;
    zi_prepare(ix);
    /* Count first. A NULL output only counts; otherwise the output is
     * written only once it is known to fit, so an overflow can never leave
     * a partial result behind. */
    zi_stab(ix, q, NULL, &total);
    *count = total;
    if (!out)
        return ZINTERVAL_OK;
    if (total > out_cap)
        return ZINTERVAL_E_OVERFLOW;
    uint32_t written = 0;
    zi_stab(ix, q, out, &written);
    zi_heapsort((uint64_t *)(void *)out, written, 1, zi_less_handle);
    return ZINTERVAL_OK;
}

enum zinterval_status zinterval_query_box(struct zinterval *ix, struct zinterval_box box,
                                          zinterval_handle *out, uint32_t out_cap,
                                          uint32_t *count)
{
    return zi_query(ix, &box, out, out_cap, count);
}

enum zinterval_status zinterval_query_point(struct zinterval *ix, const float point[3],
                                            zinterval_handle *out, uint32_t out_cap,
                                            uint32_t *count)
{
    struct zinterval_box q = {{ 0.0f, 0.0f, 0.0f }, { 0.0f, 0.0f, 0.0f }};
    uint32_t a;
    if (!ix || !point)
        return ZINTERVAL_E_ARG;
    for (a = 0; a < ix->dims; ++a)
        q.min[a] = q.max[a] = point[a];
    return zi_query(ix, &q, out, out_cap, count);
}
