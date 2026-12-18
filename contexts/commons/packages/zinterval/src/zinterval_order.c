/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zinterval_internal.h"

#include <math.h>

/* ---- sorted axis rows ---- */

/* True when entry a sorts before entry b along axis: lower minimum first,
 * then lower handle. The handle breaks every tie, so the row order depends
 * only on the current boxes, never on mutation history. */
static bool zi_before(const struct zinterval *ix, uint32_t axis, uint32_t a, uint32_t b)
{
    float x = ix->slots[a].min[axis], y = ix->slots[b].min[axis];
    return x < y || (x == y && zi_handle(ix, a) < zi_handle(ix, b));
}

/* Incremental insertion sort. The row stays nearly sorted across most
 * changes, so the cost is linear in the row plus the distance entries
 * moved. Every move keeps the per-slot position current. */
static void zi_sort_axis(struct zinterval *ix, uint32_t axis)
{
    uint32_t *row = ix->order + (size_t)axis * ix->cap;
    uint32_t i, j;
    for (i = 1; i < ix->live; ++i) {
        uint32_t key = row[i];
        j = i;
        while (j > 0 && zi_before(ix, axis, key, row[j - 1])) {
            row[j] = row[j - 1];
            ix->slots[row[j]].pos[axis] = j;
            --j;
        }
        row[j] = key;
        ix->slots[key].pos[axis] = j;
    }
}

/* ---- augmented interval tree ---- */

/* An implicit balanced tree over the axis-0 row. Leaf p is node span + p
 * and each inner node holds the greatest upper bound below it, so a walk
 * prunes any subtree no interval of which reaches the query. Leaves past
 * the row hold -INFINITY, below every finite bound. */
static void zi_tree_build(struct zinterval *ix)
{
    uint32_t span = 1, p, v;
    while (span < ix->live)
        span <<= 1;
    for (p = 0; p < span; ++p)
        ix->tree[span + p] = p < ix->live ? ix->slots[ix->order[p]].max[0] : -INFINITY;
    for (v = span - 1; v >= 1; --v) {
        float left = ix->tree[2 * v], right = ix->tree[2 * v + 1];
        ix->tree[v] = left > right ? left : right;
    }
    ix->span = span;
}

/* Restore every axis row and the tree after mutations. One linear pass
 * over each row plus the distance entries moved, then one linear pass over
 * the tree. */
void zi_prepare(struct zinterval *ix)
{
    uint32_t a;
    if (!ix->dirty)
        return;
    for (a = 0; a < ix->dims; ++a)
        zi_sort_axis(ix, a);
    zi_tree_build(ix);
    ix->dirty = false;
}

/* The sweep axis is the one whose entry centers are spread widest, which
 * leaves the fewest candidates to test. Ties keep the lowest axis. The
 * choice affects only speed: pairs are sorted by handle afterwards. */
uint32_t zi_pick_axis(const struct zinterval *ix)
{
    double best = -1.0, n = (double)ix->live;
    uint32_t a, i, chosen = 0;
    for (a = 0; a < ix->dims; ++a) {
        const uint32_t *row = ix->order + (size_t)a * ix->cap;
        double sum = 0.0, squares = 0.0;
        for (i = 0; i < ix->live; ++i) {
            const struct zinterval_slot *slot = &ix->slots[row[i]];
            double center = 0.5 * ((double)slot->min[a] + (double)slot->max[a]);
            sum += center;
            squares += center * center;
        }
        if (n > 0.0) {
            double mean = sum / n, var = squares / n - mean * mean;
            if (var > best) {
                best = var;
                chosen = a;
            }
        }
    }
    return chosen;
}

/* ---- output ordering ---- */

static void zi_swap_words(uint64_t *a, uint64_t *b, uint32_t width)
{
    uint32_t k;
    for (k = 0; k < width; ++k) {
        uint64_t word = a[k];
        a[k] = b[k];
        b[k] = word;
    }
}

/* Sift entry root down through the first n entries of a max-heap. */
static void zi_sift(uint64_t *heap, uint32_t root, uint32_t n, uint32_t width, zi_less_fn less)
{
    while (root < n / 2) {
        uint32_t child = 2 * root + 1;
        if (child + 1 < n && less(heap + (size_t)child * width, heap + (size_t)(child + 1) * width))
            child += 1;
        if (!less(heap + (size_t)root * width, heap + (size_t)child * width))
            return;
        zi_swap_words(heap + (size_t)root * width, heap + (size_t)child * width, width);
        root = child;
    }
}

/* In-place heapsort of n entries, each width words, by less. Results carry
 * no duplicates, so the unstable order of a heap never shows. */
void zi_heapsort(uint64_t *base, uint32_t n, uint32_t width, zi_less_fn less)
{
    uint32_t start = n / 2, end = n;
    while (start > 0) {
        start -= 1;
        zi_sift(base, start, n, width, less);
    }
    while (end > 1) {
        end -= 1;
        zi_swap_words(base, base + (size_t)end * width, width);
        zi_sift(base, 0, end, width, less);
    }
}

bool zi_less_handle(const uint64_t *a, const uint64_t *b)
{
    return *a < *b;
}

bool zi_less_pair(const uint64_t *a, const uint64_t *b)
{
    return a[0] < b[0] || (a[0] == b[0] && a[1] < b[1]);
}
