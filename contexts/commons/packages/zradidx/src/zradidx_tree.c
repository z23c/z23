/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zri_internal.h"

/* Number of significant bits of x: 0 for 0, else 1 + floor(log2 x). */
static unsigned bit_length(uint64_t x)
{
    unsigned n = 0;
    if (x >> 32) { x >>= 32; n = 32; }
    if (x >> 16) { x >>= 16; n += 16; }
    if (x >> 8) { x >>= 8; n += 8; }
    if (x >> 4) { x >>= 4; n += 4; }
    if (x >> 2) { x >>= 2; n += 2; }
    if (x > 1) ++n;
    return n + (x != 0);
}

/* Longest common prefix of the composite keys (morton, id, position) of
   sorted slots i and j. The position breaks a full tie, so every key differs
   and the hierarchy over the sorted records is well formed. -1 outside. */
static int32_t delta(const struct zradidx_entry *e, int64_t n, int64_t i, int64_t j)
{
    if (i < 0 || j < 0 || i >= n || j >= n || i == j) return -1;
    uint64_t code = e[i].morton ^ e[j].morton;
    if (code) return 64 - (int32_t)bit_length(code);
    uint64_t id = e[i].id ^ e[j].id;
    if (id) return 96 - (int32_t)bit_length(id);
    return 128 - (int32_t)bit_length((uint64_t)(i ^ j));
}

/* Largest step >= 0 with delta(from, from + dir * step) > threshold. The
   prefix only shrinks with distance, so doubling finds an upper bound and a
   binary search finds the last step that still qualifies. */
static int64_t span(const struct zradidx_entry *e, int64_t n, int64_t from, int64_t dir,
                    int32_t threshold)
{
    int64_t limit = 0, probe = 1;
    int64_t lo, hi;
    while (delta(e, n, from, from + dir * probe) > threshold) {
        limit = probe;
        probe <<= 1;
    }
    lo = limit;
    hi = probe - 1;
    while (lo < hi) {
        int64_t mid = (lo + hi + 1) >> 1;
        if (delta(e, n, from, from + dir * mid) > threshold) lo = mid;
        else hi = mid - 1;
    }
    return lo;
}

/* Internal node i separates leaf i from leaf i+1. Its range runs from a to b;
   each child is a leaf when it covers one slot, otherwise the node whose own
   split is the shallowest inside that half. */
static int32_t place(struct zradidx_node *nodes, const struct zradidx_entry *e, int64_t n, int64_t i)
{
    int32_t split = delta(e, n, i, i + 1);
    int64_t a = i - span(e, n, i, -1, split);
    int64_t b = i + 1 + span(e, n, i + 1, 1, split);
    uint32_t left = (uint32_t)(n - 1 + i), right = (uint32_t)(n + i);
    if (a < i) left = (uint32_t)(i - 1 - span(e, n, i, -1, delta(e, n, a, i)));
    if (b > i + 1) right = (uint32_t)(i + 1 + span(e, n, i + 1, 1, delta(e, n, i + 1, b)));
    nodes[i].left = left;
    nodes[i].right = right;
    return split;
}

uint32_t zri_hierarchy(struct zradidx_node *nodes, const struct zradidx_entry *e, uint32_t count)
{
    int64_t n = count;
    uint32_t root = 0;
    int32_t shallowest = INT32_MAX;
    for (int64_t k = 0; k < n; ++k) {
        nodes[n - 1 + k].left = e[k].id;
        nodes[n - 1 + k].right = UINT32_MAX;
    }
    for (int64_t i = 0; i + 1 < n; ++i) {
        int32_t split = place(nodes, e, n, i);
        if (split < shallowest) {
            shallowest = split;
            root = (uint32_t)i;
        }
    }
    return root;
}

bool zri_tighten(struct zradidx_node *nodes, uint32_t root)
{
    uint32_t stack[ZRI_STACK];
    unsigned held = 0;
    stack[held++] = root;
    while (held) {
        uint32_t x = stack[--held];
        if (x & ZRI_MARK) {
            x &= ~ZRI_MARK;
            const struct zradidx_node *left = &nodes[nodes[x].left];
            const struct zradidx_node *right = &nodes[nodes[x].right];
            zri_union3(left->lo, left->hi, right->lo, right->hi, nodes[x].lo, nodes[x].hi);
        } else if (nodes[x].right != UINT32_MAX) {
            if (held + 3 > ZRI_STACK) return false;
            stack[held++] = x | ZRI_MARK;
            stack[held++] = nodes[x].right;
            stack[held++] = nodes[x].left;
        }
    }
    return true;
}
