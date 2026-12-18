/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zri_internal.h"
#include <math.h>
#include <string.h>

static const uint64_t zri_fnv_basis = UINT64_C(14695981039346656037);
static const uint64_t zri_fnv_prime = UINT64_C(1099511628211);
static_assert(sizeof(double) == sizeof(uint64_t));

bool zri_box_valid(struct zradidx_box b)
{
    for (unsigned k = 0; k < 3; ++k)
        if (!isfinite(b.lo[k]) || !isfinite(b.hi[k]) || b.lo[k] > b.hi[k]) return false;
    return true;
}

bool zri_tree_ready(const struct zradidx_tree *tree)
{
    if (!tree) return false;
    if (tree->object_count == 0) return tree->node_count == 0;
    if (tree->object_count > ZRADIDX_MAX_OBJECTS || tree->node_count != 2 * tree->object_count - 1)
        return false;
    return tree->nodes && tree->root < tree->node_count;
}

/* A null pointer is no array at all, so it overlaps nothing. */
bool zri_disjoint(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!a || !b) return true;
    if (x <= y) return y - x >= a_bytes;
    return x - y >= b_bytes;
}

bool zri_overlap3(const double alo[3], const double ahi[3],
                  const double blo[3], const double bhi[3])
{
    for (unsigned k = 0; k < 3; ++k)
        if (alo[k] > bhi[k] || blo[k] > ahi[k]) return false;
    return true;
}

double zri_dist2(const double lo[3], const double hi[3], const double point[3])
{
    double sum = 0;
    for (unsigned k = 0; k < 3; ++k) {
        double d = 0;
        if (point[k] < lo[k]) d = lo[k] - point[k];
        if (point[k] > hi[k]) d = point[k] - hi[k];
        sum += d * d;
    }
    return sum;
}

void zri_union3(const double alo[3], const double ahi[3],
                const double blo[3], const double bhi[3], double lo[3], double hi[3])
{
    for (unsigned k = 0; k < 3; ++k) {
        lo[k] = alo[k] < blo[k] ? alo[k] : blo[k];
        hi[k] = ahi[k] > bhi[k] ? ahi[k] : bhi[k];
    }
}

size_t zri_bytes(uint32_t n, size_t each)
{
    return (size_t)n * each;
}

static void zri_copy_box(struct zradidx_node *node, const struct zradidx_box *box)
{
    for (unsigned k = 0; k < 3; ++k) {
        node->lo[k] = box->lo[k];
        node->hi[k] = box->hi[k];
    }
}

static bool zri_boxes_valid(const struct zradidx_box *boxes, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        if (!zri_box_valid(boxes[i])) return false;
    return true;
}

/* Width, object count and domain, checked before anything is dereferenced. */
static bool zri_build_numbers(uint32_t count, unsigned bits, struct zradidx_box domain)
{
    if (count > ZRADIDX_MAX_OBJECTS || !zri_box_valid(domain)) return false;
    return bits == ZRADIDX_BITS_30 || bits == ZRADIDX_BITS_63;
}

/* Presence and size of every array a non-empty build touches. */
static bool zri_sized(const struct zradidx_node *nodes, uint32_t node_capacity,
                      const struct zradidx_workspace *work, const struct zradidx_box *boxes,
                      uint32_t count)
{
    if (count == 0) return true;
    if (!nodes || !work || !work->entries || !work->temp || !boxes) return false;
    if (work->capacity < count || node_capacity < 2 * count - 1) return false;
    return work->entries != work->temp;
}

/* *out is cleared on every failure. Past the scalar checks that is only safe
   when *out overlaps no array the build would use. */
static bool zri_out_separate(const struct zradidx_tree *out, const struct zradidx_node *nodes,
                             size_t node_bytes, const struct zradidx_workspace *work,
                             size_t entry_bytes, const struct zradidx_box *boxes, size_t box_bytes)
{
    const struct zradidx_entry *entries = work ? work->entries : NULL;
    const struct zradidx_entry *temp = work ? work->temp : NULL;
    if (!zri_disjoint(out, sizeof *out, nodes, node_bytes)) return false;
    if (!zri_disjoint(out, sizeof *out, work, sizeof *work)) return false;
    if (!zri_disjoint(out, sizeof *out, entries, entry_bytes)) return false;
    if (!zri_disjoint(out, sizeof *out, temp, entry_bytes)) return false;
    return zri_disjoint(out, sizeof *out, boxes, box_bytes);
}

/* No array the build reads may overlap one it writes. */
static bool zri_scratch_separate(const struct zradidx_node *nodes, size_t node_bytes,
                                 const struct zradidx_workspace *work, size_t entry_bytes,
                                 const struct zradidx_box *boxes, size_t box_bytes)
{
    const struct zradidx_entry *entries = work ? work->entries : NULL;
    const struct zradidx_entry *temp = work ? work->temp : NULL;
    if (!zri_disjoint(entries, entry_bytes, temp, entry_bytes)) return false;
    if (!zri_disjoint(boxes, box_bytes, nodes, node_bytes)) return false;
    if (!zri_disjoint(boxes, box_bytes, entries, entry_bytes)) return false;
    if (!zri_disjoint(boxes, box_bytes, temp, entry_bytes)) return false;
    if (!zri_disjoint(entries, entry_bytes, nodes, node_bytes)) return false;
    if (!zri_disjoint(temp, entry_bytes, nodes, node_bytes)) return false;
    return zri_disjoint(work, sizeof *work, nodes, node_bytes);
}

static void zri_leaf_boxes(struct zradidx_node *nodes, const struct zradidx_box *boxes, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        zri_copy_box(&nodes[count - 1 + i], &boxes[nodes[count - 1 + i].left]);
}

bool zradidx_build(struct zradidx_tree *out, struct zradidx_node *nodes, uint32_t node_capacity,
                   const struct zradidx_workspace *work, const struct zradidx_box *boxes,
                   uint32_t count, unsigned bits, struct zradidx_box domain)
{
    size_t entry_bytes, node_bytes, box_bytes;
    uint32_t root;
    if (!out) return false;
    /* Scalars first: no array is involved, so clearing is always safe here. */
    if (!zri_build_numbers(count, bits, domain)) {
        *out = (struct zradidx_tree){0};
        return false;
    }
    /* The count is bounded, so these extents are the real ones and fit 32 bits. */
    entry_bytes = zri_bytes(count, sizeof(struct zradidx_entry));
    node_bytes = zri_bytes(count ? 2 * count - 1 : 0, sizeof(struct zradidx_node));
    box_bytes = zri_bytes(count, sizeof *boxes);
    if (!zri_out_separate(out, nodes, node_bytes, work, entry_bytes, boxes, box_bytes)) return false;
    *out = (struct zradidx_tree){0};
    if (!zri_scratch_separate(nodes, node_bytes, work, entry_bytes, boxes, box_bytes)) return false;
    if (!zri_sized(nodes, node_capacity, work, boxes, count)) return false;
    if (!zri_boxes_valid(boxes, count)) return false;
    if (count == 0) return true;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t code;
        if (!zri_morton_of(domain, boxes[i], bits, &code)) return false;
        work->entries[i] = (struct zradidx_entry){code, i};
    }
    if (!zradidx_radix_sort(work->entries, count, bits, work->temp, work->capacity)) return false;
    root = zri_hierarchy(nodes, work->entries, count);
    zri_leaf_boxes(nodes, boxes, count);
    if (!zri_tighten(nodes, root)) return false;
    *out = (struct zradidx_tree){nodes, count, 2 * count - 1, root};
    return true;
}

bool zradidx_refit(struct zradidx_tree *tree, const struct zradidx_box *boxes)
{
    struct zradidx_node *leaves;
    if (!tree || !zri_tree_ready(tree)) return false;
    if (tree->object_count == 0) return true;
    if (!boxes || !zri_boxes_valid(boxes, tree->object_count)) return false;
    if (!zri_disjoint(boxes, zri_bytes(tree->object_count, sizeof *boxes), tree->nodes,
                      zri_bytes(tree->node_count, sizeof *tree->nodes))) return false;
    leaves = tree->nodes + tree->object_count - 1;
    for (uint32_t i = 0; i < tree->object_count; ++i)
        if (leaves[i].right != UINT32_MAX || leaves[i].left >= tree->object_count) return false;
    for (uint32_t i = 0; i < tree->object_count; ++i)
        zri_copy_box(&leaves[i], &boxes[leaves[i].left]);
    return zri_tighten(tree->nodes, tree->root);
}

static uint64_t zri_mix(uint64_t hash, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash ^= word & 255u;
        hash *= zri_fnv_prime;
        word >>= 8;
    }
    return hash;
}

static uint64_t zri_mix_box(uint64_t hash, const struct zradidx_node *node)
{
    for (unsigned k = 0; k < 3; ++k) {
        uint64_t lo, hi;
        memcpy(&lo, &node->lo[k], sizeof lo);
        memcpy(&hi, &node->hi[k], sizeof hi);
        hash = zri_mix(zri_mix(hash, lo), hi);
    }
    return hash;
}

uint64_t zradidx_digest(const struct zradidx_tree *tree)
{
    uint64_t hash = zri_fnv_basis;
    if (!zri_tree_ready(tree)) return 0;
    hash = zri_mix(zri_mix(zri_mix(hash, tree->object_count), tree->node_count), tree->root);
    for (uint32_t i = 0; i < tree->node_count; ++i) {
        hash = zri_mix_box(hash, &tree->nodes[i]);
        hash = zri_mix(zri_mix(hash, tree->nodes[i].left), tree->nodes[i].right);
    }
    return hash;
}
