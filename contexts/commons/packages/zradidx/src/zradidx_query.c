/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zri_internal.h"
#include <math.h>

/* Order of the k-nearest result: ascending by distance, then by id. */
static bool zrq_after(double va, uint32_t ia, double vb, uint32_t ib)
{
    return va > vb || (va == vb && ia > ib);
}

/* True when every leaf below a node is at least value away, which already
   loses to the worst of k held records. Equal distances still descend. */
static bool zrq_node_hopeless(const double *dist2, uint32_t held, uint32_t k, double value)
{
    return held == k && value > dist2[k - 1];
}

static bool zrq_leaf_hopeless(const uint32_t *ids, const double *dist2, uint32_t held, uint32_t k,
                              uint32_t id, double value)
{
    if (held < k) return false;
    return zrq_after(value, id, dist2[k - 1], ids[k - 1]);
}

/* Inserts (id, value) into the ascending prefix, dropping the worst record
   when the prefix is full. The caller has ruled out hopeless candidates. */
static uint32_t zrq_insert(uint32_t *ids, double *dist2, uint32_t held, uint32_t k, uint32_t id,
                           double value)
{
    uint32_t at = held < k ? held : k - 1;
    while (at > 0 && zrq_after(dist2[at - 1], ids[at - 1], value, id)) {
        ids[at] = ids[at - 1];
        dist2[at] = dist2[at - 1];
        --at;
    }
    ids[at] = id;
    dist2[at] = value;
    return held < k ? held + 1 : held;
}

/* Depth-first search, left first, pruning any node that cannot hold a record
   among the k nearest. */
static uint32_t zrq_search(const struct zradidx_tree *tree, const double *point, uint32_t k,
                           uint32_t *ids, double *dist2)
{
    uint32_t stack[ZRI_STACK];
    uint32_t held = 0;
    unsigned sp = 0;
    stack[sp++] = tree->root;
    while (sp) {
        const struct zradidx_node *node = &tree->nodes[stack[--sp]];
        double value = zri_dist2(node->lo, node->hi, point);
        if (node->right == UINT32_MAX) {
            if (!zrq_leaf_hopeless(ids, dist2, held, k, node->left, value))
                held = zrq_insert(ids, dist2, held, k, node->left, value);
            continue;
        }
        if (zrq_node_hopeless(dist2, held, k, value)) continue;
        if (sp + 2 > ZRI_STACK) return UINT32_MAX;
        stack[sp++] = node->right;
        stack[sp++] = node->left;
    }
    return held;
}

/* Output arrays may not overlap the node array: the tree is read while they
   are written. The byte counts use the objects that can be reported. */
static bool zri_outputs_clear(const struct zradidx_tree *tree, const uint32_t *ids, size_t id_bytes,
                              const double *distances, size_t distance_bytes)
{
    size_t node_bytes = zri_bytes(tree->node_count, sizeof *tree->nodes);
    if (!zri_disjoint(ids, id_bytes, tree->nodes, node_bytes)) return false;
    return zri_disjoint(distances, distance_bytes, tree->nodes, node_bytes);
}

uint32_t zradidx_query_knn(const struct zradidx_tree *tree, const double point[3], uint32_t k,
                           uint32_t *out_ids, double *out_dist2)
{
    if (!zri_tree_ready(tree) || !point || (k && (!out_ids || !out_dist2))) return UINT32_MAX;
    for (unsigned axis = 0; axis < 3; ++axis)
        if (!isfinite(point[axis])) return UINT32_MAX;
    if (tree->node_count == 0 || k == 0) return 0;
    uint32_t bounded = k < tree->object_count ? k : tree->object_count;
    if (!zri_outputs_clear(tree, out_ids, zri_bytes(bounded, sizeof *out_ids), out_dist2,
                           zri_bytes(bounded, sizeof *out_dist2))) return UINT32_MAX;
    return zrq_search(tree, point, k, out_ids, out_dist2);
}

uint32_t zradidx_query_overlap(const struct zradidx_tree *tree, struct zradidx_box query,
                               uint32_t *out, uint32_t cap)
{
    uint32_t stack[ZRI_STACK];
    uint32_t total = 0;
    unsigned sp = 0;
    if (!zri_tree_ready(tree) || !zri_box_valid(query) || (!out && cap)) return UINT32_MAX;
    if (tree->node_count == 0) return 0;
    if (!zri_outputs_clear(tree, out, zri_bytes(cap < tree->object_count ? cap : tree->object_count,
                                               sizeof *out), NULL, 0)) return UINT32_MAX;
    stack[sp++] = tree->root;
    while (sp) {
        const struct zradidx_node *node = &tree->nodes[stack[--sp]];
        if (!zri_overlap3(node->lo, node->hi, query.lo, query.hi)) continue;
        if (node->right == UINT32_MAX) {
            if (total < cap) out[total] = node->left;
            ++total;
            continue;
        }
        if (sp + 2 > ZRI_STACK) return UINT32_MAX;
        stack[sp++] = node->right;
        stack[sp++] = node->left;
    }
    return total;
}
