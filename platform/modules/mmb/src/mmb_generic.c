/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: generic libc-only Merkle Mountain Belt proofs. */
#include <mmb/mmb_generic.h>
#include <sha3/sha3.h>

#include <stdlib.h>
#include <string.h>

static void put_le64(uint8_t out[8], uint64_t value)
{
    size_t i;
    for (i = 0; i < 8; ++i)
        out[i] = (uint8_t)(value >> (8U * i));
}

static bool hash_equal(const uint8_t a[32], const uint8_t b[32])
{
    return memcmp(a, b, ZCL_MMB_HASH_SIZE) == 0;
}

static void tagged_hash(uint8_t tag, const void *data, size_t len,
                        uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, &tag, 1);
    if (len != 0)
        sha3_256_write(&ctx, data, len);
    sha3_256_finalize(&ctx, out);
}

void zcl_mmb_hash_leaf(const void *data, size_t len, uint8_t out[32])
{
    tagged_hash(ZCL_MMB_TAG_LEAF, data, len, out);
}

void zcl_mmb_hash_leaf_compact(const void *data, size_t len, uint8_t out[32])
{
    tagged_hash(ZCL_MMB_TAG_LEAF_COMPACT, data, len, out);
}

void zcl_mmb_hash_internal(uint8_t height, const uint8_t left[32],
                           const uint8_t right[32], uint8_t out[32])
{
    uint8_t input[65];
    input[0] = height;
    memcpy(input + 1, left, 32);
    memcpy(input + 33, right, 32);
    tagged_hash(ZCL_MMB_TAG_INTERNAL, input, sizeof(input), out);
}

static void hash_bag_tail(const uint8_t peak[32], uint64_t count,
                          uint8_t out[32])
{
    uint8_t input[40];
    size_t len = 8;
    if (peak != NULL) {
        memcpy(input, peak, 32);
        len += 32;
    }
    put_le64(input + len - 8, count);
    tagged_hash(ZCL_MMB_TAG_BAG_TAIL, input, len, out);
}

static void hash_bag(const uint8_t peak[32], const uint8_t tail[32],
                     uint8_t out[32])
{
    uint8_t input[64];
    memcpy(input, peak, 32);
    memcpy(input + 32, tail, 32);
    tagged_hash(ZCL_MMB_TAG_BAG, input, sizeof(input), out);
}

void zcl_mmb_init(struct zcl_mmb *m)
{
    memset(m, 0, sizeof(*m));
}

static void update_bags(struct zcl_mmb *m)
{
    size_t i = m->num_mountains;
    if (i == 0)
        return;
    --i;
    hash_bag_tail(m->mountains[i].peak, m->num_leaves, m->bag[i]);
    while (i != 0) {
        --i;
        hash_bag(m->mountains[i].peak, m->bag[i + 1], m->bag[i]);
    }
}

bool zcl_mmb_append_hash(struct zcl_mmb *m, const uint8_t leaf_hash[32])
{
    struct zcl_mmb_mountain peak;
    if (m->num_leaves == UINT64_MAX)
        return false;
    memset(&peak, 0, sizeof(peak));
    memcpy(peak.peak, leaf_hash, 32);
    peak.leaf_start = m->num_leaves;
    while (m->num_mountains != 0 &&
           m->mountains[m->num_mountains - 1].height == peak.height) {
        struct zcl_mmb_mountain *left = &m->mountains[m->num_mountains - 1];
        if (peak.height >= ZCL_MMB_MAX_HEIGHT)
            return false;
        zcl_mmb_hash_internal(peak.height, left->peak, peak.peak, peak.peak);
        ++peak.height;
        peak.leaf_start = left->leaf_start;
        --m->num_mountains;
    }
    m->mountains[m->num_mountains++] = peak;
    ++m->num_leaves;
    update_bags(m);
    return true;
}

void zcl_mmb_root(const struct zcl_mmb *m, uint8_t out[32])
{
    if (m->num_mountains == 0)
        hash_bag_tail(NULL, 0, out);
    else
        memcpy(out, m->bag[0], 32);
}

size_t zcl_mmb_shape(uint64_t leaves,
                     struct zcl_mmb_mountain mountains[ZCL_MMB_MAX_MOUNTAINS])
{
    size_t count = 0;
    uint64_t start = 0;
    uint8_t height = ZCL_MMB_MAX_HEIGHT;
    while (height-- != 0) {
        uint64_t span = UINT64_C(1) << height;
        if ((leaves & span) == 0)
            continue;
        memset(&mountains[count], 0, sizeof(mountains[count]));
        mountains[count].height = height;
        mountains[count].leaf_start = start;
        start += span;
        ++count;
    }
    return count;
}

static bool shape_matches(const struct zcl_mmb_mountain *mountains,
                          size_t count, uint64_t leaves)
{
    struct zcl_mmb_mountain expected[ZCL_MMB_MAX_MOUNTAINS];
    size_t expected_count;
    size_t i;
    if (count > ZCL_MMB_MAX_MOUNTAINS)
        return false;
    expected_count = zcl_mmb_shape(leaves, expected);
    if (count != expected_count)
        return false;
    for (i = 0; i < count; ++i) {
        if (mountains[i].height != expected[i].height ||
            mountains[i].leaf_start != expected[i].leaf_start)
            return false;
    }
    return true;
}

static bool mountains_root(const struct zcl_mmb_mountain *mountains,
                           size_t count, uint64_t leaves, uint8_t out[32])
{
    uint8_t next[32];
    size_t i = count;
    if (!shape_matches(mountains, count, leaves))
        return false;
    if (count == 0) {
        hash_bag_tail(NULL, 0, out);
        return true;
    }
    --i;
    hash_bag_tail(mountains[i].peak, leaves, next);
    while (i != 0) {
        --i;
        hash_bag(mountains[i].peak, next, next);
    }
    memcpy(out, next, 32);
    return true;
}

void zcl_mmb_tree_init(struct zcl_mmb_tree *tree)
{
    zcl_mmb_init(&tree->mmb);
    tree->nodes = NULL;
    tree->num_nodes = 0;
    tree->capacity = 0;
}

void zcl_mmb_tree_free(struct zcl_mmb_tree *tree)
{
    free(tree->nodes);
    zcl_mmb_tree_init(tree);
}

static bool reserve_nodes(struct zcl_mmb_tree *tree, size_t extra)
{
    struct zcl_mmb_node *nodes;
    size_t capacity;
    if (extra > SIZE_MAX - tree->num_nodes)
        return false;
    if (tree->num_nodes + extra <= tree->capacity)
        return true;
    capacity = tree->capacity == 0 ? 32 : tree->capacity;
    while (capacity < tree->num_nodes + extra) {
        if (capacity > SIZE_MAX / 2)
            return false;
        capacity *= 2;
    }
    if (capacity > SIZE_MAX / sizeof(*nodes))
        return false;
    nodes = realloc(tree->nodes, capacity * sizeof(*nodes)); // raw-alloc-ok:standalone-libc-module
    if (nodes == NULL)
        return false;
    tree->nodes = nodes;
    tree->capacity = capacity;
    return true;
}

static size_t find_parent(const struct zcl_mmb_tree *tree, size_t child)
{
    size_t i;
    for (i = 0; i < tree->num_nodes; ++i) {
        if (tree->nodes[i].left == child || tree->nodes[i].right == child)
            return i;
    }
    return SIZE_MAX;
}

static void add_leaf(struct zcl_mmb_tree *tree, const uint8_t hash[32])
{
    struct zcl_mmb_node *node = &tree->nodes[tree->num_nodes++];
    memset(node, 0, sizeof(*node));
    memcpy(node->hash, hash, 32);
    node->leaf_start = tree->mmb.num_leaves;
    node->left = SIZE_MAX;
    node->right = SIZE_MAX;
}

static void record_merge(struct zcl_mmb_tree *tree, size_t left, size_t right)
{
    struct zcl_mmb_node *node = &tree->nodes[tree->num_nodes++];
    node->leaf_start = tree->nodes[left].leaf_start;
    node->height = (uint8_t)(tree->nodes[left].height + 1);
    node->left = left;
    node->right = right;
    zcl_mmb_hash_internal(tree->nodes[left].height, tree->nodes[left].hash,
                          tree->nodes[right].hash, node->hash);
}

bool zcl_mmb_tree_append(struct zcl_mmb_tree *tree, const uint8_t leaf_hash[32])
{
    uint8_t copy[ZCL_MMB_HASH_SIZE];
    size_t current;
    memcpy(copy, leaf_hash, sizeof(copy));
    if (tree->mmb.num_leaves == UINT64_MAX ||
        !reserve_nodes(tree, ZCL_MMB_MAX_HEIGHT + 1))
        return false;
    add_leaf(tree, copy);
    current = tree->num_nodes - 1;
    while (tree->mmb.num_mountains != 0 &&
           tree->mmb.mountains[tree->mmb.num_mountains - 1].height ==
           tree->nodes[current].height) {
        size_t last = tree->mmb.num_mountains - 1;
        size_t left = tree->peak_nodes[last];
        record_merge(tree, left, current);
        current = tree->num_nodes - 1;
        tree->mmb.num_mountains = last;
    }
    tree->peak_nodes[tree->mmb.num_mountains] = current;
    tree->mmb.mountains[tree->mmb.num_mountains].height = tree->nodes[current].height;
    tree->mmb.mountains[tree->mmb.num_mountains].leaf_start =
        tree->nodes[current].leaf_start;
    memcpy(tree->mmb.mountains[tree->mmb.num_mountains].peak,
           tree->nodes[current].hash, 32);
    ++tree->mmb.num_mountains;
    ++tree->mmb.num_leaves;
    update_bags(&tree->mmb);
    return true;
}

void zcl_mmb_tree_root(const struct zcl_mmb_tree *tree, uint8_t out[32])
{
    zcl_mmb_root(&tree->mmb, out);
}

static bool build_path(const struct zcl_mmb_tree *tree, size_t node,
                       uint8_t siblings[64][32], uint8_t heights[64],
                       size_t *count, size_t *peak_index)
{
    size_t parent;
    *count = 0;
    parent = find_parent(tree, node);
    while (parent != SIZE_MAX && *count < 64) {
        size_t sibling = tree->nodes[parent].left == node ?
                         tree->nodes[parent].right : tree->nodes[parent].left;
        memcpy(siblings[*count], tree->nodes[sibling].hash, 32);
        heights[*count] = tree->nodes[node].height;
        ++*count;
        node = parent;
        parent = find_parent(tree, node);
    }
    if (parent != SIZE_MAX)
        return false;
    *peak_index = 0;
    while (*peak_index < tree->mmb.num_mountains &&
           tree->mmb.mountains[*peak_index].leaf_start != tree->nodes[node].leaf_start)
        ++*peak_index;
    return *peak_index < tree->mmb.num_mountains;
}

static size_t leaf_node(const struct zcl_mmb_tree *tree, uint64_t index)
{
    size_t i;
    for (i = 0; i < tree->num_nodes; ++i) {
        if (tree->nodes[i].height == 0 && tree->nodes[i].leaf_start == index)
            return i;
    }
    return SIZE_MAX;
}

bool zcl_mmb_proof_build(const struct zcl_mmb_tree *tree, uint64_t index,
                         struct zcl_mmb_proof *proof)
{
    size_t node;
    memset(proof, 0, sizeof(*proof));
    if (index >= tree->mmb.num_leaves)
        return false;
    node = leaf_node(tree, index);
    proof->num_leaves = tree->mmb.num_leaves;
    proof->index = index;
    proof->num_mountains = tree->mmb.num_mountains;
    memcpy(proof->leaf, tree->nodes[node].hash, 32);
    memcpy(proof->mountains, tree->mmb.mountains,
           tree->mmb.num_mountains * sizeof(proof->mountains[0]));
    return build_path(tree, node, proof->siblings,
                      proof->sibling_heights, &proof->num_siblings,
                      &proof->peak_index);
}

static bool calculate_peak(const uint8_t leaf[32], uint64_t start,
                           uint8_t initial_height,
                           const uint8_t siblings[64][32],
                           const uint8_t heights[64], size_t count,
                           struct zcl_mmb_mountain *mountain)
{
    uint8_t hash[32];
    size_t i;
    uint64_t span;
    memcpy(hash, leaf, 32);
    if (initial_height >= 64 || count > 64 || initial_height + count > 64)
        return false;
    span = UINT64_C(1) << initial_height;
    for (i = 0; i < count; ++i) {
        uint8_t left[32];
        uint8_t right[32];
        size_t height = initial_height + i;
        if (heights[i] != height || span > UINT64_MAX / 2)
            return false;
        if ((start & span) == 0) {
            memcpy(left, hash, 32);
            memcpy(right, siblings[i], 32);
        } else {
            memcpy(left, siblings[i], 32);
            memcpy(right, hash, 32);
        }
        zcl_mmb_hash_internal((uint8_t)height, left, right, hash);
        span *= 2;
    }
    memcpy(mountain->peak, hash, 32);
    mountain->height = (uint8_t)(initial_height + count);
    mountain->leaf_start = start & ~(span - 1);
    return true;
}

static bool verify_peak(const uint8_t leaf[32], uint64_t start,
                        uint8_t initial_height,
                        const uint8_t siblings[64][32],
                        const uint8_t heights[64], size_t count,
                        size_t peak_index,
                        const struct zcl_mmb_mountain *mountains)
{
    struct zcl_mmb_mountain calculated;
    return calculate_peak(leaf, start, initial_height, siblings, heights, count,
                          &calculated) &&
           calculated.height == mountains[peak_index].height &&
           calculated.leaf_start == mountains[peak_index].leaf_start &&
           hash_equal(calculated.peak, mountains[peak_index].peak);
}

bool zcl_mmb_proof_verify(const struct zcl_mmb_proof *proof,
                          const uint8_t expected_root[32])
{
    uint8_t root[32];
    if (proof->index >= proof->num_leaves || proof->num_mountains == 0 ||
        proof->peak_index >= proof->num_mountains ||
        !shape_matches(proof->mountains, proof->num_mountains, proof->num_leaves) ||
        !verify_peak(proof->leaf, proof->index, 0, proof->siblings,
                     proof->sibling_heights, proof->num_siblings,
                     proof->peak_index, proof->mountains))
        return false;
    return mountains_root(proof->mountains, proof->num_mountains,
                          proof->num_leaves, root) && hash_equal(root, expected_root);
}

static size_t node_by_shape(const struct zcl_mmb_tree *tree, uint64_t start,
                            uint8_t height);

static bool multi_range(const struct zcl_mmb_multiproof *proof, uint64_t start,
                        uint64_t end, size_t *first, size_t *last)
{
    *first = 0;
    while (*first < proof->count && proof->items[*first].index < start)
        ++*first;
    if (*first == proof->count || proof->items[*first].index >= end)
        return false;
    *last = *first;
    while (*last + 1 < proof->count && proof->items[*last + 1].index < end)
        ++*last;
    return true;
}

static bool emit_multi_sibling(struct zcl_mmb_multiproof *proof,
                               const uint8_t hash[32], uint8_t height)
{
    size_t at = proof->sibling_count;
    if (at >= ZCL_MMB_MAX_MULTI_SIBLINGS)
        return false;
    memcpy(proof->siblings[at], hash, 32);
    proof->sibling_heights[at] = height;
    ++proof->sibling_count;
    return true;
}

static bool build_multi_node(const struct zcl_mmb_tree *tree,
                             struct zcl_mmb_multiproof *proof, uint64_t start,
                             uint8_t height, bool *selected, uint8_t out[32])
{
    size_t first;
    size_t last;
    uint8_t left[32];
    uint8_t right[32];
    bool left_selected;
    bool right_selected;
    uint64_t span = UINT64_C(1) << height;
    size_t node;
    *selected = multi_range(proof, start, start + span, &first, &last);
    if (!*selected) {
        node = node_by_shape(tree, start, height);
        if (node == SIZE_MAX)
            return false;
        memcpy(out, tree->nodes[node].hash, 32);
        return true;
    }
    if (height == 0) {
        memcpy(out, proof->items[first].leaf, 32);
        return true;
    }
    if (!build_multi_node(tree, proof, start, height - 1, &left_selected, left))
        return false;
    if (!left_selected && !emit_multi_sibling(proof, left, height - 1))
        return false;
    if (!build_multi_node(tree, proof, start + span / 2, height - 1,
                          &right_selected, right))
        return false;
    if (left_selected && !right_selected &&
        !emit_multi_sibling(proof, right, height - 1))
        return false;
    zcl_mmb_hash_internal(height - 1, left, right, out);
    return true;
}

bool zcl_mmb_multiproof_build(const struct zcl_mmb_tree *tree,
                              const uint64_t *indices, size_t count,
                              struct zcl_mmb_multiproof *proof)
{
    size_t i;
    memset(proof, 0, sizeof(*proof));
    if (count == 0 || count > ZCL_MMB_MAX_MULTI_LEAVES)
        return false;
    proof->num_leaves = tree->mmb.num_leaves;
    proof->count = count;
    proof->num_mountains = tree->mmb.num_mountains;
    memcpy(proof->mountains, tree->mmb.mountains,
           tree->mmb.num_mountains * sizeof(proof->mountains[0]));
    for (i = 0; i < count; ++i) {
        size_t node;
        if (indices[i] >= tree->mmb.num_leaves ||
            (i != 0 && indices[i - 1] >= indices[i]))
            return false;
        node = leaf_node(tree, indices[i]);
        proof->items[i].index = indices[i];
        memcpy(proof->items[i].leaf, tree->nodes[node].hash, 32);
    }
    for (i = 0; i < tree->mmb.num_mountains; ++i) {
        const struct zcl_mmb_mountain *mountain = &tree->mmb.mountains[i];
        bool selected;
        uint8_t peak[32];
        if (!build_multi_node(tree, proof, mountain->leaf_start,
                              mountain->height, &selected, peak))
            return false;
    }
    return true;
}

static bool multi_items_valid(const struct zcl_mmb_multiproof *proof)
{
    size_t i;
    for (i = 0; i < proof->count; ++i) {
        const struct zcl_mmb_multi_item *item = &proof->items[i];
        if (item->index >= proof->num_leaves ||
            (i != 0 && proof->items[i - 1].index >= item->index))
            return false;
    }
    return true;
}

static bool consume_multi_sibling(const struct zcl_mmb_multiproof *proof,
                                  size_t *consumed, uint8_t height,
                                  uint8_t out[32])
{
    if (*consumed >= proof->sibling_count ||
        proof->sibling_heights[*consumed] != height)
        return false;
    memcpy(out, proof->siblings[*consumed], 32);
    ++*consumed;
    return true;
}

static bool verify_multi_node(const struct zcl_mmb_multiproof *proof,
                              size_t *consumed, uint64_t start, uint8_t height,
                              bool root, bool *selected, uint8_t out[32])
{
    size_t first;
    size_t last;
    uint8_t left[32];
    uint8_t right[32];
    bool left_selected;
    bool right_selected;
    uint64_t span = UINT64_C(1) << height;
    *selected = multi_range(proof, start, start + span, &first, &last);
    if (!*selected) {
        if (root)
            return true;
        return consume_multi_sibling(proof, consumed, height, out);
    }
    if (height == 0) {
        memcpy(out, proof->items[first].leaf, 32);
        return true;
    }
    if (!verify_multi_node(proof, consumed, start, height - 1, false,
                           &left_selected, left) ||
        !verify_multi_node(proof, consumed, start + span / 2, height - 1, false,
                           &right_selected, right))
        return false;
    zcl_mmb_hash_internal(height - 1, left, right, out);
    return true;
}

bool zcl_mmb_multiproof_verify(const struct zcl_mmb_multiproof *proof,
                               const uint8_t expected_root[32])
{
    uint8_t root[32];
    size_t consumed = 0;
    size_t i;
    if (proof->count == 0 || proof->count > ZCL_MMB_MAX_MULTI_LEAVES ||
        proof->sibling_count > ZCL_MMB_MAX_MULTI_SIBLINGS ||
        !multi_items_valid(proof) ||
        !shape_matches(proof->mountains, proof->num_mountains, proof->num_leaves))
        return false;
    for (i = 0; i < proof->num_mountains; ++i) {
        const struct zcl_mmb_mountain *mountain = &proof->mountains[i];
        bool selected;
        uint8_t peak[32];
        memcpy(peak, mountain->peak, 32);
        if (!verify_multi_node(proof, &consumed, mountain->leaf_start,
                               mountain->height, true, &selected, peak) ||
            (selected && !hash_equal(peak, mountain->peak)))
            return false;
    }
    if (consumed != proof->sibling_count)
        return false;
    return mountains_root(proof->mountains, proof->num_mountains,
                          proof->num_leaves, root) && hash_equal(root, expected_root);
}

static size_t node_by_shape(const struct zcl_mmb_tree *tree, uint64_t start,
                            uint8_t height)
{
    size_t i;
    for (i = 0; i < tree->num_nodes; ++i) {
        if (tree->nodes[i].leaf_start == start && tree->nodes[i].height == height)
            return i;
    }
    return SIZE_MAX;
}

bool zcl_mmb_consistency_build(const struct zcl_mmb_tree *tree, uint64_t n1,
                               struct zcl_mmb_consistency *proof)
{
    struct zcl_mmb old;
    uint64_t i;
    size_t j;
    memset(proof, 0, sizeof(*proof));
    if (n1 == 0 || n1 > tree->mmb.num_leaves)
        return false;
    zcl_mmb_init(&old);
    for (i = 0; i < n1; ++i)
        (void)zcl_mmb_append_hash(&old, tree->nodes[leaf_node(tree, i)].hash);
    proof->n1 = n1;
    proof->n2 = tree->mmb.num_leaves;
    proof->count = old.num_mountains;
    proof->num_mountains = tree->mmb.num_mountains;
    memcpy(proof->mountains, tree->mmb.mountains,
           tree->mmb.num_mountains * sizeof(proof->mountains[0]));
    for (j = 0; j < old.num_mountains; ++j) {
        struct zcl_mmb_consistency_item *item = &proof->items[j];
        size_t node = node_by_shape(tree, old.mountains[j].leaf_start,
                                    old.mountains[j].height);
        if (node == SIZE_MAX)
            return false;
        item->leaf_start = old.mountains[j].leaf_start;
        item->height = old.mountains[j].height;
        memcpy(item->peak, old.mountains[j].peak, 32);
        if (!build_path(tree, node, item->siblings, item->sibling_heights,
                        &item->num_siblings, &item->peak_index))
            return false;
    }
    return true;
}

bool zcl_mmb_consistency_verify(const struct zcl_mmb_consistency *proof,
                                const uint8_t old_root[32],
                                const uint8_t new_root[32])
{
    struct zcl_mmb_mountain old_mountains[64];
    uint8_t calculated_old[32];
    uint8_t calculated_new[32];
    size_t i;
    if (proof->count == 0 || proof->count > ZCL_MMB_MAX_MOUNTAINS ||
        proof->n1 == 0 || proof->n1 > proof->n2 ||
        !shape_matches(proof->mountains, proof->num_mountains, proof->n2))
        return false;
    for (i = 0; i < proof->count; ++i) {
        const struct zcl_mmb_consistency_item *item = &proof->items[i];
        if (item->peak_index >= proof->num_mountains ||
            !verify_peak(item->peak, item->leaf_start, item->height, item->siblings,
                         item->sibling_heights, item->num_siblings,
                         item->peak_index, proof->mountains))
            return false;
        memcpy(old_mountains[i].peak, item->peak, 32);
        old_mountains[i].height = item->height;
        old_mountains[i].leaf_start = item->leaf_start;
    }
    if (!mountains_root(old_mountains, proof->count, proof->n1, calculated_old) ||
        !mountains_root(proof->mountains, proof->num_mountains, proof->n2,
                        calculated_new))
        return false;
    return hash_equal(calculated_old, old_root) && hash_equal(calculated_new, new_root);
}
