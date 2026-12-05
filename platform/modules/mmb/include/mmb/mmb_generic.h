/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: generic libc-only Merkle Mountain Belt proofs. */
#ifndef ZCL_MMB_MMB_GENERIC_H
#define ZCL_MMB_MMB_GENERIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_MMB_HASH_SIZE 32
/* SHA3-256 has a 136-byte rate. The domain tag and at least one padding byte
 * leave 134 payload bytes in a one-permutation hash. */
#define ZCL_MMB_SPONGE_RATE 136
#define ZCL_MMB_MAX_INLINE_LEAF 134
#define ZCL_MMB_MAX_MOUNTAINS 64
#define ZCL_MMB_MAX_HEIGHT 64
#define ZCL_MMB_MAX_MULTI_LEAVES 64
#define ZCL_MMB_MAX_MULTI_SIBLINGS 4096

#define ZCL_MMB_TAG_LEAF 0x20
#define ZCL_MMB_TAG_LEAF_COMPACT 0x21
#define ZCL_MMB_TAG_INTERNAL 0x22
#define ZCL_MMB_TAG_BAG 0x23
#define ZCL_MMB_TAG_BAG_TAIL 0x24

struct zcl_mmb_mountain {
    uint8_t peak[ZCL_MMB_HASH_SIZE];
    uint8_t height;
    uint64_t leaf_start;
};

struct zcl_mmb {
    uint64_t num_leaves;
    struct zcl_mmb_mountain mountains[ZCL_MMB_MAX_MOUNTAINS];
    size_t num_mountains;
    uint8_t bag[ZCL_MMB_MAX_MOUNTAINS][ZCL_MMB_HASH_SIZE];
};

struct zcl_mmb_node {
    uint8_t hash[ZCL_MMB_HASH_SIZE];
    uint64_t leaf_start;
    uint8_t height;
    size_t left;
    size_t right;
};

struct zcl_mmb_tree {
    struct zcl_mmb mmb;
    struct zcl_mmb_node *nodes;
    size_t num_nodes;
    size_t capacity;
    size_t peak_nodes[ZCL_MMB_MAX_MOUNTAINS];
};

struct zcl_mmb_proof {
    uint64_t num_leaves;
    uint64_t index;
    size_t num_mountains;
    size_t peak_index;
    size_t num_siblings;
    uint8_t leaf[ZCL_MMB_HASH_SIZE];
    uint8_t siblings[ZCL_MMB_MAX_HEIGHT][ZCL_MMB_HASH_SIZE];
    uint8_t sibling_heights[ZCL_MMB_MAX_HEIGHT];
    struct zcl_mmb_mountain mountains[ZCL_MMB_MAX_MOUNTAINS];
};

struct zcl_mmb_multi_item {
    uint64_t index;
    uint8_t leaf[ZCL_MMB_HASH_SIZE];
};

struct zcl_mmb_multiproof {
    uint64_t num_leaves;
    size_t count;
    size_t num_mountains;
    size_t sibling_count;
    struct zcl_mmb_multi_item items[ZCL_MMB_MAX_MULTI_LEAVES];
    uint8_t siblings[ZCL_MMB_MAX_MULTI_SIBLINGS][ZCL_MMB_HASH_SIZE];
    uint8_t sibling_heights[ZCL_MMB_MAX_MULTI_SIBLINGS];
    struct zcl_mmb_mountain mountains[ZCL_MMB_MAX_MOUNTAINS];
};

struct zcl_mmb_consistency_item {
    uint64_t leaf_start;
    size_t peak_index;
    size_t num_siblings;
    uint8_t height;
    uint8_t peak[ZCL_MMB_HASH_SIZE];
    uint8_t siblings[ZCL_MMB_MAX_HEIGHT][ZCL_MMB_HASH_SIZE];
    uint8_t sibling_heights[ZCL_MMB_MAX_HEIGHT];
};

struct zcl_mmb_consistency {
    uint64_t n1;
    uint64_t n2;
    size_t count;
    size_t num_mountains;
    struct zcl_mmb_consistency_item items[ZCL_MMB_MAX_MOUNTAINS];
    struct zcl_mmb_mountain mountains[ZCL_MMB_MAX_MOUNTAINS];
};

void zcl_mmb_hash_leaf(const void *data, size_t len, uint8_t out[32]);
void zcl_mmb_hash_leaf_compact(const void *data, size_t len, uint8_t out[32]);
void zcl_mmb_hash_internal(uint8_t height, const uint8_t left[32],
                           const uint8_t right[32], uint8_t out[32]);
void zcl_mmb_init(struct zcl_mmb *m);
size_t zcl_mmb_shape(uint64_t leaves,
                     struct zcl_mmb_mountain mountains[ZCL_MMB_MAX_MOUNTAINS]);
bool zcl_mmb_append_hash(struct zcl_mmb *m, const uint8_t leaf_hash[32]);
void zcl_mmb_root(const struct zcl_mmb *m, uint8_t out[32]);

void zcl_mmb_tree_init(struct zcl_mmb_tree *tree);
void zcl_mmb_tree_free(struct zcl_mmb_tree *tree);
bool zcl_mmb_tree_append(struct zcl_mmb_tree *tree, const uint8_t leaf_hash[32]);
void zcl_mmb_tree_root(const struct zcl_mmb_tree *tree, uint8_t out[32]);
bool zcl_mmb_proof_build(const struct zcl_mmb_tree *tree, uint64_t index,
                         struct zcl_mmb_proof *proof);
bool zcl_mmb_proof_verify(const struct zcl_mmb_proof *proof,
                          const uint8_t expected_root[32]);

bool zcl_mmb_multiproof_build(const struct zcl_mmb_tree *tree,
                              const uint64_t *indices, size_t count,
                              struct zcl_mmb_multiproof *proof);
bool zcl_mmb_multiproof_verify(const struct zcl_mmb_multiproof *proof,
                               const uint8_t expected_root[32]);

bool zcl_mmb_consistency_build(const struct zcl_mmb_tree *tree, uint64_t n1,
                               struct zcl_mmb_consistency *proof);
bool zcl_mmb_consistency_verify(const struct zcl_mmb_consistency *proof,
                                const uint8_t old_root[32],
                                const uint8_t new_root[32]);

#endif
