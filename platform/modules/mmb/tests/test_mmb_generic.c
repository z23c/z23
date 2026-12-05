/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: standalone generic Merkle Mountain Belt acceptance tests. */
#include <mmb/mmb_generic.h>
#include <sha3/sha3.h>

#include <stdio.h>
#include <string.h>

static unsigned checks;

#define CHECK(condition) do { \
    ++checks; \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return false; \
    } \
} while (0)

static void make_leaf(uint64_t index, uint8_t out[32])
{
    uint8_t data[8];
    size_t i;
    for (i = 0; i < 8; ++i)
        data[i] = (uint8_t)(index >> (8U * i));
    zcl_mmb_hash_leaf(data, sizeof(data), out);
}

static void reference_root(const struct zcl_mmb *m, uint8_t out[32])
{
    uint8_t input[73];
    uint8_t next[32];
    size_t i = m->num_mountains;
    input[0] = ZCL_MMB_TAG_BAG_TAIL;
    if (i == 0) {
        memset(input + 1, 0, 8);
        sha3_256(input, 9, out);
        return;
    }
    --i;
    memcpy(input + 1, m->mountains[i].peak, 32);
    memset(input + 33, 0, 8);
    for (size_t j = 0; j < 8; ++j)
        input[33 + j] = (uint8_t)(m->num_leaves >> (8U * j));
    sha3_256(input, 41, next);
    while (i != 0) {
        --i;
        input[0] = ZCL_MMB_TAG_BAG;
        memcpy(input + 1, m->mountains[i].peak, 32);
        memcpy(input + 33, next, 32);
        sha3_256(input, 65, next);
    }
    memcpy(out, next, 32);
}

static bool test_hash_domains(void)
{
    uint8_t data[ZCL_MMB_SPONGE_RATE];
    uint8_t input[137];
    uint8_t a[32];
    uint8_t b[32];
    memset(data, 0xa5, sizeof(data));
    input[0] = ZCL_MMB_TAG_LEAF;
    memcpy(input + 1, data, sizeof(data));
    sha3_256(input, sizeof(input), a);
    zcl_mmb_hash_leaf(data, sizeof(data), b);
    CHECK(memcmp(a, b, 32) == 0);
    zcl_mmb_hash_leaf_compact(data, sizeof(data), a);
    CHECK(memcmp(a, b, 32) != 0);
    input[0] = ZCL_MMB_TAG_LEAF_COMPACT;
    sha3_256(input, sizeof(input), b);
    CHECK(memcmp(a, b, 32) == 0);
    zcl_mmb_hash_internal(7, data, data + 32, a);
    zcl_mmb_hash_internal(8, data, data + 32, b);
    CHECK(memcmp(a, b, 32) != 0);
    input[0] = ZCL_MMB_TAG_INTERNAL;
    input[1] = 7;
    memcpy(input + 2, data, 64);
    sha3_256(input, 66, b);
    CHECK(memcmp(a, b, 32) == 0);
    return true;
}

static bool fill_tree(struct zcl_mmb_tree *tree, size_t count,
                      uint8_t roots[258][32])
{
    struct zcl_mmb reference;
    zcl_mmb_tree_init(tree);
    zcl_mmb_init(&reference);
    for (size_t i = 0; i <= count; ++i) {
        uint8_t a[32];
        uint8_t b[32];
        uint8_t c[32];
        if (i != 0) {
            uint8_t leaf[32];
            make_leaf(i - 1, leaf);
            CHECK(zcl_mmb_tree_append(tree, leaf));
            CHECK(zcl_mmb_append_hash(&reference, leaf));
        }
        zcl_mmb_tree_root(tree, a);
        zcl_mmb_root(&reference, b);
        reference_root(&reference, c);
        CHECK(memcmp(a, b, 32) == 0);
        CHECK(memcmp(a, c, 32) == 0);
        for (size_t j = 0; j < tree->mmb.num_mountains; ++j) {
            size_t node = tree->peak_nodes[j];
            CHECK(node < tree->num_nodes);
            CHECK(memcmp(tree->nodes[node].hash,
                         tree->mmb.mountains[j].peak, 32) == 0);
        }
        if (roots != NULL)
            memcpy(roots[i], a, 32);
    }
    return true;
}

static bool test_roots(void)
{
    struct zcl_mmb_tree tree;
    bool ok = fill_tree(&tree, 257, NULL);
    zcl_mmb_tree_free(&tree);
    return ok;
}

static bool test_inclusion(void)
{
    static struct zcl_mmb_proof proof;
    static struct zcl_mmb_proof tampered;
    struct zcl_mmb_tree tree;
    for (size_t n = 1; n <= 65; ++n) {
        uint8_t root[32];
        CHECK(fill_tree(&tree, n, NULL));
        zcl_mmb_tree_root(&tree, root);
        for (size_t i = 0; i < n; ++i) {
            CHECK(zcl_mmb_proof_build(&tree, i, &proof));
            if (!zcl_mmb_proof_verify(&proof, root)) {
                fprintf(stderr, "inclusion n=%zu i=%zu peaks=%zu path=%zu peak=%zu\n",
                        n, i, proof.num_mountains, proof.num_siblings, proof.peak_index);
                return false;
            }
        }
        memcpy(&tampered, &proof, sizeof(proof));
        tampered.leaf[0] ^= 1;
        CHECK(!zcl_mmb_proof_verify(&tampered, root));
        memcpy(&tampered, &proof, sizeof(proof));
        if (tampered.num_siblings != 0) {
            tampered.siblings[0][0] ^= 1;
            CHECK(!zcl_mmb_proof_verify(&tampered, root));
        }
        CHECK(!zcl_mmb_proof_build(&tree, n, &proof));
        zcl_mmb_tree_free(&tree);
    }
    return true;
}

static bool test_multiproof(void)
{
    static struct zcl_mmb_multiproof proof;
    static struct zcl_mmb_multiproof tampered;
    static struct zcl_mmb_proof single;
    struct zcl_mmb_tree tree;
    uint64_t indices[32];
    uint8_t root[32];
    size_t individual = 0;
    CHECK(fill_tree(&tree, 65, NULL));
    zcl_mmb_tree_root(&tree, root);
    for (size_t i = 0; i < 32; ++i) {
        indices[i] = i;
        CHECK(zcl_mmb_proof_build(&tree, i, &single));
        individual += single.num_siblings;
    }
    CHECK(zcl_mmb_multiproof_build(&tree, indices, 32, &proof));
    CHECK(proof.sibling_count < individual);
    CHECK(zcl_mmb_multiproof_verify(&proof, root));
    memcpy(&tampered, &proof, sizeof(proof));
    tampered.items[3].leaf[0] ^= 1;
    CHECK(!zcl_mmb_multiproof_verify(&tampered, root));
    memcpy(&tampered, &proof, sizeof(proof));
    tampered.siblings[0][0] ^= 1;
    CHECK(!zcl_mmb_multiproof_verify(&tampered, root));
    indices[1] = 0;
    CHECK(!zcl_mmb_multiproof_build(&tree, indices, 32, &proof));
    zcl_mmb_tree_free(&tree);
    return true;
}

static bool check_consistency_pair(uint64_t n1, uint64_t n2)
{
    static struct zcl_mmb_consistency proof;
    static struct zcl_mmb_consistency tampered;
    struct zcl_mmb_tree old_tree;
    struct zcl_mmb_tree new_tree;
    uint8_t old_root[32];
    uint8_t new_root[32];
    CHECK(fill_tree(&old_tree, (size_t)n1, NULL));
    CHECK(fill_tree(&new_tree, (size_t)n2, NULL));
    zcl_mmb_tree_root(&old_tree, old_root);
    zcl_mmb_tree_root(&new_tree, new_root);
    CHECK(zcl_mmb_consistency_build(&new_tree, n1, &proof));
    CHECK(zcl_mmb_consistency_verify(&proof, old_root, new_root));
    memcpy(&tampered, &proof, sizeof(proof));
    tampered.items[0].peak[0] ^= 1;
    CHECK(!zcl_mmb_consistency_verify(&tampered, old_root, new_root));
    new_root[0] ^= 1;
    CHECK(!zcl_mmb_consistency_verify(&proof, old_root, new_root));
    zcl_mmb_tree_free(&old_tree);
    zcl_mmb_tree_free(&new_tree);
    return true;
}

static bool test_consistency(void)
{
    for (uint64_t n2 = 1; n2 <= 32; ++n2) {
        for (uint64_t n1 = 1; n1 <= n2; ++n1)
            CHECK(check_consistency_pair(n1, n2));
    }
    CHECK(check_consistency_pair(1, 200));
    CHECK(check_consistency_pair(63, 200));
    CHECK(check_consistency_pair(128, 257));
    return true;
}

static bool test_shape_generator(void)
{
    struct zcl_mmb simulated;
    struct zcl_mmb_mountain generated[ZCL_MMB_MAX_MOUNTAINS];
    uint8_t zero[32] = {0};
    zcl_mmb_init(&simulated);
    for (uint64_t n = 0; n <= 2048; ++n) {
        size_t count = zcl_mmb_shape(n, generated);
        uint64_t start = 0;
        CHECK(count == simulated.num_mountains);
        for (size_t i = 0; i < count; ++i) {
            CHECK(generated[i].height < 64);
            CHECK(generated[i].leaf_start == start);
            CHECK(generated[i].height == simulated.mountains[i].height);
            CHECK(generated[i].leaf_start == simulated.mountains[i].leaf_start);
            start += UINT64_C(1) << generated[i].height;
        }
        CHECK(start == n);
        CHECK(zcl_mmb_append_hash(&simulated, zero));
    }
    return true;
}

static bool test_multiproof_subsets(size_t leaves)
{
    static struct zcl_mmb_multiproof proof;
    struct zcl_mmb_tree tree;
    uint64_t indices[8];
    uint8_t root[32];
    unsigned limit = 1U << leaves;
    CHECK(fill_tree(&tree, leaves, NULL));
    zcl_mmb_tree_root(&tree, root);
    for (unsigned mask = 1; mask < limit; ++mask) {
        size_t count = 0;
        for (size_t i = 0; i < leaves; ++i) {
            if ((mask & (1U << i)) != 0)
                indices[count++] = i;
        }
        CHECK(zcl_mmb_multiproof_build(&tree, indices, count, &proof));
        CHECK(zcl_mmb_multiproof_verify(&proof, root));
        if (leaves == 4 && mask == 3)
            CHECK(proof.sibling_count == 1);
    }
    zcl_mmb_tree_free(&tree);
    return true;
}

static bool test_steiner_pair(void)
{
    static struct zcl_mmb_multiproof proof;
    static struct zcl_mmb_multiproof tampered;
    struct zcl_mmb_tree tree;
    uint64_t indices[2] = {0, 1};
    uint8_t root[32];
    CHECK(fill_tree(&tree, 4, NULL));
    zcl_mmb_tree_root(&tree, root);
    CHECK(zcl_mmb_multiproof_build(&tree, indices, 2, &proof));
    CHECK(proof.sibling_count == 1);
    CHECK(proof.sibling_heights[0] == 1);
    CHECK(zcl_mmb_multiproof_verify(&proof, root));
    memcpy(&tampered, &proof, sizeof(proof));
    ++tampered.sibling_count;
    CHECK(!zcl_mmb_multiproof_verify(&tampered, root));
    memcpy(&tampered, &proof, sizeof(proof));
    ++tampered.sibling_heights[0];
    CHECK(!zcl_mmb_multiproof_verify(&tampered, root));
    zcl_mmb_tree_free(&tree);
    return true;
}

static bool test_verifier_bounds(void)
{
    static struct zcl_mmb_proof inclusion;
    static struct zcl_mmb_multiproof multi;
    static struct zcl_mmb_consistency consistency;
    uint8_t root[32] = {0};
    inclusion.num_leaves = UINT64_C(1000000000000);
    inclusion.num_mountains = 1;
    CHECK(!zcl_mmb_proof_verify(&inclusion, root));
    multi.num_leaves = UINT64_C(1000000000000);
    multi.count = 1;
    multi.num_mountains = 1;
    CHECK(!zcl_mmb_multiproof_verify(&multi, root));
    multi.sibling_count = ZCL_MMB_MAX_MULTI_SIBLINGS + 1;
    CHECK(!zcl_mmb_multiproof_verify(&multi, root));
    consistency.n1 = 1;
    consistency.n2 = UINT64_C(1000000000000);
    consistency.count = 1;
    consistency.num_mountains = 1;
    CHECK(!zcl_mmb_consistency_verify(&consistency, root, root));
    consistency.count = 0;
    CHECK(!zcl_mmb_consistency_verify(&consistency, root, root));
    consistency.count = ZCL_MMB_MAX_MOUNTAINS + 1;
    CHECK(!zcl_mmb_consistency_verify(&consistency, root, root));
    CHECK(ZCL_MMB_MAX_INLINE_LEAF == 134);
    return true;
}

int main(void)
{
    if (!test_hash_domains() || !test_roots() || !test_inclusion() ||
        !test_multiproof() || !test_consistency() || !test_shape_generator() ||
        !test_multiproof_subsets(4) || !test_multiproof_subsets(8) ||
        !test_steiner_pair() || !test_verifier_bounds())
        return 1;
    printf("PASS: mmb_generic (%u checks)\n", checks);
    return 0;
}
