/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: canonical manifest hash vectors, independent tree shapes and refusals. */
#include "test/test_core.h"
#include "blobmerkle/blobmerkle.h"
#include "sha3/sha3.h"
#include <stdio.h>
#include <string.h>

static struct bmerk_item bmt_items[BMERK_MAX_LEAVES];
static uint8_t bmt_names[BMERK_MAX_LEAVES][6];
static uint8_t bmt_work[BMERK_MAX_LEAVES][32];
static uint8_t bmt_long_path[BMERK_MAX_PATH];
static int bmt_chunk_codec(void);
static int bmt_chunk_receive(void);
static int bmt_chunk_bounds(void);

static void bmt_fixture(void)
{
    memset(bmt_items, 0, sizeof(bmt_items));
    for (size_t i = 0; i < BMERK_MAX_LEAVES; ++i) {
        (void)snprintf((char *)bmt_names[i], 6, "%05u", (unsigned)i);
        bmt_items[i].path = bmt_names[i];
        bmt_items[i].path_len = 5;
    }
}

/* Separate recursive RFC-split oracle, with explicit byte preimages. No
 * production codec, domains, reduction or proof helpers are reused. */
static void bmt_oracle_leaf(const struct bmerk_item *item, uint8_t out[32])
{
    static const uint8_t tag[] = {0,'Z','2','3','B','M','/','l','e','a','f','/','v','1'};
    uint8_t len[2] = {(uint8_t)item->path_len, (uint8_t)(item->path_len >> 8)};
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, tag, sizeof(tag));
    sha3_256_write(&ctx, len, 2);
    sha3_256_write(&ctx, item->path, item->path_len);
    sha3_256_write(&ctx, item->blob_sha3, 32);
    sha3_256_finalize(&ctx, out);
}

static void bmt_oracle_node(const uint8_t left[32], const uint8_t right[32],
                            uint8_t out[32])
{
    uint8_t bytes[78] = {1,'Z','2','3','B','M','/','n','o','d','e','/','v','1'};
    memcpy(bytes + 14, left, 32);
    memcpy(bytes + 46, right, 32);
    sha3_256(bytes, sizeof(bytes), out);
}

static void bmt_oracle(const struct bmerk_item *items, size_t count,
                       uint8_t out[32])
{
    if (count == 1) {
        bmt_oracle_leaf(items, out);
        return;
    }
    size_t split = 1;
    while (split <= (count - 1) / 2) split *= 2;
    uint8_t left[32], right[32];
    bmt_oracle(items, split, left);
    bmt_oracle(items + split, count - split, right);
    bmt_oracle_node(left, right, out);
}

static bool bmt_hex_equal(const uint8_t bytes[32], const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        if (hex[2*i] != digits[bytes[i] >> 4]) return false;
        if (hex[2*i+1] != digits[bytes[i] & 15]) return false;
    }
    return true;
}

static int bmt_vectors(void)
{
    int failures = 0;
    TEST("blobmerkle: independent OpenSSL SHA3-256 fixed preimages") {
        /* Generated using openssl dgst -sha3-256, independently of this
         * implementation; domain strings have no trailing NUL. */
        static const size_t lengths[] = {1,255,256,65535};
        static const char *const expected[] = {
            "5eb2846305d5f5a5f65f95cb664d2085dc55cf725f15ebd9e0fdb5134ca47b49",
            "b0f0e91f3fcb1cce54d3b5496a63afa05338173f30aba7d96d2d5ac224f16854",
            "02c8f83d15f0b6e279816c073292a285c22251994e010a06429e3b79ceef6351",
            "325d19569c22c4f938562d6761d42caaf65ee86cfe2b931cb1e69047b9f292f5"
        };
        struct bmerk_result out;
        ASSERT(bmerk_root(NULL, 0, NULL, 0, &out));
        ASSERT(bmt_hex_equal(out.root, "c43b018175e05120d06e7be88e9eb622e84043e595a85a05b52da091a0a022ea"));
        memset(bmt_long_path, 'a', sizeof(bmt_long_path));
        struct bmerk_item item = {.path = bmt_long_path};
        for (size_t i = 0; i < 4; ++i) {
            item.path_len = lengths[i];
            ASSERT(bmerk_root(&item, 1, bmt_work, 1, &out));
            ASSERT(bmt_hex_equal(out.root, expected[i]));
        }
        struct bmerk_item pair[2] = {
            {.path = (const uint8_t *)"a", .path_len = 1},
            {.path = (const uint8_t *)"b", .path_len = 1}
        };
        ASSERT(bmerk_root(pair, 2, bmt_work, 2, &out));
        ASSERT(bmt_hex_equal(out.root, "7e638f0a1e28e3823fb35b9e15f77b1ef2e836a12dadb9fff401a09320474427"));
        PASS();
    } _test_next:;
    return failures;
}

static bool bmt_one_proof(size_t count, size_t index, const uint8_t root[32])
{
    struct bmerk_result proof;
    if (!bmerk_prove(bmt_items, count, index, bmt_work, count, &proof)) return false;
    if (!bmerk_verify_proof(&bmt_items[index], &proof, root, count, index)) return false;
    for (size_t j = 0; j < proof.used; ++j) {
        proof.siblings[j][0] ^= 1;
        bool accepted = bmerk_verify_proof(&bmt_items[index], &proof, root, count, index);
        proof.siblings[j][0] ^= 1;
        if (accepted) return false;
    }
    return true;
}

static int bmt_shapes(void)
{
    int failures = 0;
    TEST("blobmerkle: RFC split shapes and inclusion across size boundaries") {
        static const size_t counts[] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,
                                        31,32,33,255,256,257,65535,65536};
        for (size_t k = 0; k < sizeof(counts)/sizeof(counts[0]); ++k) {
            size_t n = counts[k];
            struct bmerk_result out;
            uint8_t oracle[32];
            ASSERT(bmerk_root(bmt_items, n, bmt_work, n, &out));
            bmt_oracle(bmt_items, n, oracle);
            ASSERT(memcmp(out.root, oracle, 32) == 0);
            ASSERT_EQ(out.count, n);
            ASSERT_EQ(out.index, n);
            ASSERT_EQ(out.used, 0u);
            if (n <= 33) {
                for (size_t i = 0; i < n; ++i) ASSERT(bmt_one_proof(n, i, oracle));
            } else {
                ASSERT(bmt_one_proof(n, 0, oracle));
                ASSERT(bmt_one_proof(n, n/2, oracle));
                ASSERT(bmt_one_proof(n, n-1, oracle));
            }
        }
        PASS();
    } _test_next:;
    return failures;
}

static int bmt_tampering(void)
{
    int failures = 0;
    TEST("blobmerkle: reject proof mutations and duplicate-last tree") {
        struct bmerk_result proof, changed;
        ASSERT(bmerk_prove(bmt_items, 5, 0, bmt_work, 5, &proof));
        changed = proof; changed.used--;
        ASSERT(!bmerk_verify_proof(bmt_items, &changed, proof.root, 5, 0));
        changed = proof; changed.used++;
        ASSERT(!bmerk_verify_proof(bmt_items, &changed, proof.root, 5, 0));
        changed.used = BMERK_MAX_DEPTH + 1;
        ASSERT(!bmerk_verify_proof(bmt_items, &changed, proof.root, 5, 0));
        changed = proof; changed.root[0] ^= 1;
        ASSERT(!bmerk_verify_proof(bmt_items, &changed, proof.root, 5, 0));
        changed = proof;
        memcpy(changed.siblings[0], proof.siblings[1], 32);
        memcpy(changed.siblings[1], proof.siblings[0], 32);
        ASSERT(!bmerk_verify_proof(bmt_items, &changed, proof.root, 5, 0));
        struct bmerk_item item = bmt_items[0];
        item.blob_sha3[0] = 1;
        ASSERT(!bmerk_verify_proof(&item, &proof, proof.root, 5, 0));
        ASSERT(!bmerk_verify_proof(bmt_items + 1, &proof, proof.root, 5, 0));
        ASSERT(!bmerk_verify_proof(bmt_items, &proof, proof.root, 4, 0));
        ASSERT(!bmerk_verify_proof(bmt_items, &proof, proof.root, 5, 1));
        uint8_t left[32], last[32], padded[32];
        bmt_oracle(bmt_items, 2, left);
        bmt_oracle_leaf(bmt_items + 2, last);
        bmt_oracle_node(last, last, last);
        bmt_oracle_node(left, last, padded);
        ASSERT(bmerk_prove(bmt_items, 3, 2, bmt_work, 3, &proof));
        ASSERT(memcmp(proof.root, padded, 32) != 0);
        ASSERT(!bmerk_verify_proof(bmt_items + 2, &proof, padded, 3, 2));
        PASS();
    } _test_next:;
    return failures;
}

static bool bmt_refused(const struct bmerk_item *items, size_t count,
                        uint8_t (*work)[32], size_t rows)
{
    struct bmerk_result out, before;
    memset(&out, 0xa5, sizeof(out));
    memcpy(&before, &out, sizeof(out));
    if (bmerk_root(items, count, work, rows, &out)) return false;
    return memcmp(&before, &out, sizeof(out)) == 0;
}

static int bmt_paths(void)
{
    int failures = 0;
    TEST("blobmerkle: strict relative paths and unsigned lexical ordering") {
        static const char *const bad[] = {"", "/a", "a/", "a//b", ".", "..", "a/./b",
            "a/../b", "a\\b", "a:b", "a b", "a\tb", "\177", "\200"};
        struct bmerk_item item = {0};
        for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
            item.path = (const uint8_t *)bad[i]; item.path_len = strlen(bad[i]);
            ASSERT(bmt_refused(&item, 1, bmt_work, 1));
        }
        item.path = (const uint8_t *)"a\0b"; item.path_len = 3;
        ASSERT(bmt_refused(&item, 1, bmt_work, 1));
        ASSERT(!bmerk_root(bmt_items, 1, bmt_work, 1,
                          (struct bmerk_result *)(uintptr_t)(UINTPTR_MAX - 1)));
        item.path = bmt_long_path; item.path_len = (size_t)BMERK_MAX_PATH + 1;
        ASSERT(bmt_refused(&item, 1, bmt_work, 1));
        struct bmerk_item pair[2] = {bmt_items[0], bmt_items[0]};
        ASSERT(bmt_refused(pair, 2, bmt_work, 2));
        pair[1].blob_sha3[0] = 1;
        ASSERT(bmt_refused(pair, 2, bmt_work, 2));
        pair[0] = bmt_items[1]; pair[1] = bmt_items[0];
        ASSERT(bmt_refused(pair, 2, bmt_work, 2));
        pair[0].path = (const uint8_t *)"a"; pair[0].path_len = 1;
        pair[1].path = (const uint8_t *)"a/b"; pair[1].path_len = 3;
        struct bmerk_result out;
        ASSERT(bmerk_root(pair, 2, bmt_work, 2, &out));
        PASS();
    } _test_next:;
    return failures;
}

static int bmt_zero_capacity(void)
{
    int failures = 0;
    TEST("blobmerkle: zero scratch capacity refuses nonempty trees") {
        ASSERT(bmt_refused(bmt_items, 1, bmt_work, 0));
        ASSERT(bmt_refused(bmt_items, 1, NULL, 0));
        struct bmerk_result out, before;
        memset(&out, 0xa5, sizeof(out));
        memcpy(&before, &out, sizeof(out));
        ASSERT(!bmerk_prove(bmt_items, 1, 0, bmt_work, 0, &out));
        ASSERT(memcmp(&before, &out, sizeof(out)) == 0);
        ASSERT(bmerk_root(NULL, 0, NULL, 0, &out));
        ASSERT(bmt_hex_equal(out.root, "c43b018175e05120d06e7be88e9eb622e84043e595a85a05b52da091a0a022ea"));
        PASS();
    } _test_next:;
    return failures;
}

static int bmt_bounds(void)
{
    int failures = 0;
    TEST("blobmerkle: bounds fail before unsafe arithmetic or dereference") {
        struct bmerk_result out;
        ASSERT(bmt_refused(NULL, 1, bmt_work, 1));
        ASSERT(bmt_refused(bmt_items, 1, NULL, 1));
        ASSERT(bmt_refused(bmt_items, 2, bmt_work, 1));
        ASSERT(bmt_refused(bmt_items, SIZE_MAX, bmt_work, SIZE_MAX));
        ASSERT(!bmerk_root(bmt_items, 1, bmt_work, 1, NULL));
        const struct bmerk_item *wrap = (const struct bmerk_item *)(uintptr_t)(UINTPTR_MAX - 1);
        ASSERT(bmt_refused(wrap, 1, bmt_work, 1));
        struct bmerk_item item = bmt_items[0];
        item.path = (const uint8_t *)(uintptr_t)UINTPTR_MAX; item.path_len = 2;
        ASSERT(bmt_refused(&item, 1, bmt_work, 1));
        ASSERT(bmt_refused(bmt_items, 1, (uint8_t (*)[32])(uintptr_t)(UINTPTR_MAX - 1), 1));
        ASSERT(bmerk_prove(bmt_items, 1, 0, bmt_work, 1, &out));
        ASSERT_EQ(out.used, 0u);
        ASSERT(!bmerk_verify_proof(bmt_items, &out, out.root, 0, 0));
        ASSERT(!bmerk_verify_proof(bmt_items, &out, out.root, BMERK_MAX_LEAVES + 1u, 0));
        ASSERT(!bmerk_verify_proof(bmt_items, &out, out.root, 1, 1));
        ASSERT(!bmerk_verify_proof(NULL, &out, out.root, 1, 0));
        ASSERT(!bmerk_verify_proof(bmt_items, NULL, out.root, 1, 0));
        ASSERT(!bmerk_verify_proof(bmt_items, &out, NULL, 1, 0));
        PASS();
    } _test_next:;
    return failures;
}

static int bmt_aliases(void)
{
    int failures = 0;
    TEST("blobmerkle: reject overlapping descriptors paths scratch and output") {
        union {
            struct bmerk_result result;
            struct bmerk_item item;
            uint8_t rows[32][32];
        } storage;
        memset(&storage, 0xa5, sizeof(storage));
        struct bmerk_result before;
        memcpy(&before, &storage.result, sizeof(before));
        ASSERT(!bmerk_root(bmt_items, 1, storage.rows, 1, &storage.result));
        ASSERT(memcmp(&before, &storage.result, sizeof(before)) == 0);
        storage.item = bmt_items[0];
        memcpy(&before, &storage.result, sizeof(before));
        ASSERT(!bmerk_root(&storage.item, 1, bmt_work, 1, &storage.result));
        ASSERT(memcmp(&before, &storage.result, sizeof(before)) == 0);
        ASSERT(bmt_refused(&storage.item, 1, storage.rows, 1));
        struct bmerk_item item = bmt_items[0];
        item.path = storage.rows[0]; item.path_len = 1;
        storage.rows[0][0] = 'a';
        ASSERT(bmt_refused(&item, 1, storage.rows, 1));
        memcpy(&before, &storage.result, sizeof(before));
        ASSERT(!bmerk_root(&item, 1, bmt_work, 1, &storage.result));
        ASSERT(memcmp(&before, &storage.result, sizeof(before)) == 0);
        /* Audit regression: reject a long overlapping path before examining
         * disposable bytes; the declared span is accessible in this fixture. */
        item.path = bmt_work[0]; item.path_len = BMERK_MAX_PATH;
        memset(bmt_work, 'a', BMERK_MAX_PATH);
        ASSERT(bmt_refused(&item, 1, bmt_work, 1));
        struct bmerk_item pair[2] = {
            {.path = (const uint8_t *)"a", .path_len = 1},
            {.path = storage.rows[0], .path_len = 1}
        };
        storage.rows[0][0] = 'b';
        ASSERT(bmt_refused(pair, 2, storage.rows, 2));
        memcpy(&before, &storage.result, sizeof(before));
        ASSERT(!bmerk_root(pair, 2, bmt_work, 2, &storage.result));
        ASSERT(memcmp(&before, &storage.result, sizeof(before)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int bmt_storage(void)
{
    int failures = 0;
    TEST("blobmerkle: exact adjacency canaries and failed proof output") {
        struct {
            uint8_t before[32];
            uint8_t work[2][32];
            uint8_t after[32];
            struct bmerk_result out;
        } arena;
        memset(&arena, 0x5a, sizeof(arena));
        struct bmerk_item item = {.path = arena.after, .path_len = 1};
        arena.after[0] = 'a';
        ASSERT(bmerk_root(&item, 1, arena.work, 1, &arena.out));
        for (size_t i = 0; i < 32; ++i) {
            ASSERT_EQ(arena.before[i], 0x5a);
            ASSERT_EQ(arena.work[1][i], 0x5a);
        }
        ASSERT_EQ(arena.after[0], 'a');
        for (size_t i = 1; i < 32; ++i) ASSERT_EQ(arena.after[i], 0x5a);
        struct bmerk_result before;
        memcpy(&before, &arena.out, sizeof(before));
        ASSERT(!bmerk_prove(NULL, 0, 0, NULL, 0, &arena.out));
        ASSERT(memcmp(&before, &arena.out, sizeof(before)) == 0);
        ASSERT(!bmerk_prove(bmt_items, 1, 1, arena.work, 1, &arena.out));
        ASSERT(memcmp(&before, &arena.out, sizeof(before)) == 0);
        /* Only used scratch rows participate in the overlap contract. */
        item.path = arena.work[1]; item.path_len = 1;
        arena.work[1][0] = 'b';
        ASSERT(bmerk_root(&item, 1, arena.work, 2, &arena.out));
        PASS();
    } _test_next:;
    return failures;
}

static int bmt_null_path(void)
{
    int failures = 0;
    TEST("blobmerkle: null paths refuse root and proof without changing output") {
        struct bmerk_item item = {.path = NULL, .path_len = 1};
        ASSERT(bmt_refused(&item, 1, bmt_work, 1));
        struct bmerk_result proof, saved;
        ASSERT(bmerk_prove(bmt_items, 1, 0, bmt_work, 1, &proof));
        memcpy(&saved, &proof, sizeof proof);
        ASSERT(!bmerk_prove(&item, 1, 0, bmt_work, 1, &proof));
        ASSERT(memcmp(&proof, &saved, sizeof proof) == 0);
        ASSERT(!bmerk_verify_proof(&item, &proof, proof.root, 1, 0));
        PASS();
    } _test_next:;
    return failures;
}

enum { BMT_SIMD_LEAVES = 64 };

static void bmt_scalar_path(const uint8_t leaves[][32], size_t count,
                            size_t index, struct bmerk_result *out)
{
    uint8_t work[BMT_SIMD_LEAVES][32];
    memcpy(work, leaves, count * sizeof(*work));
    *out = (struct bmerk_result){.count = count, .index = index};
    while (count > 1) {
        size_t sibling = index ^ 1u;
        if (sibling < count)
            memcpy(out->siblings[out->used++], work[sibling], 32);
        size_t pairs = count / 2;
        for (size_t row = 0; row < pairs; ++row)
            bmt_oracle_node(work[2 * row], work[2 * row + 1], work[row]);
        if (count % 2) memcpy(work[pairs], work[count - 1], 32);
        count = pairs + count % 2;
        index /= 2;
    }
    memcpy(out->root, work[0], 32);
}

/* These fixtures have one byte per chunk, and all metadata fits one byte. */
static void bmt_scalar_chunk(uint8_t index, uint8_t count, uint8_t byte,
                             uint8_t out[32])
{
    uint8_t bytes[40] = "\003Z23BM/chunk/v1";
    bytes[15] = index;
    bytes[19] = count;
    bytes[23] = count;
    bytes[31] = 1;
    bytes[39] = byte;
    sha3_256(bytes, sizeof(bytes), out);
}

static void bmt_mixed_items(struct bmerk_item items[BMT_SIMD_LEAVES],
                            uint8_t paths[BMT_SIMD_LEAVES][255])
{
    static const size_t lengths[] = {86, 88, 87, 89, 255};
    for (size_t i = 0; i < BMT_SIMD_LEAVES; ++i) {
        memset(paths[i], 'z', sizeof(paths[i]));
        paths[i][0] = i == 0 ? 'a' : 'b';
        paths[i][1] = (uint8_t)('0' + i / 10);
        paths[i][2] = (uint8_t)('0' + i % 10);
        items[i].path = paths[i];
        items[i].path_len = i == 0 ? 1 : lengths[(i - 1) % 5];
        for (size_t byte = 0; byte < 32; ++byte)
            items[i].blob_sha3[byte] = (uint8_t)(i * 37 + byte * 11);
    }
}

static bool bmt_manifest_proof(const struct bmerk_item *items, size_t count,
                               size_t index, const struct bmerk_result *expected)
{
    struct bmerk_result actual;
    if (!bmerk_prove(items, count, index, bmt_work, count, &actual)) return false;
    if (actual.count != count || actual.index != index || actual.used != expected->used)
        return false;
    if (memcmp(actual.siblings, expected->siblings, 32 * expected->used) != 0)
        return false;
    return bmerk_verify_proof(&items[index], &actual, expected->root, count, index);
}

static bool bmt_manifest_parity(const struct bmerk_item *items, size_t count)
{
    struct bmerk_result actual;
    uint8_t root[32];
    const uint8_t empty[] = "\002Z23BM/empty/v1";
    if (count == 0) sha3_256(empty, sizeof(empty) - 1, root);
    else bmt_oracle(items, count, root);
    if (!bmerk_root(items, count, bmt_work, count, &actual)) return false;
    if (memcmp(actual.root, root, 32) != 0 || actual.count != count ||
        actual.index != count || actual.used != 0) return false;
    if (count == 0)
        return !bmerk_prove(items, count, 0, bmt_work, count, &actual) &&
               !bmerk_verify_proof(items, &actual, root, 0, 0);

    uint8_t leaves[BMT_SIMD_LEAVES][32];
    for (size_t i = 0; i < count; ++i) bmt_oracle_leaf(&items[i], leaves[i]);
    for (size_t i = 0; i < count; ++i) {
        struct bmerk_result expected;
        bmt_scalar_path(leaves, count, i, &expected);
        if (memcmp(expected.root, root, 32) != 0 ||
            !bmt_manifest_proof(items, count, i, &expected)) return false;
    }
    return true;
}

static bool bmt_chunk_parity(uint32_t count)
{
    struct blobmerkle_proof proof = {0};
    uint8_t root[32] = {0};
    if (count == 0)
        return !blobmerkle_prove(bmt_work, 0, 0, 0, 0, &proof, root) &&
               !blobmerkle_verify(&proof, root, 1, root);

    uint8_t leaves[BMT_SIMD_LEAVES][32];
    for (uint32_t i = 0; i < count; ++i)
        bmt_scalar_chunk((uint8_t)i, (uint8_t)count, (uint8_t)(i * 23), leaves[i]);
    for (uint32_t i = 0; i < count; ++i) {
        struct bmerk_result expected;
        bmt_scalar_path(leaves, count, i, &expected);
        memcpy(bmt_work, leaves, count * sizeof(*leaves));
        if (!blobmerkle_prove(bmt_work, count, count, count, i, &proof, root))
            return false;
        if (proof.count != count || proof.index != i || proof.total_bytes != count ||
            proof.depth != expected.used) return false;
        if (memcmp(root, expected.root, 32) != 0 ||
            memcmp(proof.siblings, expected.siblings, 32 * expected.used) != 0)
            return false;
        uint8_t byte = (uint8_t)(i * 23);
        if (!blobmerkle_verify(&proof, &byte, 1, expected.root)) return false;
    }
    return true;
}

static int bmt_batch_parity(void)
{
    int failures = 0;
    TEST("blobmerkle: scalar parity for SIMD widths and mixed path boundaries") {
        static const uint32_t counts[] = {0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16,
                                          17, 31, 32, 33, 64};
        struct bmerk_item items[BMT_SIMD_LEAVES];
        uint8_t paths[BMT_SIMD_LEAVES][255];
        bmt_mixed_items(items, paths);
        for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i) {
            ASSERT(bmt_manifest_parity(items, counts[i]));
            ASSERT(bmt_chunk_parity(counts[i]));
        }
        PASS();
    } _test_next:;
    return failures;
}

int test_blobmerkle(void)
{
    bmt_fixture();
    int failures = bmt_vectors();
    failures += bmt_null_path();
    failures += bmt_shapes();
    failures += bmt_tampering();
    failures += bmt_paths();
    failures += bmt_bounds();
    failures += bmt_zero_capacity();
    failures += bmt_aliases();
    failures += bmt_storage();
    failures += bmt_chunk_codec();
    failures += bmt_chunk_receive();
    failures += bmt_chunk_bounds();
    failures += bmt_batch_parity();
    return failures;
}

static uint8_t bmt_chunks[5][3] = {{1,2,3},{4,5,6},{7,8,9},{10,11,12},{13,0,0}};

static void bmt_chunk_oracle(uint8_t root[32])
{
    uint8_t leaves[5][32];
    for (uint8_t i = 0; i < 5; ++i) {
        uint8_t preimage[42] = {3,'Z','2','3','B','M','/','c','h','u','n','k','/','v','1'};
        size_t length = i == 4 ? 1 : 3;
        preimage[15] = i;
        preimage[19] = 5;
        preimage[23] = 13;
        preimage[31] = (uint8_t)length;
        memcpy(preimage + 39, bmt_chunks[i], length);
        sha3_256(preimage, 39 + length, leaves[i]);
    }
    bmt_oracle_node(leaves[0], leaves[1], leaves[0]);
    bmt_oracle_node(leaves[2], leaves[3], leaves[1]);
    bmt_oracle_node(leaves[0], leaves[1], leaves[0]);
    bmt_oracle_node(leaves[0], leaves[4], root);
}

static bool bmt_chunk_proof(uint32_t index, struct blobmerkle_proof *p,
                             uint8_t root[32])
{
    for (uint32_t i = 0; i < 5; ++i)
        if (!blobmerkle_chunk_leaf(i, 5, 13, bmt_chunks[i],
                                   i == 4 ? 1 : 3, bmt_work[i])) return false;
    return blobmerkle_prove(bmt_work, 5, 5, 13, index, p, root);
}

static int bmt_chunk_codec(void)
{
    int failures = 0;
    TEST("blobmerkle: chunk proof codec strict canonical framing") {
        struct blobmerkle_proof p, decoded, before;
        uint8_t root[32], bytes[BLOBMERKLE_PROOF_MAX_BYTES + 1];
        size_t length = 0;
        ASSERT(bmt_chunk_proof(4, &p, root));
        uint8_t oracle[32];
        bmt_chunk_oracle(oracle);
        ASSERT(memcmp(root, oracle, 32) == 0);
        ASSERT_EQ(p.depth, 1u);
        ASSERT(blobmerkle_proof_encode(&p, bytes, sizeof(bytes), &length));
        ASSERT_EQ(length, 50u);
        ASSERT_EQ(bytes[0], 1u);
        ASSERT_EQ(bytes[1], 4u);
        ASSERT_EQ(bytes[5], 5u);
        ASSERT_EQ(bytes[9], 13u);
        ASSERT_EQ(bytes[17], 1u);
        uint8_t expected[50] = {1,4,0,0,0,5,0,0,0,13};
        expected[17] = 1;
        memcpy(expected + 18, p.siblings[0], 32);
        ASSERT(memcmp(expected, bytes, sizeof(expected)) == 0);
        ASSERT(blobmerkle_proof_decode(bytes, length, &decoded));
        ASSERT(memcmp(&decoded, &p, sizeof(p)) == 0);
        before = decoded;
        for (size_t n = 0; n < length; ++n) {
            ASSERT(!blobmerkle_proof_decode(bytes, n, &decoded));
            ASSERT(memcmp(&decoded, &before, sizeof(before)) == 0);
        }
        ASSERT(!blobmerkle_proof_decode(bytes, length + 1, &decoded));
        bytes[0] = 2;
        ASSERT(!blobmerkle_proof_decode(bytes, length, &decoded));
        bytes[0] = 1; bytes[17] = 17;
        ASSERT(!blobmerkle_proof_decode(bytes, length, &decoded));
        bytes[17] = 2;
        ASSERT(!blobmerkle_proof_decode(bytes, length, &decoded));
        bytes[17] = 1; bytes[5] = 0;
        ASSERT(!blobmerkle_proof_decode(bytes, length, &decoded));
        bytes[5] = 5; bytes[9] = 4;
        ASSERT(!blobmerkle_proof_decode(bytes, length, &decoded));
        length = 777;
        ASSERT(!blobmerkle_proof_encode(&p, bytes, 49, &length));
        ASSERT_EQ(length, 777u);
        PASS();
    } _test_next:;
    return failures;
}

static bool bmt_chunk_poison(struct blobmerkle_recv *recv,
                              const struct blobmerkle_proof *p)
{
    struct blobmerkle_recv before = *recv;
    struct blobmerkle_proof bad = *p;
    bad.siblings[0][0] ^= 1;
    if (blobmerkle_recv_accept_chunk(recv, p->index, bmt_chunks[p->index], 3, &bad)) return false;
    if (memcmp(recv, &before, sizeof(before)) != 0) return false;
    bad = *p; bad.total_bytes++;
    if (blobmerkle_recv_accept_chunk(recv, p->index, bmt_chunks[p->index], 3, &bad)) return false;
    bad = *p; bad.index = bad.count;
    if (blobmerkle_recv_accept_chunk(recv, p->index, bmt_chunks[p->index], 3, &bad)) return false;
    if (blobmerkle_recv_accept_chunk(recv, p->index + 1, bmt_chunks[p->index], 3, p)) return false;
    uint8_t corrupt[3];
    memcpy(corrupt, bmt_chunks[p->index], sizeof(corrupt));
    corrupt[0] ^= 1;
    if (blobmerkle_recv_accept_chunk(recv, p->index, corrupt, 3, p)) return false;
    if (blobmerkle_recv_accept_chunk(recv, p->index, bmt_chunks[p->index], 2, p)) return false;
    return memcmp(recv, &before, sizeof(before)) == 0;
}

static int bmt_chunk_receive(void)
{
    int failures = 0;
    TEST("blobmerkle: out of order receive poisoning cannot consume slots") {
        struct blobmerkle_proof p;
        struct blobmerkle_recv recv;
        uint8_t root[32];
        ASSERT(bmt_chunk_proof(0, &p, root));
        ASSERT(blobmerkle_recv_init(&recv, root, 13, 3));
        ASSERT_EQ(blobmerkle_recv_next_missing(&recv, 0), 0u);
        ASSERT(bmt_chunk_poison(&recv, &p));
        ASSERT_EQ(blobmerkle_recv_next_missing(&recv, 2), 2u);
        ASSERT(bmt_chunk_proof(4, &p, root));
        struct blobmerkle_recv before = recv;
        ASSERT(!blobmerkle_recv_accept_chunk(&recv, 4, bmt_chunks[4], 3, &p));
        ASSERT(memcmp(&recv, &before, sizeof(recv)) == 0);
        static const uint32_t order[] = {4,3,1,0,2};
        for (size_t i = 0; i < 5; ++i) {
            uint32_t index = order[i];
            ASSERT(bmt_chunk_proof(index, &p, root));
            size_t length = index == 4 ? 1 : 3;
            ASSERT(blobmerkle_recv_accept_chunk(&recv, index, bmt_chunks[index], length, &p));
            ASSERT(!blobmerkle_recv_accept_chunk(&recv, index, bmt_chunks[index], length, &p));
            ASSERT_EQ(blobmerkle_recv_missing_count(&recv), 4u - i);
            ASSERT_EQ(blobmerkle_recv_complete(&recv), i == 4);
        }
        ASSERT(blobmerkle_recv_complete(&recv));
        ASSERT_EQ(blobmerkle_recv_next_missing(&recv, 0), 5u);
        ASSERT_EQ(blobmerkle_recv_next_missing(&recv, UINT32_MAX), 5u);
        PASS();
    } _test_next:;
    return failures;
}

static int bmt_chunk_bounds(void)
{
    int failures = 0;
    TEST("blobmerkle: empty single maximum and overflow geometry") {
        struct blobmerkle_recv recv, before;
        struct bmerk_result empty;
        struct blobmerkle_proof p = {.count=1,.total_bytes=1};
        uint8_t root[32], byte = 1;
        ASSERT(bmerk_root(NULL, 0, NULL, 0, &empty));
        memset(&recv, 0, sizeof(recv));
        ASSERT(!blobmerkle_recv_init(&recv, empty.root, 0, 3));
        ASSERT(!blobmerkle_recv_complete(&recv));
        ASSERT(!blobmerkle_recv_accept_chunk(&recv, 0, &byte, 1, &p));
        ASSERT(blobmerkle_chunk_leaf(0, 1, 1, &byte, 1, root));
        ASSERT(blobmerkle_recv_init(&recv, root, 1, 3));
        ASSERT(blobmerkle_recv_accept_chunk(&recv, 0, &byte, 1, &p));
        ASSERT(blobmerkle_recv_complete(&recv));
        before = recv;
        ASSERT(!blobmerkle_recv_init(&recv, root, UINT64_MAX, 1));
        ASSERT(memcmp(&before, &recv, sizeof(recv)) == 0);
        ASSERT(!blobmerkle_recv_init(&recv, root, 1, 0));
        ASSERT(!blobmerkle_recv_init(&recv, root, 0, 1));
        ASSERT(!blobmerkle_recv_init(&recv, root, BMERK_MAX_LEAVES+1u, 1));
        ASSERT(blobmerkle_recv_init(&recv, root, BMERK_MAX_LEAVES, 1));
        ASSERT_EQ(blobmerkle_recv_missing_count(&recv), BMERK_MAX_LEAVES);
        p.count = BMERK_MAX_LEAVES; p.total_bytes = BMERK_MAX_LEAVES;
        p.index = BMERK_MAX_LEAVES - 1; p.depth = BMERK_MAX_DEPTH;
        uint8_t wire[BLOBMERKLE_PROOF_MAX_BYTES]; size_t written;
        ASSERT(blobmerkle_proof_encode(&p, wire, sizeof(wire), &written));
        ASSERT_EQ(written, sizeof(wire));
        ASSERT(blobmerkle_proof_decode(wire, written, &p));
        ASSERT(!blobmerkle_chunk_leaf(0, 1, 1, &byte, SIZE_MAX, root));
        ASSERT(!blobmerkle_chunk_leaf(0, 1, 1, NULL, 1, root));
        PASS();
    } _test_next:;
    return failures;
}
