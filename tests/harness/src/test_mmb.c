/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Tests for Merkle Mountain Belt (MMB) — O(1) append, O(log k) proofs. */

#include "test/test_core.h"
#include "chain/mmb.h"
#include "models/mmb_leaf_store.h"
#include "crypto/sha3.h"
#include "storage/coins_kv.h"
#include "storage/progress_store.h"
#include "test/mmb_chain_fixture.h"
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif

/* Helper: create a test leaf with predictable data */
static void make_test_leaf(struct mmb_leaf *leaf, uint32_t height)
{
    memset(leaf, 0, sizeof(*leaf));
    /* Unique block hash from height */
    sha3_256((const uint8_t *)&height, 4, leaf->block_hash);
    leaf->height = height;
    leaf->timestamp = 1600000000 + height * 75;
    leaf->nBits = 0x1d00ffff;
    /* Sapling root and chain_work derived from height for determinism */
    uint32_t h2 = height + 1000000;
    sha3_256((const uint8_t *)&h2, 4, leaf->sapling_root);
    uint32_t h3 = height + 2000000;
    sha3_256((const uint8_t *)&h3, 4, leaf->chain_work);
}

/* ── Core structure tests ─────────────────────────────────── */

static int test_mmb_init_zero_root(void)
{
    int failures = 0;
    TEST("mmb: init produces zero root") {
        struct mmb m;
        mmb_init(&m);
        uint8_t root[32];
        mmb_root(&m, root);
        uint8_t zeros[32] = {0};
        ASSERT(memcmp(root, zeros, 32) == 0);
        ASSERT(m.num_leaves == 0);
        ASSERT(m.num_mountains == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_single_leaf(void)
{
    int failures = 0;
    TEST("mmb: single leaf root equals leaf hash") {
        struct mmb m;
        mmb_init(&m);
        struct mmb_leaf leaf;
        make_test_leaf(&leaf, 1);
        mmb_append(&m, &leaf);

        uint8_t root[32], expected[32];
        mmb_root(&m, root);
        mmb_hash_leaf(&leaf, expected);
        ASSERT(memcmp(root, expected, 32) == 0);
        ASSERT(m.num_leaves == 1);
        ASSERT(m.num_mountains == 1);
        ASSERT(m.mountains[0].height == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_two_leaves_merge(void)
{
    int failures = 0;
    TEST("mmb: two leaves merge into height-1 mountain") {
        struct mmb m;
        mmb_init(&m);
        struct mmb_leaf leaf;
        make_test_leaf(&leaf, 1);
        int merges1 = mmb_append(&m, &leaf);
        ASSERT(merges1 == 0);

        make_test_leaf(&leaf, 2);
        int merges2 = mmb_append(&m, &leaf);
        ASSERT(merges2 == 1);  /* should merge the two height-0 mountains */
        ASSERT(m.num_mountains == 1);
        ASSERT(m.mountains[0].height == 1);
        ASSERT(m.num_leaves == 2);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_three_leaves(void)
{
    int failures = 0;
    TEST("mmb: three leaves produce 2 peaks (lazy merge)") {
        struct mmb m;
        mmb_init(&m);
        struct mmb_leaf leaf;
        for (int i = 1; i <= 3; i++) {
            make_test_leaf(&leaf, i);
            mmb_append(&m, &leaf);
        }
        /* After 3 leaves with lazy merging:
         * Append 1: [h0]
         * Append 2: [h0, h0] → merge → [h1]
         * Append 3: [h1, h0] → no merge (different heights)
         * Result: 2 mountains */
        ASSERT(m.num_mountains == 2);
        ASSERT(m.mountains[0].height == 1);
        ASSERT(m.mountains[1].height == 0);
        ASSERT(m.num_leaves == 3);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_power_of_two(void)
{
    int failures = 0;
    TEST("mmb: power-of-two leaves converge to few peaks") {
        /* With lazy merging (max 2 merges per append: rightmost + deferred),
         * the structure stays compact. 4 leaves should produce ≤2 peaks. */
        struct mmb m;
        mmb_init(&m);
        struct mmb_leaf leaf;
        for (int i = 1; i <= 4; i++) {
            make_test_leaf(&leaf, i);
            mmb_append(&m, &leaf);
        }
        ASSERT(m.num_mountains <= 2);
        ASSERT(m.num_leaves == 4);

        /* After 8 leaves: should have ≤3 peaks */
        for (int i = 5; i <= 8; i++) {
            make_test_leaf(&leaf, i);
            mmb_append(&m, &leaf);
        }
        ASSERT(m.num_mountains <= 3);
        ASSERT(m.num_leaves == 8);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_o1_append(void)
{
    int failures = 0;
    TEST("mmb: O(1) append — at most 2 merges per append") {
        struct mmb m;
        mmb_init(&m);
        struct mmb_leaf leaf;

        /* Append 10000 leaves, verify each append does ≤2 merges
         * (1 rightmost + 1 deferred = O(1) hash operations) */
        for (int i = 1; i <= 10000; i++) {
            make_test_leaf(&leaf, i);
            int merges = mmb_append(&m, &leaf);
            ASSERT(merges >= 0 && merges <= 2);
        }
        ASSERT(m.num_leaves == 10000);
        /* Mountains should be O(log n) — well under 64 */
        ASSERT(m.num_mountains <= 30);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_deterministic(void)
{
    int failures = 0;
    TEST("mmb: deterministic — same inputs same root") {
        struct mmb m1, m2;
        mmb_init(&m1);
        mmb_init(&m2);
        struct mmb_leaf leaf;
        for (int i = 1; i <= 100; i++) {
            make_test_leaf(&leaf, i);
            mmb_append(&m1, &leaf);
            mmb_append(&m2, &leaf);
        }
        uint8_t root1[32], root2[32];
        mmb_root(&m1, root1);
        mmb_root(&m2, root2);
        ASSERT(memcmp(root1, root2, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_serialize_roundtrip(void)
{
    int failures = 0;
    TEST("mmb: serialize/deserialize roundtrip") {
        struct mmb m1;
        mmb_init(&m1);
        struct mmb_leaf leaf;
        for (int i = 1; i <= 50; i++) {
            make_test_leaf(&leaf, i);
            mmb_append(&m1, &leaf);
        }

        uint8_t buf[MMB_SERIALIZED_MAX];
        size_t sz = mmb_serialize(&m1, buf, sizeof(buf));
        ASSERT(sz > 0);

        struct mmb m2;
        ASSERT(mmb_deserialize(&m2, buf, sz));
        ASSERT(m2.num_leaves == m1.num_leaves);
        ASSERT(m2.num_mountains == m1.num_mountains);

        uint8_t r1[32], r2[32];
        mmb_root(&m1, r1);
        mmb_root(&m2, r2);
        ASSERT(memcmp(r1, r2, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_store_append_extends_mapped_file(void)
{
    int failures = 0;
    TEST("mmb leaf store: append after reopen extends file") {
        char path[128];
        snprintf(path, sizeof(path), "/tmp/zcl_mmb_leaf_store_%d.dat",
                 (int)getpid());
        unlink(path);

        uint8_t first[32], second[32];
        memset(first, 0x11, sizeof(first));
        memset(second, 0x22, sizeof(second));

        struct mmb_leaf_store store;
        ASSERT(mmb_leaf_store_open(&store, path));
        ASSERT(mmb_leaf_store_append(&store, first));
        mmb_leaf_store_close(&store);

        ASSERT(mmb_leaf_store_open(&store, path));
        ASSERT(store.num_leaves == 1);
        ASSERT(mmb_leaf_store_get(&store, 0) != NULL);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 0), first, 32) == 0);

        ASSERT(mmb_leaf_store_append(&store, second));
        ASSERT(mmb_leaf_store_remap(&store));
        ASSERT(store.num_leaves == 2);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 0), first, 32) == 0);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 1), second, 32) == 0);
        ASSERT(mmb_leaf_store_append(&store, mmb_leaf_store_get(&store, 0)));
        ASSERT(mmb_leaf_store_remap(&store));
        ASSERT(store.num_leaves == 3);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 2), first, 32) == 0);

        mmb_leaf_store_close(&store);
        unlink(path);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Incremental leaf store ───────────────────────────────── */

static bool mmb_open_fresh_store(struct mmb_leaf_store *s, const char *dir,
                                 const char *name)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    unlink(path);
    return mmb_leaf_store_open(s, path);
}

static int test_mmb_leaf_store_extend_equals_rebuild(void)
{
    int failures = 0;
    TEST("mmb leaf store: extend N->N+K equals full rebuild byte for byte") {
        char dir[PATH_MAX];
        test_make_tmpdir(dir, sizeof(dir), "mmb_extend", "dir");
        ASSERT(progress_store_open(dir));
        /* Boundary 100 has a utxo_root row, boundary 200 has none (zero
         * sentinel); the extension spans both. */
        uint8_t root[32];
        memset(root, 0xa7, sizeof(root));
        ASSERT(coins_kv_boundary_root_set(progress_store_db(), 100, root));

        struct mmb_chain_fixture fx;
        ASSERT(mmb_chain_fixture_init(&fx, 250));
        struct mmb_leaf_store full, part;
        ASSERT(mmb_open_fresh_store(&full, dir, "full.bin"));
        ASSERT(mmb_open_fresh_store(&part, dir, "part.bin"));
        ASSERT(mmb_leaf_store_rebuild(&full, &fx.chain) == 250);

        /* Warm prefix of 90 leaves, then extend across both boundaries. */
        for (int h = 0; h < 90; h++) {
            uint8_t hash[32];
            ASSERT(mmb_leaf_store_hash_at(&fx.chain, h, hash));
            ASSERT(mmb_leaf_store_append(&part, hash));
        }
        ASSERT(mmb_leaf_store_extend(&part, &fx.chain, 90) == 160);
        ASSERT(part.num_leaves == 250 && full.num_leaves == 250);
        ASSERT(memcmp(mmb_leaf_store_get(&part, 0),
                      mmb_leaf_store_get(&full, 0), 250u * 32u) == 0);

        /* The stamped root is really in the boundary leaf. */
        uint8_t with_root[32];
        ASSERT(mmb_leaf_store_hash_at(&fx.chain, 100, with_root));
        ASSERT(memcmp(with_root, mmb_leaf_store_get(&part, 100), 32) == 0);
        struct mmb_leaf zl;
        mmb_leaf_from_block(&zl, fx.bi[100].phashBlock->data, 100,
                            fx.bi[100].nTime, fx.bi[100].nBits,
                            fx.bi[100].hashFinalSaplingRoot.data,
                            (const uint8_t *)fx.bi[100].nChainWork.pn,
                            (const uint8_t[32]){0});
        uint8_t zero_root_hash[32];
        mmb_hash_leaf(&zl, zero_root_hash);
        ASSERT(memcmp(with_root, zero_root_hash, 32) != 0);

        /* Extending past the tip or from a negative height adds nothing. */
        ASSERT(mmb_leaf_store_extend(&part, &fx.chain, 250) == 0);
        ASSERT(mmb_leaf_store_extend(&part, &fx.chain, -1) == 0);

        mmb_leaf_store_close(&part);
        mmb_leaf_store_close(&full);
        mmb_chain_fixture_free(&fx);
        progress_store_close();
        test_cleanup_tmpdir(dir);
        PASS();
    } _test_next:;
    return failures;
}

static bool mmb_fixture_matches(const struct mmb_leaf_store *store,
                                const struct mmb_chain_fixture *fx, int limit)
{
    int index = 0;
    for (int h = 0; h < limit; h++) {
        const struct block_index *bi = &fx->bi[h];
        if (!bi->phashBlock) continue;
        struct mmb_leaf leaf;
        uint8_t hash[32];
        mmb_leaf_from_block(&leaf, bi->phashBlock->data, bi->nHeight,
                            bi->nTime, bi->nBits, bi->hashFinalSaplingRoot.data,
                            (const uint8_t *)bi->nChainWork.pn,
                            (const uint8_t[32]){0});
        mmb_hash_leaf(&leaf, hash);
        const uint8_t *actual = mmb_leaf_store_get(store, (uint64_t)index++);
        if (!actual || memcmp(actual, hash, 32)) return false;
    }
    return store->num_leaves == (uint64_t)index;
}

static int test_mmb_leaf_batches(void)
{
    int failures = 0;
    TEST("mmb leaf store: multiple batches preserve skipped heights and tail") {
        char dir[PATH_MAX];
        test_make_tmpdir(dir, sizeof(dir), "mmb_batches", "dir");
        ASSERT(progress_store_open(dir));
        struct mmb_chain_fixture fx;
        struct mmb_leaf_store store;
        ASSERT(mmb_chain_fixture_init(&fx, 390));
        fx.bi[133].phashBlock = NULL;
        ASSERT(mmb_open_fresh_store(&store, dir, "batch.bin"));
        ASSERT(mmb_leaf_store_rebuild(&store, &fx.chain) == 389);
        ASSERT(mmb_fixture_matches(&store, &fx, 390));
        mmb_leaf_store_close(&store);
        mmb_chain_fixture_free(&fx);
        progress_store_close();
        test_cleanup_tmpdir(dir);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int mmb_short_write_child(const char *dir)
{
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store store;
    if (!progress_store_open(dir) ||
        !mmb_chain_fixture_init(&fx, 300) ||
        !mmb_open_fresh_store(&store, dir, "short.bin")) return 1;
    struct rlimit limit = {128u * 32u + 45u, 128u * 32u + 45u};
    if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) return 1;
    uint64_t count = mmb_leaf_store_rebuild(&store, &fx.chain);
    bool ok = count == 129 && mmb_fixture_matches(&store, &fx, 129);
    char path[sizeof(store.path)];
    (void)snprintf(path, sizeof(path), "%s", store.path);
    mmb_leaf_store_close(&store);
    ok = ok && mmb_leaf_store_open(&store, path) &&
         mmb_fixture_matches(&store, &fx, 129);
    mmb_leaf_store_close(&store);
    mmb_chain_fixture_free(&fx);
    progress_store_close();
    return ok ? 0 : 1;
}

static int test_mmb_leaf_short_write(void)
{
    int failures = 0;
    TEST("mmb leaf store: short write retains durable complete prefix") {
        char dir[PATH_MAX];
        test_make_tmpdir(dir, sizeof(dir), "mmb_short", "dir");
        pid_t child = fork();
        if (child == 0) _exit(mmb_short_write_child(dir));
        int status = 0;
        ASSERT(child > 0 && waitpid(child, &status, 0) == child &&
               WIFEXITED(status) && WEXITSTATUS(status) == 0);
        test_cleanup_tmpdir(dir);
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* ── Leaf store refusals and failure preservation ─────────── */

/* The first `count` leaves of the fixture, appended one at a time in
 * height order. */
static bool mmb_append_fixture_leaves(struct mmb_leaf_store *store,
                                      const struct mmb_chain_fixture *fx,
                                      int count)
{
    for (int h = 0; h < count; h++) {
        uint8_t hash[32];
        if (!mmb_leaf_store_hash_at(&fx->chain, h, hash) ||
            !mmb_leaf_store_append(store, hash))
            return false;
    }
    return store->num_leaves == (uint64_t)count;
}

/* The first `count` leaves of both open stores are the same bytes. */
static bool mmb_stores_equal_prefix(const struct mmb_leaf_store *a,
                                    const struct mmb_leaf_store *b,
                                    uint64_t count)
{
    return count > 0 && a->num_leaves >= count && b->num_leaves >= count &&
           memcmp(mmb_leaf_store_get(a, 0), mmb_leaf_store_get(b, 0),
                  (size_t)count * 32u) == 0;
}

static int test_mmb_leaf_store_path_termination(void)
{
    int failures = 0;
    TEST("mmb leaf store rejects a path buffer without a terminator") {
        struct mmb_leaf_store store = {0};
        struct ar_errors errors;
        memset(store.path, 'x', sizeof(store.path));
        ASSERT(!mmb_leaf_store_validate(&store, &errors));
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_store_bounds(void)
{
    int failures = 0;
    TEST("mmb leaf store: heights and indices outside the chain or store are refused") {
        char dir[PATH_MAX];
        test_make_tmpdir(dir, sizeof(dir), "mmb_bounds", "dir");
        struct mmb_chain_fixture fx;
        struct mmb_leaf_store store;
        ASSERT(mmb_chain_fixture_init(&fx, 40));
        ASSERT(mmb_open_fresh_store(&store, dir, "bounds.bin"));
        ASSERT(mmb_leaf_store_rebuild(&store, &fx.chain) == 40);

        /* An index at or past the last leaf, or one whose byte offset fits
         * no file, reads nothing and rewrites nothing. */
        uint8_t hash[32], first[32], sentinel[32];
        memset(hash, 0x33, sizeof(hash));
        memset(sentinel, 0x66, sizeof(sentinel));
        ASSERT(mmb_leaf_store_get(&store, 39) != NULL);
        memcpy(first, mmb_leaf_store_get(&store, 0), sizeof(first));
        ASSERT(mmb_leaf_store_get(&store, 40) == NULL);
        ASSERT(mmb_leaf_store_get(&store, UINT64_MAX) == NULL);
        ASSERT(mmb_leaf_store_get(&store, UINT64_MAX / 32u) == NULL);
        ASSERT(mmb_leaf_store_get(NULL, 0) == NULL);
        ASSERT(!mmb_leaf_store_write_at(&store, 40, hash));
        ASSERT(!mmb_leaf_store_write_at(&store, UINT64_MAX, hash));
        ASSERT(!mmb_leaf_store_write_at(&store, UINT64_MAX / 32u, hash));
        ASSERT(!mmb_leaf_store_write_at(&store, 0, NULL));
        ASSERT(!mmb_leaf_store_write_at(NULL, 0, hash));
        ASSERT(store.num_leaves == 40);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 0), first, 32) == 0);

        /* A window slot that names another height is no leaf for this
         * height: a leaf built from it would sit at the wrong index. */
        fx.bi[7].nHeight = 8;
        ASSERT(!mmb_leaf_store_hash_at(&fx.chain, 7, hash));
        fx.bi[7].nHeight = 7;
        ASSERT(mmb_leaf_store_hash_at(&fx.chain, 7, hash));

        /* A negative, past-tip or NULL request builds no leaf and leaves
         * the caller's buffer alone. */
        memcpy(hash, sentinel, sizeof(hash));
        ASSERT(!mmb_leaf_store_hash_at(&fx.chain, -1, hash));
        ASSERT(!mmb_leaf_store_hash_at(&fx.chain, 40, hash));
        ASSERT(!mmb_leaf_store_hash_at(NULL, 0, hash));
        ASSERT(!mmb_leaf_store_hash_at(&fx.chain, 0, NULL));
        ASSERT(memcmp(hash, sentinel, 32) == 0);

        /* The same refusals append nothing and leave the open store as it
         * was, map included. */
        ASSERT(mmb_leaf_store_extend(&store, &fx.chain, -1) == 0);
        ASSERT(mmb_leaf_store_extend(&store, &fx.chain, INT_MAX) == 0);
        ASSERT(mmb_leaf_store_extend(NULL, &fx.chain, 0) == 0);
        ASSERT(mmb_leaf_store_extend(&store, NULL, 0) == 0);
        ASSERT(mmb_leaf_store_rebuild(NULL, &fx.chain) == 0);
        ASSERT(mmb_leaf_store_rebuild(&store, NULL) == 0);
        ASSERT(store.open && store.num_leaves == 40);
        ASSERT(mmb_leaf_store_get(&store, 39) != NULL);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 0), first, 32) == 0);

        mmb_leaf_store_close(&store);
        mmb_chain_fixture_free(&fx);
        test_cleanup_tmpdir(dir);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
/* 0 while every call refuses a NULL record without faulting. Each runs in
 * a child: a fault must surface as a failed check, not as a dead suite. */
static int mmb_null_record_child(int call)
{
    uint8_t hash[32] = {0};
    struct ar_errors errors;
    if (call == 0) return mmb_leaf_store_append(NULL, hash) ? 1 : 0;
    if (call == 1) { mmb_leaf_store_close(NULL); return 0; }
    return mmb_leaf_store_validate(NULL, &errors) ? 1 : 0;
}

static bool mmb_null_record_refused(int call)
{
    pid_t child = fork();
    if (child == 0) _exit(mmb_null_record_child(call));
    int status = 0;
    return child > 0 && waitpid(child, &status, 0) == child &&
           WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
#endif

static int test_mmb_leaf_store_null_record(void)
{
    int failures = 0;
#if !defined(_WIN32)
    TEST("mmb leaf store: a NULL record is refused, never dereferenced") {
        ASSERT(mmb_null_record_refused(0));
        ASSERT(mmb_null_record_refused(1));
        ASSERT(mmb_null_record_refused(2));
        PASS();
    } _test_next:;
#else
    (void)failures;
#endif
    return failures;
}

#if !defined(_WIN32)
static int test_mmb_leaf_store_open_refuses_malformed_file(void)
{
    int failures = 0;
    TEST("mmb leaf store: open refuses a torn or non-regular backing file") {
        char dir[PATH_MAX], path[512];
        test_make_tmpdir(dir, sizeof(dir), "mmb_malformed", "dir");
        snprintf(path, sizeof(path), "%s/torn.bin", dir);

        /* Two whole leaves and a torn 13-byte tail. */
        uint8_t bytes[77];
        memset(bytes, 0x5a, sizeof(bytes));
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        ASSERT(fwrite(bytes, 1, sizeof(bytes), f) == sizeof(bytes));
        ASSERT(fclose(f) == 0);

        struct mmb_leaf_store store;
        ASSERT(!mmb_leaf_store_open(&store, path));
        ASSERT(!store.open && store.fd < 0 && store.num_leaves == 0);
        struct stat st;
        ASSERT(stat(path, &st) == 0 && st.st_size == (off_t)sizeof(bytes));

        /* The same file with the tail removed is a store again. */
        ASSERT(truncate(path, 64) == 0);
        ASSERT(mmb_leaf_store_open(&store, path));
        ASSERT(store.num_leaves == 2);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 1), bytes + 32, 32) == 0);
        mmb_leaf_store_close(&store);

        /* A character device holds no leaves: it must not come back as an
         * open store that accepts writes nothing will ever hold. */
        ASSERT(!mmb_leaf_store_open(&store, "/dev/null"));
        ASSERT(!store.open && store.fd < 0);
        mmb_leaf_store_close(&store);
        test_cleanup_tmpdir(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_store_torn_tail(void)
{
    int failures = 0;
    TEST("mmb leaf store: a backing file that lost leaf alignment is refused, not appended past") {
        char dir[PATH_MAX], path[512];
        test_make_tmpdir(dir, sizeof(dir), "mmb_torn", "dir");
        struct mmb_chain_fixture fx;
        struct mmb_leaf_store single, batch, remap;
        uint8_t hash[32];
        memset(hash, 0x11, sizeof(hash));
        ASSERT(mmb_chain_fixture_init(&fx, 60));
        ASSERT(mmb_open_fresh_store(&single, dir, "single.bin"));
        ASSERT(mmb_append_fixture_leaves(&single, &fx, 2));
        ASSERT(mmb_open_fresh_store(&batch, dir, "batch.bin"));
        ASSERT(mmb_append_fixture_leaves(&batch, &fx, 2));
        ASSERT(mmb_open_fresh_store(&remap, dir, "remap.bin"));
        ASSERT(mmb_append_fixture_leaves(&remap, &fx, 2));
        ASSERT(truncate(remap.path, 71) == 0);
        ASSERT(!mmb_leaf_store_remap(&remap));
        ASSERT(!remap.open && remap.fd < 0);
        mmb_leaf_store_close(&remap);

        /* Something outside the store cuts both files to 2 leaves and
         * 7 bytes. */
        snprintf(path, sizeof(path), "%s", single.path);
        ASSERT(truncate(single.path, 71) == 0);
        ASSERT(truncate(batch.path, 71) == 0);

        /* Neither append path writes a leaf behind the torn tail. */
        ASSERT(!mmb_leaf_store_append(&single, hash));
        ASSERT(mmb_leaf_store_extend(&batch, &fx.chain, 2) == 0);
        struct stat st;
        ASSERT(stat(single.path, &st) == 0 && st.st_size == 71);
        ASSERT(stat(batch.path, &st) == 0 && st.st_size == 71);

        /* A store that met a torn file is closed, and reopening the file
         * refuses it again: nothing was repaired in place. */
        ASSERT(!single.open && single.fd < 0);
        ASSERT(!batch.open && batch.fd < 0);
        mmb_leaf_store_close(&single);
        mmb_leaf_store_close(&batch);
        ASSERT(!mmb_leaf_store_open(&single, path));
        mmb_leaf_store_close(&single);
        mmb_chain_fixture_free(&fx);
        test_cleanup_tmpdir(dir);
        PASS();
    } _test_next:;
    return failures;
}

/* Swap the store's descriptor for a read-only one on the same file, so the
 * next write or truncate through the store fails in the kernel. */
static bool mmb_swap_readonly_fd(struct mmb_leaf_store *store)
{
    int ro = open(store->path, O_RDONLY);
    if (ro < 0) return false;
    close(store->fd);
    store->fd = ro;
    return true;
}

static int test_mmb_leaf_store_rebuild_truncate_refused(void)
{
    int failures = 0;
    TEST("mmb leaf store: a rebuild that cannot truncate keeps the committed leaves readable") {
        char dir[PATH_MAX];
        test_make_tmpdir(dir, sizeof(dir), "mmb_notrunc", "dir");
        struct mmb_chain_fixture fx;
        struct mmb_leaf_store store;
        ASSERT(mmb_chain_fixture_init(&fx, 60));
        ASSERT(mmb_open_fresh_store(&store, dir, "keep.bin"));
        ASSERT(mmb_leaf_store_rebuild(&store, &fx.chain) == 60);
        uint8_t first[32];
        ASSERT(mmb_leaf_store_get(&store, 0) != NULL);
        memcpy(first, mmb_leaf_store_get(&store, 0), sizeof(first));

        /* A read-only descriptor makes the truncate fail before anything
         * is rewritten. */
        ASSERT(mmb_swap_readonly_fd(&store));
        ASSERT(mmb_leaf_store_rebuild(&store, &fx.chain) == 0);

        /* The store still shows exactly what was committed. */
        ASSERT(store.open && store.num_leaves == 60);
        ASSERT(mmb_leaf_store_get(&store, 59) != NULL);
        ASSERT(memcmp(mmb_leaf_store_get(&store, 0), first, 32) == 0);
        struct stat st;
        ASSERT(fstat(store.fd, &st) == 0 && st.st_size == 60 * 32);
        mmb_leaf_store_close(&store);
        mmb_chain_fixture_free(&fx);
        test_cleanup_tmpdir(dir);
        PASS();
    } _test_next:;
    return failures;
}

/* The whole content of `path` is exactly these bytes. */
static bool mmb_file_is(const char *path, const uint8_t *bytes, size_t len)
{
    uint8_t buf[5 * 32];
    if (len > sizeof(buf)) return false;
    int fd = open(path, O_RDONLY);
    bool same = fd >= 0 && read(fd, buf, len) == (ssize_t)len &&
                lseek(fd, 0, SEEK_END) == (off_t)len &&
                memcmp(buf, bytes, len) == 0;
    if (fd >= 0) close(fd);
    return same;
}

/* 164 bytes: the sixth leaf (bytes 160..191) gets 4 bytes in before the
 * kernel refuses. The store must take them back off. */
static int mmb_append_short_child(const char *dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/short_append.bin", dir);
    unlink(path);
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store store;
    if (!mmb_chain_fixture_init(&fx, 5) || !mmb_leaf_store_open(&store, path) ||
        mmb_leaf_store_rebuild(&store, &fx.chain) != 5) return 1;
    uint8_t before[5 * 32], fresh[32];
    memcpy(before, store.map, sizeof(before));
    memset(fresh, 0xee, sizeof(fresh));

    struct rlimit limit = {164, 164};
    if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) return 1;
    bool refused = !mmb_leaf_store_append(&store, fresh);
    bool kept = mmb_leaf_store_remap(&store) && store.num_leaves == 5 &&
                memcmp(store.map, before, sizeof(before)) == 0;
    mmb_leaf_store_close(&store);
    bool intact = mmb_file_is(path, before, sizeof(before));
    mmb_chain_fixture_free(&fx);
    return refused && kept && intact ? 0 : 1;
}

/* 100 bytes: repairing leaf 3 (bytes 96..127) may move 4 of its bytes
 * before the kernel refuses. The committed leaf must come back. */
static int mmb_write_at_short_child(const char *dir)
{
    char path[512];
    snprintf(path, sizeof(path), "%s/short_repair.bin", dir);
    unlink(path);
    struct mmb_chain_fixture fx;
    struct mmb_leaf_store store;
    if (!mmb_chain_fixture_init(&fx, 5) || !mmb_leaf_store_open(&store, path) ||
        mmb_leaf_store_rebuild(&store, &fx.chain) != 5) return 1;
    uint8_t before[5 * 32], fresh[32];
    memcpy(before, store.map, sizeof(before));
    memset(fresh, 0xee, sizeof(fresh));

    struct rlimit limit = {100, 100};
    if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit)) return 1;
    bool refused = !mmb_leaf_store_write_at(&store, 3, fresh);
    mmb_leaf_store_close(&store);
    bool intact = mmb_file_is(path, before, sizeof(before));
    mmb_chain_fixture_free(&fx);
    return refused && intact ? 0 : 1;
}

/* The file-size limit belongs to one child: the suite keeps its own. */
static bool mmb_child_passes(int (*child)(const char *dir), const char *tag)
{
    char dir[PATH_MAX];
    test_make_tmpdir(dir, sizeof(dir), "mmb_persist", tag);
    pid_t pid = fork();
    if (pid == 0) _exit(child(dir));
    int status = 0;
    bool ok = pid > 0 && waitpid(pid, &status, 0) == pid &&
              WIFEXITED(status) && WEXITSTATUS(status) == 0;
    test_cleanup_tmpdir(dir);
    return ok;
}
#endif

static int test_mmb_leaf_store_failed_writes_preserve(void)
{
    int failures = 0;
#if !defined(_WIN32)
    TEST("mmb leaf store: a refused write leaves the committed leaves as they were") {
        ASSERT(mmb_child_passes(mmb_append_short_child, "append"));
        ASSERT(mmb_child_passes(mmb_write_at_short_child, "repair"));
        PASS();
    } _test_next:;
#else
    (void)failures;
#endif
    return failures;
}

/* Remove the boundary-root table so a boundary root read fails while its
 * statement is prepared, which is not the same answer as "not recorded". */
static bool mmb_drop_boundary_roots(void)
{
    progress_store_tx_lock();
    int rc = sqlite3_exec(progress_store_db(), "DROP TABLE progress_meta",
                          NULL, NULL, NULL);
    progress_store_tx_unlock();
    return rc == SQLITE_OK;
}

static bool mmb_restore_boundary_roots(const uint8_t root[32])
{
    return progress_meta_table_ensure(progress_store_db()) &&
           coins_kv_boundary_root_set(progress_store_db(), 100, root);
}

/* Runs while the table is gone. One verdict, so the caller can put the
 * table back before judging it. */
static bool mmb_unreadable_root_checks(struct mmb_chain_fixture *fx,
                                       const struct mmb_leaf_store *ref,
                                       struct mmb_leaf_store *part)
{
    uint8_t out[32], sentinel[32];
    memset(sentinel, 0x66, sizeof(sentinel));
    memcpy(out, sentinel, sizeof(out));
    bool ok = !mmb_leaf_store_hash_at(&fx->chain, 100, out) &&
              memcmp(out, sentinel, sizeof(out)) == 0 &&
              mmb_leaf_store_hash_at(&fx->chain, 101, out);
    /* The run stops before height 100: no zero-sentinel leaf stands in for
     * a root that may exist, and heights 90..99 keep their true leaves. */
    ok = ok && mmb_leaf_store_extend(part, &fx->chain, 90) == 10 &&
         part->num_leaves == 100 && mmb_stores_equal_prefix(part, ref, 100);
    ok = ok && mmb_leaf_store_rebuild(part, &fx->chain) == 100 &&
         mmb_stores_equal_prefix(part, ref, 100);
    return ok;
}

static int test_mmb_leaf_store_missing_progress_db(void)
{
    int failures = 0;
    TEST("mmb leaf store: a closed progress DB refuses positive boundary leaves") {
        char dir[PATH_MAX];
        test_make_tmpdir(dir, sizeof(dir), "mmb_no_progress_db", "dir");
        struct mmb_chain_fixture fx;
        ASSERT(mmb_chain_fixture_init(&fx, 102));
        ASSERT(progress_store_open(dir));
        progress_store_close();

        uint8_t out[32], sentinel[32];
        memset(sentinel, 0x66, sizeof(sentinel));
        memcpy(out, sentinel, sizeof(out));
        bool refused = !mmb_leaf_store_hash_at(&fx.chain, 100, out) &&
                       memcmp(out, sentinel, sizeof(out)) == 0;
        bool other_heights = mmb_leaf_store_hash_at(&fx.chain, 0, out) &&
                             mmb_leaf_store_hash_at(&fx.chain, 101, out);
        mmb_chain_fixture_free(&fx);
        test_cleanup_tmpdir(dir);
        ASSERT(refused);
        ASSERT(other_heights);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_store_unreadable_boundary_root(void)
{
    int failures = 0;
    TEST("mmb leaf store: an unreadable boundary root stops the run before that height") {
        char dir[PATH_MAX];
        test_make_tmpdir(dir, sizeof(dir), "mmb_root", "dir");
        ASSERT(progress_store_open(dir));
        uint8_t root[32];
        memset(root, 0xa7, sizeof(root));
        ASSERT(coins_kv_boundary_root_set(progress_store_db(), 100, root));

        /* Reference: the same chain with every root readable. */
        struct mmb_chain_fixture fx;
        struct mmb_leaf_store ref, part;
        ASSERT(mmb_chain_fixture_init(&fx, 250));
        ASSERT(mmb_open_fresh_store(&ref, dir, "ref.bin"));
        ASSERT(mmb_open_fresh_store(&part, dir, "part.bin"));
        ASSERT(mmb_leaf_store_rebuild(&ref, &fx.chain) == 250);
        ASSERT(mmb_append_fixture_leaves(&part, &fx, 90));

        ASSERT(mmb_drop_boundary_roots());
        bool ok = mmb_unreadable_root_checks(&fx, &ref, &part);
        /* The table comes back whatever the checks found. */
        bool restored = mmb_restore_boundary_roots(root);
        /* With the root readable again the run resumes from the true
         * prefix and ends equal to the reference. */
        bool resumed = restored &&
                       mmb_leaf_store_extend(&part, &fx.chain, 100) == 150 &&
                       mmb_stores_equal_prefix(&part, &ref, 250);
        mmb_leaf_store_close(&part);
        mmb_leaf_store_close(&ref);
        mmb_chain_fixture_free(&fx);
        progress_store_close();
        test_cleanup_tmpdir(dir);
        ASSERT(restored);
        ASSERT(ok);
        ASSERT(resumed);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Rich leaf tests ──────────────────────────────────────── */

static int test_mmb_leaf_deterministic(void)
{
    int failures = 0;
    TEST("mmb: rich leaf hash is deterministic") {
        struct mmb_leaf leaf;
        make_test_leaf(&leaf, 42);
        uint8_t h1[32], h2[32];
        mmb_hash_leaf(&leaf, h1);
        mmb_hash_leaf(&leaf, h2);
        ASSERT(memcmp(h1, h2, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_height_sensitive(void)
{
    int failures = 0;
    TEST("mmb: leaf hash changes with height") {
        struct mmb_leaf l1, l2;
        make_test_leaf(&l1, 100);
        l2 = l1;
        l2.height = 101;
        uint8_t h1[32], h2[32];
        mmb_hash_leaf(&l1, h1);
        mmb_hash_leaf(&l2, h2);
        ASSERT(memcmp(h1, h2, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_nbits_sensitive(void)
{
    int failures = 0;
    TEST("mmb: leaf hash changes with nBits") {
        struct mmb_leaf l1, l2;
        make_test_leaf(&l1, 100);
        l2 = l1;
        l2.nBits = 0x1c00ffff;
        uint8_t h1[32], h2[32];
        mmb_hash_leaf(&l1, h1);
        mmb_hash_leaf(&l2, h2);
        ASSERT(memcmp(h1, h2, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_sapling_sensitive(void)
{
    int failures = 0;
    TEST("mmb: leaf hash changes with sapling root") {
        struct mmb_leaf l1, l2;
        make_test_leaf(&l1, 100);
        l2 = l1;
        l2.sapling_root[0] ^= 0xFF;
        uint8_t h1[32], h2[32];
        mmb_hash_leaf(&l1, h1);
        mmb_hash_leaf(&l2, h2);
        ASSERT(memcmp(h1, h2, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_work_sensitive(void)
{
    int failures = 0;
    TEST("mmb: leaf hash changes with chain work") {
        struct mmb_leaf l1, l2;
        make_test_leaf(&l1, 100);
        l2 = l1;
        l2.chain_work[31] ^= 0x01;
        uint8_t h1[32], h2[32];
        mmb_hash_leaf(&l1, h1);
        mmb_hash_leaf(&l2, h2);
        ASSERT(memcmp(h1, h2, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_domain_separation(void)
{
    int failures = 0;
    TEST("mmb: domain separation — leaf hash ≠ internal hash") {
        struct mmb_leaf leaf;
        make_test_leaf(&leaf, 1);
        uint8_t lh[32];
        mmb_hash_leaf(&leaf, lh);

        /* Internal hash of the same 32 bytes should differ */
        uint8_t ih[32];
        mmb_hash_internal(lh, lh, ih);
        ASSERT(memcmp(lh, ih, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Proof tests ──────────────────────────────────────────── */

static int test_mmb_prove_verify_first(void)
{
    int failures = 0;
    TEST("mmb: prove + verify leaf 0") {
        int n = 16;
        uint8_t hashes[16][32];
        struct mmb m;
        mmb_init(&m);
        for (int i = 0; i < n; i++) {
            struct mmb_leaf leaf;
            make_test_leaf(&leaf, i);
            mmb_hash_leaf(&leaf, hashes[i]);
            mmb_append(&m, &leaf);
        }

        uint8_t root[32];
        mmb_root(&m, root);

        struct mmb_proof proof;
        ASSERT(mmb_prove((const uint8_t (*)[32])hashes, n, 0, &proof));
        ASSERT(mmb_verify(&proof, root));
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_prove_verify_recent(void)
{
    int failures = 0;
    TEST("mmb: prove + verify most recent leaf") {
        int n = 16;
        uint8_t hashes[16][32];
        struct mmb m;
        mmb_init(&m);
        for (int i = 0; i < n; i++) {
            struct mmb_leaf leaf;
            make_test_leaf(&leaf, i);
            mmb_hash_leaf(&leaf, hashes[i]);
            mmb_append(&m, &leaf);
        }

        uint8_t root[32];
        mmb_root(&m, root);

        struct mmb_proof proof;
        ASSERT(mmb_prove((const uint8_t (*)[32])hashes, n, n - 1, &proof));
        ASSERT(mmb_verify(&proof, root));
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_prove_verify_middle(void)
{
    int failures = 0;
    TEST("mmb: prove + verify middle leaf") {
        int n = 32;
        uint8_t hashes[32][32];
        struct mmb m;
        mmb_init(&m);
        for (int i = 0; i < n; i++) {
            struct mmb_leaf leaf;
            make_test_leaf(&leaf, i);
            mmb_hash_leaf(&leaf, hashes[i]);
            mmb_append(&m, &leaf);
        }

        uint8_t root[32];
        mmb_root(&m, root);

        struct mmb_proof proof;
        ASSERT(mmb_prove((const uint8_t (*)[32])hashes, n, 15, &proof));
        ASSERT(mmb_verify(&proof, root));
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_reject_tampered_proof(void)
{
    int failures = 0;
    TEST("mmb: verify rejects tampered proof") {
        int n = 16;
        uint8_t hashes[16][32];
        struct mmb m;
        mmb_init(&m);
        for (int i = 0; i < n; i++) {
            struct mmb_leaf leaf;
            make_test_leaf(&leaf, i);
            mmb_hash_leaf(&leaf, hashes[i]);
            mmb_append(&m, &leaf);
        }

        uint8_t root[32];
        mmb_root(&m, root);

        struct mmb_proof proof;
        ASSERT(mmb_prove((const uint8_t (*)[32])hashes, n, 5, &proof));
        ASSERT(mmb_verify(&proof, root));

        /* Tamper with a sibling */
        if (proof.num_siblings > 0)
            proof.siblings[0][0] ^= 0xFF;
        ASSERT(!mmb_verify(&proof, root));
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_reject_wrong_root(void)
{
    int failures = 0;
    TEST("mmb: verify rejects wrong root") {
        int n = 8;
        uint8_t hashes[8][32];
        struct mmb m;
        mmb_init(&m);
        for (int i = 0; i < n; i++) {
            struct mmb_leaf leaf;
            make_test_leaf(&leaf, i);
            mmb_hash_leaf(&leaf, hashes[i]);
            mmb_append(&m, &leaf);
        }

        uint8_t root[32];
        mmb_root(&m, root);

        struct mmb_proof proof;
        ASSERT(mmb_prove((const uint8_t (*)[32])hashes, n, 3, &proof));

        /* Wrong root */
        uint8_t bad_root[32];
        memset(bad_root, 0xAA, 32);
        ASSERT(!mmb_verify(&proof, bad_root));
        PASS();
    } _test_next:;
    return failures;
}

/* ── Scale tests ──────────────────────────────────────────── */

static int test_mmb_1000_leaves(void)
{
    int failures = 0;
    TEST("mmb: 1000 leaves builds valid structure") {
        struct mmb m;
        mmb_init(&m);
        struct mmb_leaf leaf;
        for (int i = 0; i < 1000; i++) {
            make_test_leaf(&leaf, i);
            mmb_append(&m, &leaf);
        }
        ASSERT(m.num_leaves == 1000);
        ASSERT(m.num_mountains > 0);
        ASSERT(m.num_mountains <= 20); /* O(log n) ≈ 10 */

        uint8_t root[32];
        mmb_root(&m, root);
        uint8_t zeros[32] = {0};
        ASSERT(memcmp(root, zeros, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_root_changes(void)
{
    int failures = 0;
    TEST("mmb: root changes on every append") {
        struct mmb m;
        mmb_init(&m);
        uint8_t prev_root[32] = {0};
        struct mmb_leaf leaf;
        for (int i = 0; i < 100; i++) {
            make_test_leaf(&leaf, i);
            mmb_append(&m, &leaf);
            uint8_t root[32];
            mmb_root(&m, root);
            ASSERT(memcmp(root, prev_root, 32) != 0);
            memcpy(prev_root, root, 32);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_lazy_never_cascades(void)
{
    int failures = 0;
    TEST("mmb: lazy merging bounded (max 2 merges per append)") {
        struct mmb m;
        mmb_init(&m);
        struct mmb_leaf leaf;
        int max_merges = 0;
        for (int i = 0; i < 100000; i++) {
            make_test_leaf(&leaf, i);
            int merges = mmb_append(&m, &leaf);
            if (merges > max_merges) max_merges = merges;
            ASSERT(merges <= 2);
        }
        /* Verify we actually did merges */
        ASSERT(max_merges >= 1);
        /* Verify mountains stay bounded O(log n) */
        ASSERT(m.num_mountains <= 25);
        PASS();
    } _test_next:;
    return failures;
}

/* ── MMB_MAX_HEIGHT deserialize + merge-guard tests ────── */

/* Helper: craft a serialized MMB blob with one mountain at a chosen height */
static size_t craft_mmb_blob(uint8_t *buf, size_t buflen,
                             uint64_t num_leaves, uint32_t mountain_height)
{
    /* version(1) + num_leaves(8) + num_mountains(4) + peak(32) + height(4) */
    const size_t needed = 1 + 8 + 4 + 36;
    if (buflen < needed) return 0;
    size_t pos = 0;
    buf[pos++] = 0x01;  /* version */
    /* num_leaves LE */
    for (int i = 0; i < 8; i++) { buf[pos++] = (uint8_t)(num_leaves >> (8 * i)); }
    /* num_mountains LE = 1 */
    buf[pos++] = 1; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
    /* peak: 32 bytes of 0xAA */
    memset(buf + pos, 0xAA, 32); pos += 32;
    /* height LE */
    for (int i = 0; i < 4; i++) { buf[pos++] = (uint8_t)(mountain_height >> (8 * i)); }
    return pos;
}

static int test_mmb_deserialize_rejects_oversize_height(void)
{
    int failures = 0;
    TEST("mmb : deserialize rejects mountain height > MMB_MAX_HEIGHT") {
        uint8_t buf[64];
        size_t sz = craft_mmb_blob(buf, sizeof(buf), 1, MMB_MAX_HEIGHT + 1);
        ASSERT(sz > 0);

        struct mmb m;
        ASSERT(!mmb_deserialize(&m, buf, sz));
        /* State must have been cleared, not left in a poisoned half-state. */
        ASSERT(m.num_mountains == 0);
        ASSERT(m.num_leaves == 0);

        /* Also reject the extreme wraparound value. */
        sz = craft_mmb_blob(buf, sizeof(buf), 1, UINT32_MAX);
        ASSERT(sz > 0);
        ASSERT(!mmb_deserialize(&m, buf, sz));
        ASSERT(m.num_mountains == 0);

        /* And one-over-the-cap is rejected. */
        sz = craft_mmb_blob(buf, sizeof(buf), 1, MMB_MAX_HEIGHT);
        ASSERT(sz > 0);
        ASSERT(mmb_deserialize(&m, buf, sz));  /* exact cap value is legal */
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_deserialize_real_chain_under_cap(void)
{
    int failures = 0;
    TEST("mmb : real-chain round-trip stays well below MMB_MAX_HEIGHT") {
        /* Build a realistic MMB — 8192 leaves exercises the same merge
         * logic mainnet runs at 3M+ blocks (log2 scales identically). */
        struct mmb m1;
        mmb_init(&m1);
        struct mmb_leaf leaf;
        for (int i = 0; i < 8192; i++) {
            make_test_leaf(&leaf, i);
            ASSERT(mmb_append(&m1, &leaf) >= 0);
        }
        /* No mountain should be anywhere near the cap. */
        for (uint32_t i = 0; i < m1.num_mountains; i++)
            ASSERT(m1.mountains[i].height < MMB_MAX_HEIGHT);

        uint8_t buf[MMB_SERIALIZED_MAX];
        size_t sz = mmb_serialize(&m1, buf, sizeof(buf));
        ASSERT(sz > 0);

        struct mmb m2;
        ASSERT(mmb_deserialize(&m2, buf, sz));
        ASSERT(m2.num_leaves == m1.num_leaves);
        ASSERT(m2.num_mountains == m1.num_mountains);
        uint8_t r1[32], r2[32];
        mmb_root(&m1, r1);
        mmb_root(&m2, r2);
        ASSERT(memcmp(r1, r2, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_merge_guard_blocks_wraparound(void)
{
    int failures = 0;
    TEST("mmb : merge guard fires before height wraparound") {
        /* Two height=UINT32_MAX-1 mountains, bypassing the deserialize cap. */
        struct mmb m;
        mmb_init(&m);
        m.num_leaves = 2;
        m.num_mountains = 2;
        memset(m.mountains[0].peak, 0x11, 32);
        memset(m.mountains[1].peak, 0x22, 32);
        m.mountains[0].height = UINT32_MAX - 1;
        m.mountains[1].height = UINT32_MAX - 1;

        /* Snapshot pre-call state so we can assert nothing mutated. */
        uint8_t peak0_before[32], peak1_before[32];
        memcpy(peak0_before, m.mountains[0].peak, 32);
        memcpy(peak1_before, m.mountains[1].peak, 32);

        /* Append a fresh leaf — the deferred-merge scan will try to
         * collapse the two UINT32_MAX-1 peaks. Guard must fire. */
        struct mmb_leaf leaf;
        make_test_leaf(&leaf, 999);
        int rc = mmb_append(&m, &leaf);
        ASSERT(rc < 0);  /* refused */

        /* Guard fires before the deferred-merge mutation; mountains[0]/[1] stay intact. */
        ASSERT(m.mountains[0].height == UINT32_MAX - 1);
        ASSERT(m.mountains[1].height == UINT32_MAX - 1);
        ASSERT(memcmp(m.mountains[0].peak, peak0_before, 32) == 0);
        ASSERT(memcmp(m.mountains[1].peak, peak1_before, 32) == 0);

        /* Same test, but with the dangerous pair as the rightmost
         * pair so the rightmost-merge branch of the guard fires. */
        mmb_init(&m);
        m.num_leaves = 2;
        m.num_mountains = 2;
        memset(m.mountains[0].peak, 0x33, 32);
        memset(m.mountains[1].peak, 0x44, 32);
        m.mountains[0].height = MMB_MAX_HEIGHT;
        m.mountains[1].height = MMB_MAX_HEIGHT;
        memcpy(peak0_before, m.mountains[0].peak, 32);
        memcpy(peak1_before, m.mountains[1].peak, 32);
        /* The deferred scan finds idx 0/1 at the cap and trips the guard. */
        make_test_leaf(&leaf, 1001);
        rc = mmb_append(&m, &leaf);
        ASSERT(rc < 0);
        ASSERT(m.mountains[0].height == MMB_MAX_HEIGHT);
        ASSERT(m.mountains[1].height == MMB_MAX_HEIGHT);
        ASSERT(memcmp(m.mountains[0].peak, peak0_before, 32) == 0);
        ASSERT(memcmp(m.mountains[1].peak, peak1_before, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mmb_leaf_from_block(void)
{
    int failures = 0;
    TEST("mmb: mmb_leaf_from_block builds correct leaf") {
        uint8_t hash[32], sapling[32], work[32], uroot[32];
        memset(hash, 0xAA, 32);
        memset(sapling, 0xBB, 32);
        memset(work, 0xCC, 32);
        memset(uroot, 0xDD, 32);

        struct mmb_leaf leaf;
        mmb_leaf_from_block(&leaf, hash, 100, 1600000000, 0x1d00ffff,
                            sapling, work, uroot);
        ASSERT(memcmp(leaf.block_hash, hash, 32) == 0);
        ASSERT(leaf.height == 100);
        ASSERT(leaf.timestamp == 1600000000);
        ASSERT(leaf.nBits == 0x1d00ffff);
        ASSERT(memcmp(leaf.sapling_root, sapling, 32) == 0);
        ASSERT(memcmp(leaf.chain_work, work, 32) == 0);
        ASSERT(memcmp(leaf.utxo_root, uroot, 32) == 0);

        /* NULL utxo_root → zero sentinel (the non-boundary case). */
        struct mmb_leaf leaf2;
        mmb_leaf_from_block(&leaf2, hash, 100, 1600000000, 0x1d00ffff,
                            sapling, work, NULL);
        uint8_t zeros[32] = {0};
        ASSERT(memcmp(leaf2.utxo_root, zeros, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The auxiliary field MUST be folded into the leaf preimage — a leaf that
 * differs ONLY in utxo_root must hash differently, or its byte-integrity
 * signal is inert. This does not make it a ZClassic-header commitment. */
static int test_mmb_leaf_utxo_root_sensitive(void)
{
    int failures = 0;
    TEST("mmb: leaf hash changes with auxiliary utxo_root") {
        struct mmb_leaf l1, l2;
        make_test_leaf(&l1, 100);
        memset(l1.utxo_root, 0, 32);
        l2 = l1;
        l2.utxo_root[0] = 0x01;
        uint8_t h1[32], h2[32];
        mmb_hash_leaf(&l1, h1);
        mmb_hash_leaf(&l2, h2);
        ASSERT(memcmp(h1, h2, 32) != 0);

        /* Flip a different byte → still distinct from both. */
        struct mmb_leaf l3 = l1;
        l3.utxo_root[31] = 0xFF;
        uint8_t h3[32];
        mmb_hash_leaf(&l3, h3);
        ASSERT(memcmp(h3, h1, 32) != 0);
        ASSERT(memcmp(h3, h2, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The preimage is exactly 140 bytes (108 metadata + 32 utxo_root). Lock it
 * so a future field add cannot silently change every persisted leaf hash. */
static int test_mmb_leaf_preimage_size(void)
{
    int failures = 0;
    TEST("mmb: leaf preimage is 140 bytes (utxo_root included)") {
        ASSERT(MMB_LEAF_PREIMAGE_SIZE == 140);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Entry point ──────────────────────────────────────────── */

int test_mmb(void)
{
    int failures = 0;

    /* Core structure */
    failures += test_mmb_init_zero_root();
    failures += test_mmb_single_leaf();
    failures += test_mmb_two_leaves_merge();
    failures += test_mmb_three_leaves();
    failures += test_mmb_power_of_two();
    failures += test_mmb_o1_append();
    failures += test_mmb_deterministic();
    failures += test_mmb_serialize_roundtrip();
    failures += test_mmb_leaf_store_append_extends_mapped_file();
    failures += test_mmb_leaf_store_extend_equals_rebuild();
    failures += test_mmb_leaf_batches();
#if !defined(_WIN32)
    failures += test_mmb_leaf_short_write();
#endif
    failures += test_mmb_leaf_store_bounds();
    failures += test_mmb_leaf_store_path_termination();
    failures += test_mmb_leaf_store_null_record();
#if !defined(_WIN32)
    failures += test_mmb_leaf_store_open_refuses_malformed_file();
    failures += test_mmb_leaf_store_torn_tail();
    failures += test_mmb_leaf_store_rebuild_truncate_refused();
    failures += test_mmb_leaf_store_failed_writes_preserve();
#endif
    failures += test_mmb_leaf_store_unreadable_boundary_root();
    failures += test_mmb_leaf_store_missing_progress_db();

    /* Rich leaf */
    failures += test_mmb_leaf_deterministic();
    failures += test_mmb_leaf_height_sensitive();
    failures += test_mmb_leaf_nbits_sensitive();
    failures += test_mmb_leaf_sapling_sensitive();
    failures += test_mmb_leaf_work_sensitive();
    failures += test_mmb_domain_separation();
    failures += test_mmb_leaf_from_block();
    failures += test_mmb_leaf_utxo_root_sensitive();
    failures += test_mmb_leaf_preimage_size();

    /* Proofs */
    failures += test_mmb_prove_verify_first();
    failures += test_mmb_prove_verify_recent();
    failures += test_mmb_prove_verify_middle();
    failures += test_mmb_reject_tampered_proof();
    failures += test_mmb_reject_wrong_root();

    /* Scale */
    failures += test_mmb_1000_leaves();
    failures += test_mmb_root_changes();
    failures += test_mmb_lazy_never_cascades();

    /* height cap on deserialize + merge */
    failures += test_mmb_deserialize_rejects_oversize_height();
    failures += test_mmb_deserialize_real_chain_under_cap();
    failures += test_mmb_merge_guard_blocks_wraparound();

    return failures;
}
