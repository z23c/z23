/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable unit and fault tests for Slice 52 clean-shutdown
 * block-index arena persistence and MAP_FIXED_NOREPLACE resume.
 * Wired from run_block_scan_cold() so it runs under ONLY=block_scan. */

#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

#include "test/test_core.h"

#include "chain/chain.h"
#include "config/boot.h"
#include "config/boot_blkidx_ladder.h"
#include "config/boot_internal.h"
#include "config/boot_shutdown_marker.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "platform/private_file.h"
#include "services/block_index_loader.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define BIAR_TEST_CHECK(name, expr) do { \
    printf("block_index_arena_resume: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)

enum {
    BIAR_TEST_N = 4096,
    BIAR_TEST_HOT = 256,
    BIAR_TEST_EXTRA = 16
};

struct biar_row_snap {
    struct uint256 hash;
    int32_t pprev_h;
    int32_t pskip_h;
    struct arith_uint256 chain_work;
    unsigned int chain_tx;
    unsigned int status;
    int height;
};

static struct uint256 biar_make_hash(uint32_t id, uint8_t tag)
{
    struct uint256 h;
    memset(&h, 0, sizeof(h));
    uint32_t v = id + 1u;
    h.data[0] = (uint8_t)(v & 0xffu);
    h.data[1] = (uint8_t)((v >> 8) & 0xffu);
    h.data[2] = (uint8_t)((v >> 16) & 0xffu);
    h.data[3] = tag;
    return h;
}

static bool biar_seed_fixture_chain(struct main_state *ms,
                                    struct block_index **rows_out,
                                    uint32_t n, uint8_t tag)
{
    struct block_index *rows = calloc(n, sizeof(*rows));
    if (!rows)
        return false;
    uint32_t acc_tx = 0;
    for (uint32_t i = 0; i < n; i++) {
        struct uint256 h = biar_make_hash(i, tag);
        block_index_init(&rows[i]);
        rows[i].hashBlock = h;
        rows[i].phashBlock = &rows[i].hashBlock;
        rows[i].nHeight = (int)i;
        rows[i].pprev = i > 0 ? &rows[i - 1] : NULL;
        rows[i].nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        rows[i].nFile = 0;
        rows[i].nDataPos = 64u + i * 16u;
        rows[i].nVersion = 4;
        rows[i].nTime = 1700000000u + i;
        rows[i].nBits = 0x1f07ffffu;
        rows[i].nTx = 2u;
        acc_tx += 2u;
        rows[i].nChainTx = acc_tx;
        if (!block_map_insert(&ms->map_block_index, &rows[i].hashBlock,
                              &rows[i])) {
            free(rows);
            return false;
        }
    }
    *rows_out = rows;
    return true;
}

static bool biar_snapshot_rows(struct main_state *ms, uint32_t n, uint8_t tag,
                               struct biar_row_snap *snaps)
{
    for (uint32_t i = 0; i < n; i++) {
        struct uint256 h = biar_make_hash(i, tag);
        struct block_index *p = block_map_find(&ms->map_block_index, &h);
        if (!p || p->phashBlock != &p->hashBlock)
            return false;
        snaps[i].hash = h;
        snaps[i].pprev_h = p->pprev ? p->pprev->nHeight : -1;
        snaps[i].pskip_h = p->pskip ? p->pskip->nHeight : -1;
        snaps[i].chain_work = p->nChainWork;
        snaps[i].chain_tx = p->nChainTx;
        snaps[i].status = p->nStatus;
        snaps[i].height = p->nHeight;
    }
    return true;
}

static bool biar_compare_one_row(const struct block_index *p, uint32_t i,
                                 const struct biar_row_snap *ref)
{
    if (!p || p->phashBlock != &p->hashBlock || p->nHeight != ref[i].height ||
        p->nChainTx != ref[i].chain_tx || p->nStatus != ref[i].status ||
        memcmp(&p->nChainWork, &ref[i].chain_work, sizeof(p->nChainWork)) != 0)
        return false;
    int32_t pprev_h = p->pprev ? p->pprev->nHeight : -1;
    int32_t pskip_h = p->pskip ? p->pskip->nHeight : -1;
    if (pprev_h != ref[i].pprev_h || pskip_h != ref[i].pskip_h)
        return false;
    return !p->pprev ||
           (p->pprev->phashBlock &&
            uint256_eq(p->pprev->phashBlock, &ref[i - 1].hash));
}

static bool biar_compare_rows(struct main_state *ms, uint32_t n,
                              const struct biar_row_snap *ref)
{
    if (ms->map_block_index.size != n)
        return false;
    for (uint32_t i = 0; i < n; i++) {
        struct block_index *p = block_map_find(&ms->map_block_index,
                                               &ref[i].hash);
        if (!biar_compare_one_row(p, i, ref))
            return false;
    }
    return true;
}

static bool biar_scan_equal_by_height(const struct boot_index_scan *a,
                                      const struct boot_index_scan *b)
{
    int a_best = a->best_header ? a->best_header->nHeight : -1;
    int b_best = b->best_header ? b->best_header->nHeight : -1;
    int a_fb = a->fallback ? a->fallback->nHeight : -1;
    int b_fb = b->fallback ? b->fallback->nHeight : -1;
    int a_reidx = a->reindex_best ? a->reindex_best->nHeight : -1;
    int b_reidx = b->reindex_best ? b->reindex_best->nHeight : -1;
    return a_best == b_best && a_fb == b_fb && a_reidx == b_reidx &&
           a->cleared_failed == b->cleared_failed &&
           a->max_have_data_h == b->max_have_data_h &&
           a->have_data_count == b->have_data_count &&
           a->missing_header_data == b->missing_header_data &&
           a->contiguous_data_h == b->contiguous_data_h;
}

static bool biar_flip_byte_at(const char *path, off_t off, bool preserve_mtime)
{
    int fd = open(path, O_RDWR);
    if (fd < 0)
        return false;
    struct stat st;
    bool have_st = fstat(fd, &st) == 0;
    uint8_t b = 0;
    bool ok = have_st && pread(fd, &b, 1, off) == 1;
    b ^= 0x01u;
    ok = ok && pwrite(fd, &b, 1, off) == 1;
    if (ok && preserve_mtime) {
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        ok = futimens(fd, ts) == 0;
    }
    close(fd);
    return ok;
}

static bool biar_prepare_persisted_dir(const char *dir, uint32_t n, uint8_t tag,
                                       struct block_index_arena_expectation *exp,
                                       struct biar_row_snap *ref_snaps,
                                       struct boot_index_scan *ref_scan_out,
                                       struct block_index_flat_identity *id_out)
{
    struct main_state seed, boot1;
    main_state_init(&seed);
    main_state_init(&boot1);
    struct block_index *seed_rows = NULL;
    struct block_index_flat_identity id = {0};
    bool ok = biar_seed_fixture_chain(&seed, &seed_rows, n, tag) &&
              save_block_index_flat_identity(dir, &seed, &id).ok;
    main_state_free(&seed);
    free(seed_rows);
    if (!ok) {
        main_state_free(&boot1);
        return false;
    }

    block_index_flat_cold_span_test_set_window(
        (size_t)BIAR_TEST_HOT * sizeof(struct block_index));
    ok = load_block_index_flat(dir, &boot1).ok;
    if (ok && ref_snaps)
        ok = biar_snapshot_rows(&boot1, n, tag, ref_snaps);
    if (ok && ref_scan_out)
        boot_scan_block_index_map_full_for_test(&boot1, ref_scan_out);
    if (ok && id_out)
        *id_out = id;

    struct uint256 tip_hash = biar_make_hash(n - 1u, tag);
    exp->entry_count = n;
    exp->tip_height = (int32_t)(n - 1u);
    memcpy(exp->tip_hash, tip_hash.data, 32);

    ok = ok && block_index_arena_persist(dir, &boot1, &id, exp->tip_height,
                                         exp->tip_hash, false);
    (void)block_index_arena_test_unmap(&boot1);
    main_state_free(&boot1);
    return ok;
}

static bool biar_clear_remembered_identity(const char *dir)
{
    struct main_state dummy;
    main_state_init(&dummy);
    (void)load_block_index_flat("/nonexistent_z23_arena_resume_clear", &dummy);
    main_state_free(&dummy);
    struct block_index_flat_identity cleared = {0};
    return !block_index_flat_verified_identity(dir, &cleared);
}

static bool biar_verify_cold_span(struct main_state *resumed,
                                  uintptr_t saved_base)
{
    struct block_index_flat_cold_span span = {0};
    bool ok = block_index_flat_cold_span_view(resumed, &span) &&
              span.valid && span.has_scan_summary &&
              span.lo == saved_base && span.scan_summary.best_header &&
              span.scan_summary.fallback &&
              span.scan_summary.reindex_best && span.n_exceptions >= 1;
    block_index_flat_cold_span_release(&span);
    return ok;
}

static bool biar_verify_resumed_state(
    const char *dir, struct main_state *resumed, uintptr_t saved_base,
    const struct block_index_flat_identity *saved_id,
    const struct biar_row_snap *ref, const struct boot_index_scan *ref_scan)
{
    struct block_index_flat_identity got_id = {0};
    bool id_ok = block_index_flat_verified_identity(dir, &got_id) &&
                 got_id.payload_size == saved_id->payload_size &&
                 got_id.row_count == saved_id->row_count &&
                 memcmp(got_id.payload_sha3, saved_id->payload_sha3, 32) == 0;
    struct boot_index_scan fast_scan = {0}, full_scan = {0};
    boot_scan_block_index_map(resumed, &fast_scan);
    boot_scan_block_index_map_full_for_test(resumed, &full_scan);
    bool scan_ok = boot_scan_block_index_last_used_cold_for_test() &&
                   biar_scan_equal_by_height(&fast_scan, &full_scan) &&
                   biar_scan_equal_by_height(&fast_scan, ref_scan);
    return id_ok && biar_verify_cold_span(resumed, saved_base) &&
           scan_ok && biar_compare_rows(resumed, BIAR_TEST_N, ref);
}

static int biar_test_clean_resume_and_counters(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", "clean");
    struct biar_row_snap *ref = calloc(BIAR_TEST_N, sizeof(*ref));
    struct block_index_arena_expectation exp = {0};
    struct boot_index_scan ref_scan = {0};
    struct block_index_flat_identity saved_id = {0};
    bool ready = ref && biar_prepare_persisted_dir(
        dir, BIAR_TEST_N, 0x52u, &exp, ref, &ref_scan, &saved_id);
    uintptr_t saved_base = 0;
    bool pre = ready && biar_clear_remembered_identity(dir) &&
               block_index_arena_test_read_saved_base(dir, &saved_base) &&
               saved_base != 0;

    uint64_t abs0 = block_index_flat_absorb_calls_for_testing();
    uint64_t fwd0 = block_index_flat_forward_pass_calls_for_testing();
    uint64_t csp0 = block_index_flat_cold_span_build_calls_for_testing();
    uint64_t hit0 = block_index_arena_resume_hits_for_testing();

    struct main_state resumed;
    main_state_init(&resumed);
    bool loaded = pre && load_block_index_flat_or_resume(dir, &resumed, &exp).ok;
    bool counters_ok = block_index_arena_resume_hits_for_testing() == hit0 + 1 &&
                       block_index_flat_absorb_calls_for_testing() == abs0 &&
                       block_index_flat_forward_pass_calls_for_testing() == fwd0 &&
                       block_index_flat_cold_span_build_calls_for_testing() == csp0;
    bool state_ok = loaded && biar_verify_resumed_state(
        dir, &resumed, saved_base, &saved_id, ref, &ref_scan);

    BIAR_TEST_CHECK(
        "N=4096 resume hits at saved base, skips absorb/forward/cold-build, preserves flat identity + cold scan parity",
        loaded && counters_ok && state_ok);

    (void)block_index_arena_test_unmap(&resumed);
    block_index_flat_cold_span_test_reset();
    main_state_free(&resumed);
    free(ref);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int biar_test_arena_bitflip_fallback(void)
{
    int failures = 0;
    char dir[256], arena_path[320];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", "fliparena");
    snprintf(arena_path, sizeof(arena_path), "%s/.block_index.arena", dir);
    struct biar_row_snap *ref = calloc(BIAR_TEST_N, sizeof(*ref));
    struct block_index_arena_expectation exp = {0};
    bool ready = ref && biar_prepare_persisted_dir(
        dir, BIAR_TEST_N, 0x53u, &exp, ref, NULL, NULL);
    /* Flip 1 byte in the cold prefix while preserving exact mtime so the
     * cryptographic Merkle SHA3-256 check (not just stat) must catch it. */
    bool flipped = ready && biar_flip_byte_at(arena_path, 4096 * 64 + 17, true);

    uint64_t hit0 = block_index_arena_resume_hits_for_testing();
    uint64_t miss0 = block_index_arena_resume_misses_for_testing();
    uint64_t fwd0 = block_index_flat_forward_pass_calls_for_testing();

    struct main_state fallback;
    main_state_init(&fallback);
    bool loaded = flipped &&
                  load_block_index_flat_or_resume(dir, &fallback, &exp).ok;
    bool rows_ok = loaded && biar_compare_rows(&fallback, BIAR_TEST_N, ref);

    BIAR_TEST_CHECK(
        "1-byte arena flip caught by Merkle SHA3 -> clean fallback matching fresh load",
        ready && flipped && loaded && rows_ok &&
        block_index_arena_resume_hits_for_testing() == hit0 &&
        block_index_arena_resume_misses_for_testing() == miss0 + 1 &&
        block_index_flat_forward_pass_calls_for_testing() == fwd0 + 1);

    (void)block_index_arena_test_unmap(&fallback);
    block_index_flat_cold_span_test_reset();
    main_state_free(&fallback);
    free(ref);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static bool biar_run_sidecar_tamper_case(const char *suffix, uint8_t tag,
                                         off_t byte_off)
{
    char dir[256], meta_path[320];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", suffix);
    snprintf(meta_path, sizeof(meta_path), "%s/.block_index.arena.meta", dir);
    struct biar_row_snap *ref = calloc(BIAR_TEST_N, sizeof(*ref));
    struct block_index_arena_expectation exp = {0};
    bool ready = ref && biar_prepare_persisted_dir(
        dir, BIAR_TEST_N, tag, &exp, ref, NULL, NULL);
    bool flipped = ready && biar_flip_byte_at(meta_path, byte_off, false);
    uint64_t hit0 = block_index_arena_resume_hits_for_testing();
    uint64_t miss0 = block_index_arena_resume_misses_for_testing();
    struct main_state fallback;
    main_state_init(&fallback);
    bool loaded = flipped &&
                  load_block_index_flat_or_resume(dir, &fallback, &exp).ok;
    bool ok = loaded && biar_compare_rows(&fallback, BIAR_TEST_N, ref) &&
              block_index_arena_resume_hits_for_testing() == hit0 &&
              block_index_arena_resume_misses_for_testing() == miss0 + 1;
    (void)block_index_arena_test_unmap(&fallback);
    block_index_flat_cold_span_test_reset();
    main_state_free(&fallback);
    free(ref);
    (void)test_rm_rf_recursive(dir);
    return ok;
}

static int biar_test_sidecar_tip_and_stat_tamper_fallback(void)
{
    int failures = 0;
    BIAR_TEST_CHECK(
        "1-byte sidecar tip-hash flip caught -> clean fallback matching fresh load",
        biar_run_sidecar_tamper_case("flipmeta", 0x54u, 64));
    BIAR_TEST_CHECK(
        "1-byte sidecar flat-stat flip caught -> clean fallback matching fresh load",
        biar_run_sidecar_tamper_case("flipstat", 0x57u, 152));
    return failures;
}

static bool biar_no_pointer_in_range(struct main_state *ms, uint32_t n,
                                     const struct biar_row_snap *ref,
                                     uintptr_t lo, uintptr_t hi)
{
    for (uint32_t i = 0; i < n; i++) {
        struct block_index *p = block_map_find(&ms->map_block_index,
                                               &ref[i].hash);
        uintptr_t addr = (uintptr_t)p;
        if (!p || (addr >= lo && addr < hi))
            return false;
    }
    return true;
}

static int biar_test_mmap_collision_fallback(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", "collide");
    struct biar_row_snap *ref = calloc(BIAR_TEST_N, sizeof(*ref));
    struct block_index_arena_expectation exp = {0};
    uintptr_t saved_base = 0;
    bool ready = ref && biar_prepare_persisted_dir(
        dir, BIAR_TEST_N, 0x55u, &exp, ref, NULL, NULL) &&
        block_index_arena_test_read_saved_base(dir, &saved_base) &&
        saved_base != 0;

    long page = sysconf(_SC_PAGESIZE);
    size_t page_sz = page > 0 ? (size_t)page : 4096u;
    void *blocker = ready
        ? mmap((void *)saved_base, page_sz, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0)
        : MAP_FAILED;
    bool blocked = blocker != MAP_FAILED && (uintptr_t)blocker == saved_base;
    uint64_t hit0 = block_index_arena_resume_hits_for_testing();
    uint64_t miss0 = block_index_arena_resume_misses_for_testing();

    struct main_state fallback;
    main_state_init(&fallback);
    bool loaded = blocked &&
                  load_block_index_flat_or_resume(dir, &fallback, &exp).ok;
    bool ok = loaded && biar_compare_rows(&fallback, BIAR_TEST_N, ref) &&
              biar_no_pointer_in_range(&fallback, BIAR_TEST_N, ref,
                                       saved_base, saved_base + page_sz) &&
              block_index_arena_resume_hits_for_testing() == hit0 &&
              block_index_arena_resume_misses_for_testing() == miss0 + 1;

    BIAR_TEST_CHECK(
        "MAP_FIXED_NOREPLACE collision falls back cleanly with zero stale pointers",
        ok);

    (void)block_index_arena_test_unmap(&fallback);
    if (blocker != MAP_FAILED)
        (void)munmap(blocker, page_sz);
    block_index_flat_cold_span_test_reset();
    main_state_free(&fallback);
    free(ref);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static bool biar_append_extra_heap_rows(struct main_state *ms, uint32_t base_n,
                                        uint32_t extra_n, uint8_t tag)
{
    struct uint256 prev_h = biar_make_hash(base_n - 1u, tag);
    struct block_index *prev = block_map_find(&ms->map_block_index, &prev_h);
    if (!prev)
        return false;
    for (uint32_t k = 0; k < extra_n; k++) {
        uint32_t idx = base_n + k;
        struct uint256 h = biar_make_hash(idx, tag);
        struct block_index *added = chainstate_insert_block_index(
            (struct chainstate *)ms, &h);
        if (!added)
            return false;
        added->nHeight = (int)idx;
        added->pprev = prev;
        added->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        added->nFile = 0;
        added->nDataPos = 64u + idx * 16u;
        added->nVersion = 4;
        added->nTime = 1700000000u + idx;
        added->nBits = 0x1f07ffffu;
        added->nTx = 2u;
        block_index_forward_pass(&added, 1);
        prev = added;
    }
    return true;
}

static bool biar_prepare_extra_dir(const char *dir, uint32_t total,
                                   struct block_index_arena_expectation *exp,
                                   struct biar_row_snap *ref)
{
    char meta_path[320];
    snprintf(meta_path, sizeof(meta_path), "%s/.block_index.arena.meta", dir);
    struct main_state seed, boot1;
    main_state_init(&seed);
    main_state_init(&boot1);
    struct block_index *seed_rows = NULL;
    struct block_index_flat_identity id = {0};
    bool ok = biar_seed_fixture_chain(&seed, &seed_rows, BIAR_TEST_N, 0x56u) &&
              save_block_index_flat_identity(dir, &seed, &id).ok;
    main_state_free(&seed);
    free(seed_rows);
    block_index_flat_cold_span_test_set_window(
        (size_t)BIAR_TEST_HOT * sizeof(struct block_index));
    ok = ok && load_block_index_flat(dir, &boot1).ok &&
         biar_append_extra_heap_rows(&boot1, BIAR_TEST_N, BIAR_TEST_EXTRA, 0x56u) &&
         save_block_index_flat_identity(dir, &boot1, &id).ok &&
         biar_snapshot_rows(&boot1, total, 0x56u, ref);
    struct uint256 tip_h = biar_make_hash(total - 1u, 0x56u);
    exp->entry_count = total;
    exp->tip_height = (int32_t)(total - 1u);
    memcpy(exp->tip_hash, tip_h.data, 32);
    block_index_arena_test_set_msync_fail(true);
    bool msync_refused = ok && !block_index_arena_persist(
        dir, &boot1, &id, exp->tip_height, exp->tip_hash, false) &&
        access(meta_path, F_OK) != 0;
    block_index_arena_test_set_msync_fail(false);
    bool persisted = msync_refused && block_index_arena_persist(
        dir, &boot1, &id, exp->tip_height, exp->tip_hash, false);
    (void)block_index_arena_test_unmap(&boot1);
    main_state_free(&boot1);
    return persisted;
}

enum { BIAR_TEST_SIDECAR_MAX = 1048576 };

static bool biar_sidecar_stat(const char *dir, off_t *size_out, bool want_present)
{
    char path[320];
    snprintf(path, sizeof(path), "%s/.block_index.arena.meta", dir);
    struct stat st;
    bool present = stat(path, &st) == 0;
    if (present != want_present)
        return false;
    if (!present)
        return true;
    if (st.st_size <= 0 || st.st_size >= BIAR_TEST_SIDECAR_MAX)
        return false;
    if (size_out)
        *size_out = st.st_size;
    return true;
}

static bool biar_tip_matches(struct main_state *ms,
                             const struct block_index_arena_expectation *exp,
                             uint8_t tag)
{
    struct uint256 tip = biar_make_hash((uint32_t)exp->tip_height, tag);
    struct block_index *row = block_map_find(&ms->map_block_index, &tip);
    return ms->map_block_index.size == exp->entry_count &&
           row && row->nHeight == exp->tip_height &&
           memcmp(row->phashBlock->data, exp->tip_hash, 32) == 0;
}

static bool biar_save_flat_only(const char *dir, uint32_t n, uint8_t tag,
                                struct block_index_arena_expectation *exp)
{
    struct main_state seed;
    main_state_init(&seed);
    struct block_index *rows = NULL;
    struct block_index_flat_identity id = {0};
    bool ok = biar_seed_fixture_chain(&seed, &rows, n, tag) &&
              save_block_index_flat_identity(dir, &seed, &id).ok &&
              id.row_count == n;
    main_state_free(&seed);
    free(rows);
    if (!ok)
        return false;
    struct uint256 tip = biar_make_hash(n - 1u, tag);
    exp->entry_count = n;
    exp->tip_height = (int32_t)(n - 1u);
    memcpy(exp->tip_hash, tip.data, 32);
    return true;
}

static bool biar_write_clean_marker(const char *dir,
    const struct block_index_arena_expectation *exp)
{
    struct shutdown_clean_binding binding = {
        .valid = true,
        .schema_version = 3,
        .fr_valid = true,
        .fr_tip_height = exp->tip_height,
        .fr_coins_best_height = exp->tip_height,
        .fr_block_index_count = exp->entry_count,
        .fr_mmb_leaves = 0,
        .fr_sapling_ckpt_height = 0,
    };
    memcpy(binding.fr_tip_hash, exp->tip_hash, 32);
    memcpy(binding.fr_coins_best_hash, exp->tip_hash, 32);
    char content[2048], path[320];
    int size = boot_shutdown_marker_format(content, sizeof(content), 1000,
                                            &binding);
    int n = snprintf(path, sizeof(path), "%s/.shutdown_clean", dir);
    if (size <= 0 || n < 0 || (size_t)n >= sizeof(path))
        return false;
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file))
        return false;
    bool ok = platform_private_file_write_at(&file, content, (size_t)size, 0) &&
              platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok && !boot_shutdown_marker_detect_unclean(dir);
}

static bool biar_rung_load(const char *dir, struct main_state *ms)
{
    struct app_context app = {.datadir = dir};
    struct boot_blkidx_load_ctx load = {.ctx = &app, .st = ms};
    return boot_test_rung_flat_load(&load) && load.loaded;
}

static void biar_release_loaded(struct main_state *ms)
{
    (void)block_index_arena_test_unmap(ms);
    block_index_flat_cold_span_test_reset();
    main_state_free(ms);
}

struct biar_log_call {
    const char *dir;
    struct main_state *ms;
    const struct block_index_arena_expectation *exp;
    bool loaded;
};

static bool biar_call_captures(struct biar_log_call *call, const char *needle)
{
    int fds[2];
    if (pipe(fds) != 0)
        return false;
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    if (saved < 0 || dup2(fds[1], STDERR_FILENO) != STDERR_FILENO) {
        close(fds[0]);
        close(fds[1]);
        if (saved >= 0)
            close(saved);
        return false;
    }
    close(fds[1]);
    call->loaded = load_block_index_flat_or_resume(
        call->dir, call->ms, call->exp).ok;
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    close(saved);
    char buf[65536];
    size_t n = 0;
    ssize_t got;
    while (n + 1 < sizeof(buf) &&
           (got = read(fds[0], buf + n, sizeof(buf) - 1u - n)) > 0)
        n += (size_t)got;
    close(fds[0]);
    buf[n] = '\0';
    return needle && strstr(buf, needle) != NULL;
}

/* One Merkle digest byte, resealed by the loader's own meta SHA3. */
static bool biar_flip_stored_merkle(const char *dir)
{
    char path[320];
    snprintf(path, sizeof(path), "%s/.block_index.arena.meta", dir);
    int fd = open(path, O_RDWR | O_NOFOLLOW);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && st.st_size > 0 &&
              st.st_size < BIAR_TEST_SIDECAR_MAX;
    uint8_t *buf = ok ? malloc((size_t)st.st_size) : NULL;
    ok = ok && buf && pread(fd, buf, (size_t)st.st_size, 0) == st.st_size;
    ok = ok && block_index_arena_test_reseal_flipped_merkle(
        buf, (size_t)st.st_size);
    ok = ok && pwrite(fd, buf, (size_t)st.st_size, 0) == st.st_size;
    free(buf);
    close(fd);
    return ok;
}

static bool biar_publish_from_clean_marker(
    const char *dir, const struct block_index_arena_expectation *exp)
{
    struct main_state plain;
    main_state_init(&plain);
    bool plain_loaded = biar_rung_load(dir, &plain);
    bool no_sidecar = plain_loaded && biar_sidecar_stat(dir, NULL, false) &&
                      biar_tip_matches(&plain, exp, 0x61u);
    biar_release_loaded(&plain);
    if (!no_sidecar || !biar_write_clean_marker(dir, exp))
        return false;
    struct main_state first;
    main_state_init(&first);
    uint64_t miss0 = block_index_arena_resume_misses_for_testing();
    bool published = biar_rung_load(dir, &first) &&
                     block_index_arena_resume_misses_for_testing() == miss0 + 1 &&
                     biar_sidecar_stat(dir, NULL, true) &&
                     biar_tip_matches(&first, exp, 0x61u);
    biar_release_loaded(&first);
    return published;
}

static bool biar_resume_published_sidecar(
    const char *dir, const struct block_index_arena_expectation *exp)
{
    if (!biar_clear_remembered_identity(dir))
        return false;
    uint64_t hit1 = block_index_arena_resume_hits_for_testing();
    uint64_t fwd1 = block_index_flat_forward_pass_calls_for_testing();
    struct main_state resumed;
    main_state_init(&resumed);
    bool hit = load_block_index_flat_or_resume(dir, &resumed, exp).ok &&
               block_index_arena_resume_hits_for_testing() == hit1 + 1 &&
               block_index_flat_forward_pass_calls_for_testing() == fwd1 &&
               biar_tip_matches(&resumed, exp, 0x61u);
    biar_release_loaded(&resumed);
    return hit;
}

static bool biar_republish_after_delete(
    const char *dir, const struct block_index_arena_expectation *exp)
{
    char meta[320];
    snprintf(meta, sizeof(meta), "%s/.block_index.arena.meta", dir);
    uint64_t hit2 = block_index_arena_resume_hits_for_testing();
    uint64_t miss2 = block_index_arena_resume_misses_for_testing();
    uint64_t fwd2 = block_index_flat_forward_pass_calls_for_testing();
    struct main_state again;
    main_state_init(&again);
    bool republished = unlink(meta) == 0 && biar_rung_load(dir, &again) &&
                       block_index_arena_resume_hits_for_testing() == hit2 &&
                       block_index_arena_resume_misses_for_testing() == miss2 + 1 &&
                       block_index_flat_forward_pass_calls_for_testing() == fwd2 + 1 &&
                       biar_sidecar_stat(dir, NULL, true) &&
                       biar_tip_matches(&again, exp, 0x61u);
    biar_release_loaded(&again);
    return republished;
}

static bool biar_merkle_flip_falls_back(
    const char *dir, const struct block_index_arena_expectation *exp)
{
    uint64_t hit3 = block_index_arena_resume_hits_for_testing();
    uint64_t miss3 = block_index_arena_resume_misses_for_testing();
    uint64_t fwd3 = block_index_flat_forward_pass_calls_for_testing();
    struct main_state fallen;
    main_state_init(&fallen);
    struct biar_log_call call = {.dir = dir, .ms = &fallen, .exp = exp};
    bool logged = biar_flip_stored_merkle(dir) &&
                  biar_call_captures(&call, "arena_merkle_sha3_mismatch");
    bool fell_back = logged && call.loaded &&
                     block_index_arena_resume_hits_for_testing() == hit3 &&
                     block_index_arena_resume_misses_for_testing() == miss3 + 1 &&
                     block_index_flat_forward_pass_calls_for_testing() == fwd3 + 1 &&
                     biar_tip_matches(&fallen, exp, 0x61u);
    biar_release_loaded(&fallen);
    return fell_back;
}

static int biar_test_flat_load_publishes_sidecar(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", "publish");
    boot_shutdown_marker_reset_for_test();
    block_index_flat_cold_span_test_set_window(
        (size_t)BIAR_TEST_HOT * sizeof(struct block_index));
    struct block_index_arena_expectation exp = {0};
    bool saved = biar_save_flat_only(dir, BIAR_TEST_N, 0x61u, &exp);
    bool published = saved && biar_publish_from_clean_marker(dir, &exp);
    BIAR_TEST_CHECK(
        "canonical flat load with no sidecar publishes .block_index.arena.meta under 1 MiB",
        published);
    bool hit = published && biar_resume_published_sidecar(dir, &exp);
    BIAR_TEST_CHECK(
        "published sidecar resumes: hit counter, entry count and tip hash match",
        hit);
    bool republished = hit && biar_republish_after_delete(dir, &exp);
    BIAR_TEST_CHECK(
        "deleted sidecar misses, full flat load republishes the same tip",
        republished);
    BIAR_TEST_CHECK(
        "flipped Merkle byte logs arena_merkle_sha3_mismatch and flat-loads the same tip",
        republished && biar_merkle_flip_falls_back(dir, &exp));
    boot_shutdown_marker_reset_for_test();
    block_index_flat_cold_span_test_reset();
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static bool biar_capture_gate_log(struct boot_svc_ctx *svc,
                                  const struct block_index_flat_identity *id,
                                  int64_t rows, const char *needle)
{
    int fds[2];
    if (pipe(fds) != 0)
        return false;
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    if (saved < 0 || dup2(fds[1], STDERR_FILENO) != STDERR_FILENO) {
        close(fds[0]);
        close(fds[1]);
        if (saved >= 0)
            close(saved);
        return false;
    }
    close(fds[1]);
    boot_test_shutdown_arena_gate(svc, id, rows);
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    close(saved);
    char buf[4096];
    size_t n = 0;
    ssize_t got;
    while (n + 1 < sizeof(buf) &&
           (got = read(fds[0], buf + n, sizeof(buf) - 1u - n)) > 0)
        n += (size_t)got;
    close(fds[0]);
    buf[n] = '\0';
    return needle && strstr(buf, needle) != NULL;
}

static bool biar_shutdown_skip_removes(
    const char *slug, uint8_t tag, const char *needle,
    bool arm_facts, int64_t tip_height, int64_t count_delta)
{
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", slug);
    boot_shutdown_marker_reset_for_test();
    struct block_index_arena_expectation exp = {0};
    struct block_index_flat_identity id = {0};
    bool ready = biar_prepare_persisted_dir(
        dir, BIAR_TEST_N, tag, &exp, NULL, NULL, &id) &&
        biar_sidecar_stat(dir, NULL, true);
    if (arm_facts) {
        struct fast_restart_shutdown_facts facts = {
            .valid = true,
            .tip_height = tip_height,
            .coins_best_height = exp.tip_height,
            .block_index_count = (int64_t)exp.entry_count + count_delta,
        };
        memcpy(facts.tip_hash, exp.tip_hash, 32);
        memcpy(facts.coins_best_hash, exp.tip_hash, 32);
        boot_shutdown_marker_set_fast_restart_facts(&facts);
        boot_shutdown_marker_withhold_fast_restart();
    }
    struct main_state ms;
    main_state_init(&ms);
    struct boot_svc_ctx svc;
    memset(&svc, 0, sizeof(svc));
    svc.datadir = dir;
    svc.state = &ms;
    bool logged = ready && biar_capture_gate_log(
        &svc, &id, (int64_t)exp.entry_count, needle);
    bool removed = logged && biar_sidecar_stat(dir, NULL, false);
    main_state_free(&ms);
    boot_shutdown_marker_reset_for_test();
    block_index_flat_cold_span_test_reset();
    (void)test_rm_rf_recursive(dir);
    return removed;
}

static int biar_test_shutdown_count_mismatch_removes_sidecar(void)
{
    int failures = 0;
    BIAR_TEST_CHECK(
        "shutdown row-count mismatch logs the gate and removes the sidecar",
        biar_shutdown_skip_removes("shutmis", 0x62u, "row count mismatch",
                                   true, 0, 7));
    BIAR_TEST_CHECK(
        "shutdown peek failure logs the gate and removes the sidecar",
        biar_shutdown_skip_removes("shutpeek", 0x63u, "peek failed",
                                   false, 0, 0));
    BIAR_TEST_CHECK(
        "shutdown tip out of range logs the gate and removes the sidecar",
        biar_shutdown_skip_removes("shuttip", 0x64u, "tip out of range",
                                   true, -1, 0));
    return failures;
}

static int biar_test_live_boot_refuses_ext_and_extras(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", "liveboot");
    boot_shutdown_marker_reset_for_test();
    struct block_index_arena_expectation exp = {0};
    struct block_index_flat_identity id = {0};
    bool prepared = biar_prepare_persisted_dir(
        dir, BIAR_TEST_N, 0x65u, &exp, NULL, NULL, &id);
    block_index_flat_cold_span_test_reset();
    struct main_state ms;
    main_state_init(&ms);
    block_index_flat_cold_span_test_set_window(
        (size_t)BIAR_TEST_HOT * sizeof(struct block_index));
    struct uint256 tip_hash;
    memcpy(tip_hash.data, exp.tip_hash, 32);
    bool loaded = prepared && load_block_index_flat(dir, &ms).ok;
    struct block_index *tip = loaded
        ? block_map_find(&ms.map_block_index, &tip_hash) : NULL;
    unsigned char sol[1] = {0xab};
    bool extended = tip && block_index_set_hdrext(
        tip, &tip->hashBlock, &tip->hashBlock, sol, 1);
    struct block_index_hdrext *kept = extended ? tip->ext : NULL;
    bool ext_refused = extended && kept && !block_index_arena_persist(
        dir, &ms, &id, exp.tip_height, exp.tip_hash, true) &&
        tip->ext == kept && kept->nSolutionSize == 1 &&
        biar_sidecar_stat(dir, NULL, false);
    if (tip)
        block_index_hdrext_free(tip);
    bool extra = ext_refused &&
                 biar_append_extra_heap_rows(&ms, BIAR_TEST_N, 1u, 0x65u);
    struct uint256 outside_tip = biar_make_hash(BIAR_TEST_N, 0x65u);
    id.row_count = (uint64_t)BIAR_TEST_N + 1u;
    bool extra_refused = extra && !block_index_arena_persist(
        dir, &ms, &id, (int32_t)BIAR_TEST_N, outside_tip.data, true) &&
        biar_sidecar_stat(dir, NULL, false);
    BIAR_TEST_CHECK(
        "live boot persist keeps header extensions and writes no sidecar",
        ext_refused);
    BIAR_TEST_CHECK(
        "live boot persist refuses a map row outside the arena",
        extra_refused);
    (void)block_index_arena_test_unmap(&ms);
    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    boot_shutdown_marker_reset_for_test();
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int biar_test_resident_map_skips_publish(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", "resident");
    boot_shutdown_marker_reset_for_test();
    struct block_index_arena_expectation exp = {0};
    bool saved = biar_save_flat_only(dir, BIAR_TEST_N, 0x66u, &exp) &&
                 biar_write_clean_marker(dir, &exp);
    struct main_state ms;
    main_state_init(&ms);
    struct uint256 hash = biar_make_hash(0, 0x67u);
    struct block_index *resident = chainstate_insert_block_index(
        (struct chainstate *)&ms, &hash);
    if (resident) {
        resident->nHeight = 0;
        resident->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    }
    struct app_context app = {.datadir = dir};
    struct boot_blkidx_load_ctx load = {.ctx = &app, .st = &ms};
    bool ran = saved && resident && boot_test_rung_flat_load(&load) &&
               load.loaded;
    BIAR_TEST_CHECK(
        "a resident map before flat load does not publish a sidecar",
        ran && biar_sidecar_stat(dir, NULL, false));
    biar_release_loaded(&ms);
    boot_shutdown_marker_reset_for_test();
    block_index_flat_cold_span_test_reset();
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int biar_test_extra_rows_and_msync_fault(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "arena_resume", "extra");
    uint32_t total = BIAR_TEST_N + BIAR_TEST_EXTRA;
    struct biar_row_snap *ref = calloc(total, sizeof(*ref));
    struct block_index_arena_expectation exp = {0};
    bool persisted = ref && biar_prepare_extra_dir(dir, total, &exp, ref);

    uint64_t hit0 = block_index_arena_resume_hits_for_testing();
    uint64_t abs0 = block_index_flat_absorb_calls_for_testing();
    uint64_t csp0 = block_index_flat_cold_span_build_calls_for_testing();
    struct main_state resumed;
    main_state_init(&resumed);
    bool loaded = persisted &&
                  load_block_index_flat_or_resume(dir, &resumed, &exp).ok;
    bool ok = loaded && biar_compare_rows(&resumed, total, ref) &&
              block_index_arena_resume_hits_for_testing() == hit0 + 1 &&
              block_index_flat_absorb_calls_for_testing() == abs0 &&
              block_index_flat_cold_span_build_calls_for_testing() == csp0;

    BIAR_TEST_CHECK(
        "msync fault fails closed + post-boot extra rows (K=16) resume bitwise-equal",
        ok);

    (void)block_index_arena_test_unmap(&resumed);
    block_index_flat_cold_span_test_reset();
    main_state_free(&resumed);
    free(ref);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

#endif /* defined(__linux__) && defined(MAP_FIXED_NOREPLACE) */

int run_block_index_arena_resume(void);
int run_block_index_arena_resume(void)
{
    int failures = 0;
#if defined(__linux__) && defined(MAP_FIXED_NOREPLACE)
    failures += biar_test_clean_resume_and_counters();
    failures += biar_test_arena_bitflip_fallback();
    failures += biar_test_sidecar_tip_and_stat_tamper_fallback();
    failures += biar_test_mmap_collision_fallback();
    failures += biar_test_extra_rows_and_msync_fault();
    failures += biar_test_flat_load_publishes_sidecar();
    failures += biar_test_shutdown_count_mismatch_removes_sidecar();
    failures += biar_test_live_boot_refuses_ext_and_extras();
    failures += biar_test_resident_map_skips_publish();
#else
    BIAR_TEST_CHECK("unsupported platform safe fallback", true);
#endif
    return failures;
}
