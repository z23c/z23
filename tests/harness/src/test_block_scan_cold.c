/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable cold-span unread-page (PROT_NONE), exceptions,
 * scan_dirtied fallback, has_clearable_failed fallback, and contiguous-data
 * parity tests for boot_scan_block_index_map() and cold_scan_summary.
 * Wired from test_block_scan() so it runs under ONLY=block_scan. */

#include "test/test_core.h"

#include "chain/chain.h"
#include "config/boot_internal.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "services/block_index_loader.h"
#include "storage/block_index_projection.h"
#include "storage/event_log.h"
#include "storage/event_log_payloads.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/mman.h>
#include <unistd.h>
#endif

#define BSC_COLD_CHECK(name, expr) do { \
    printf("block_scan_cold: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

static bool bsc_scan_eq(const struct boot_index_scan *a,
                        const struct boot_index_scan *b)
{
    return a->best_header == b->best_header &&
           a->fallback == b->fallback &&
           a->reindex_best == b->reindex_best &&
           a->cleared_failed == b->cleared_failed &&
           a->max_have_data_h == b->max_have_data_h &&
           a->have_data_count == b->have_data_count &&
           a->missing_header_data == b->missing_header_data &&
           a->contiguous_data_h == b->contiguous_data_h;
}

static void bsc_init_row(struct block_index *bi, int h,
                         struct block_index *prev, uint32_t status,
                         uint32_t data_pos, uint32_t ntx, uint32_t chain_tx,
                         uint64_t work, uint8_t tag)
{
    block_index_init(bi);
    bi->nHeight = h;
    bi->pprev = prev;
    bi->nStatus = status;
    bi->nFile = (status & BLOCK_HAVE_DATA) ? 0 : -1;
    bi->nDataPos = data_pos;
    bi->nVersion = 4;
    bi->nTime = 1700000000u + (uint32_t)h;
    bi->nBits = 0x2000ffffu;
    bi->nTx = ntx;
    bi->nChainTx = chain_tx;
    arith_uint256_set_u64(&bi->nChainWork, work);
    memset(&bi->hashBlock, 0, sizeof(bi->hashBlock));
    bi->hashBlock.data[0] = (uint8_t)(h & 0xff);
    bi->hashBlock.data[1] = (uint8_t)((h >> 8) & 0xff);
    bi->hashBlock.data[2] = (uint8_t)((h >> 16) & 0xff);
    bi->hashBlock.data[3] = tag;
    bi->phashBlock = &bi->hashBlock;
}

static bool bsc_seed_chain(struct main_state *ms, struct block_index *arena,
                           int n, int data_upto)
{
    uint32_t acc = 0;
    for (int i = 0; i < n; i++) {
        bool has_data = i <= data_upto;
        uint32_t st = has_data ? (BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA)
                               : BLOCK_VALID_TREE;
        uint32_t ntx = has_data ? 2u : 0u;
        acc = has_data ? acc + ntx : 0u;
        bsc_init_row(&arena[i], i, i > 0 ? &arena[i - 1] : NULL, st,
                     has_data ? 64u + (uint32_t)i : 0u, ntx, acc,
                     (uint64_t)i + 1u, 0x36u);
        if (!block_map_insert(&ms->map_block_index,
                              &arena[i].hashBlock, &arena[i]))
            return false;
    }
    return true;
}

#if !defined(_WIN32)
static bool bsc_mmap_arena(size_t n, struct block_index **out,
                           size_t *bytes_out, size_t *page_out)
{
    long p = sysconf(_SC_PAGESIZE);
    if (p <= 0)
        return false;
    *page_out = (size_t)p;
    *bytes_out = n * sizeof(struct block_index);
    void *mem = mmap(NULL, *bytes_out, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED)
        return false;
    *out = (struct block_index *)mem;
    return true;
}

static bool bsc_protect_interior(uintptr_t lo, uintptr_t hi, size_t page,
                                 uintptr_t *plo, uintptr_t *phi)
{
    *plo = (lo + page - 1u) & ~(page - 1u);
    *phi = hi & ~(page - 1u);
    return *phi > *plo &&
           mprotect((void *)*plo, *phi - *plo, PROT_NONE) == 0;
}

static bool bsc_build_and_lock_cold(struct main_state *ms,
                                    struct block_index *arena, size_t bytes,
                                    size_t hot_count, size_t page,
                                    bool require_clean, uintptr_t *plo,
                                    uintptr_t *phi, size_t *exceptions_out)
{
    block_index_flat_cold_span_test_set_window(hot_count * sizeof(arena[0]));
    block_index_flat_cold_span_build(ms, arena, bytes);
    struct block_index_flat_cold_span span = {0};
    bool viewed = block_index_flat_cold_span_view(ms, &span);
    bool clean = !require_clean ||
                 (span.has_scan_summary && !span.scan_dirtied &&
                  !span.scan_summary.has_clearable_failed &&
                  span.scan_summary.all_have_data_to_genesis);
    if (exceptions_out)
        *exceptions_out = viewed ? span.n_exceptions : 0;
    bool locked = viewed && span.valid && clean &&
                  bsc_protect_interior(span.lo, span.hi, page, plo, phi);
    block_index_flat_cold_span_release(&span);
    return locked;
}

static bool bsc_check_full_chain_result(const struct boot_index_scan *fast,
                                        const struct boot_index_scan *ref,
                                        const struct block_index *arena, int n)
{
    return bsc_scan_eq(fast, ref) &&
           fast->best_header == &arena[n - 1] &&
           fast->fallback == &arena[n - 1] &&
           fast->reindex_best == &arena[n - 1] &&
           fast->cleared_failed == 1 &&
           fast->missing_header_data == 1 &&
           fast->have_data_count == n &&
           fast->contiguous_data_h == n - 1;
}

static int bsc_cold_prot_none_full_chain(struct block_index *arena,
                                         size_t bytes, size_t page,
                                         int n, int hot)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    bool seeded = bsc_seed_chain(&ms, arena, n, n - 1);
    arena[400].nBits = 0;
    arena[401].nStatus |= BLOCK_FAILED_VALID | BLOCK_OPERATOR_INVALID;
    arena[n - 5].nStatus |= BLOCK_FAILED_VALID;

    uintptr_t plo = 0, phi = 0;
    bool locked = seeded && bsc_build_and_lock_cold(&ms, arena, bytes,
                                                    (size_t)hot, page, true,
                                                    &plo, &phi, NULL);
    struct boot_index_scan fast = {0}, ref = {0};
    if (locked)
        boot_scan_block_index_map(&ms, &fast);
    bool used_cold = locked && boot_scan_block_index_last_used_cold_for_test();
    if (locked)
        (void)mprotect((void *)plo, phi - plo, PROT_READ | PROT_WRITE);

    bool bits_ok = (arena[n - 5].nStatus & BLOCK_FAILED_MASK) == 0 &&
                   (arena[401].nStatus & BLOCK_FAILED_VALID) != 0 &&
                   (arena[401].nStatus & BLOCK_OPERATOR_INVALID) != 0;
    arena[n - 5].nStatus |= BLOCK_FAILED_VALID;
    if (locked)
        boot_scan_block_index_map_full_for_test(&ms, &ref);

    BSC_COLD_CHECK("PROT_NONE full chain: zero cold reads + exact parity with full scan",
                   locked && used_cold && bits_ok &&
                   bsc_check_full_chain_result(&fast, &ref, arena, n));
    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    return failures;
}

static int bsc_cold_prot_none_cold_winners(struct block_index *arena,
                                           size_t bytes, size_t page,
                                           int n, int hot)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    bool seeded = bsc_seed_chain(&ms, arena, n, n - hot - 1);
    uintptr_t plo = 0, phi = 0;
    bool locked = seeded && bsc_build_and_lock_cold(&ms, arena, bytes,
                                                    (size_t)hot, page, false,
                                                    &plo, &phi, NULL);
    struct boot_index_scan fast = {0}, ref = {0};
    if (locked)
        boot_scan_block_index_map(&ms, &fast);
    bool used_cold = locked && boot_scan_block_index_last_used_cold_for_test();
    if (locked)
        (void)mprotect((void *)plo, phi - plo, PROT_READ | PROT_WRITE);
    if (locked)
        boot_scan_block_index_map_full_for_test(&ms, &ref);

    bool winners_ok = bsc_scan_eq(&fast, &ref) &&
                      fast.best_header == &arena[n - 1] &&
                      fast.fallback == &arena[n - hot - 1] &&
                      fast.reindex_best == &arena[n - hot - 1] &&
                      fast.contiguous_data_h == -1;
    BSC_COLD_CHECK("PROT_NONE cold-winning fallback/reindex_best: zero cold reads + parity",
                   locked && used_cold && winners_ok);
    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    return failures;
}

static int bsc_cold_prot_none_parity(void)
{
    enum { N = 2048, HOT = 128 };
    struct block_index *arena = NULL;
    size_t bytes = 0, page = 0;
    if (!bsc_mmap_arena(N, &arena, &bytes, &page)) {
        int failures = 0;
        BSC_COLD_CHECK("PROT_NONE parity: mmap arena", false);
        return failures;
    }
    int failures = bsc_cold_prot_none_full_chain(arena, bytes, page, N, HOT);
    failures += bsc_cold_prot_none_cold_winners(arena, bytes, page, N, HOT);
    (void)munmap(arena, bytes);
    return failures;
}

static bool bsc_seed_orphan_chain(struct main_state *ms,
                                  struct block_index *arena, int n,
                                  int orphan_idx)
{
    uint32_t acc = 0;
    for (int i = 0; i < n; i++) {
        if (i == orphan_idx) {
            bsc_init_row(&arena[i], 9999, NULL,
                         BLOCK_VALID_TREE | BLOCK_HAVE_DATA, 128u, 1u, 1u,
                         50u, 0x77u);
            arena[i].nVersion = 0;
        } else {
            struct block_index *prev = (i == 0) ? NULL
                : (i == orphan_idx + 1 ? &arena[orphan_idx - 1] : &arena[i - 1]);
            int h = (i > orphan_idx) ? i - 1 : i;
            acc += 2u;
            bsc_init_row(&arena[i], h, prev,
                         BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                         64u + (uint32_t)i, 2u, acc, (uint64_t)h + 100u, 0x37u);
        }
        if (!block_map_insert(&ms->map_block_index,
                              &arena[i].hashBlock, &arena[i]))
            return false;
    }
    arena[n - 1].nStatus &= ~(unsigned int)BLOCK_HAVE_DATA;
    arena[n - 1].nDataPos = 0;
    return true;
}

static int bsc_cold_exceptions_parity(void)
{
    int failures = 0;
    enum { N = 2048, HOT = 128, ORPHAN_IDX = 900 };
    struct block_index *arena = NULL;
    size_t bytes = 0, page = 0;
    if (!bsc_mmap_arena(N, &arena, &bytes, &page)) {
        BSC_COLD_CHECK("exceptions parity: mmap arena", false);
        return failures;
    }

    struct main_state ms;
    main_state_init(&ms);
    bool seeded = bsc_seed_orphan_chain(&ms, arena, N, ORPHAN_IDX);
    uintptr_t plo = 0, phi = 0;
    size_t n_exc = 0;
    bool locked = seeded && bsc_build_and_lock_cold(&ms, arena, bytes, HOT,
                                                    page, false, &plo, &phi,
                                                    &n_exc);
    struct boot_index_scan fast = {0}, ref = {0};
    if (locked)
        boot_scan_block_index_map(&ms, &fast);
    bool used_cold = locked && boot_scan_block_index_last_used_cold_for_test();
    if (locked)
        (void)mprotect((void *)plo, phi - plo, PROT_READ | PROT_WRITE);
    if (locked)
        boot_scan_block_index_map_full_for_test(&ms, &ref);

    BSC_COLD_CHECK("cold.exceptions folded into summary unread under PROT_NONE + exact parity",
                   locked && n_exc >= 2 && used_cold &&
                   bsc_scan_eq(&fast, &ref) &&
                   fast.max_have_data_h == 9999 &&
                   fast.missing_header_data == 1);

    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    (void)munmap(arena, bytes);
    return failures;
}
#endif

static int bsc_cold_scan_dirtied_fallback(void)
{
    int failures = 0;
    enum { N = 64, HOT = 8 };
    struct block_index rows[N];
    struct main_state ms;
    main_state_init(&ms);
    bool seeded = bsc_seed_chain(&ms, rows, N, N - 1);
    rows[12].nStatus = BLOCK_VALID_TREE;
    rows[12].nDataPos = 0;

    block_index_flat_cold_span_test_set_window((size_t)HOT * sizeof(rows[0]));
    block_index_flat_cold_span_build(&ms, rows, sizeof(rows));

    /* Marking a HOT entry must NOT dirty the cold span. */
    block_index_flat_cold_span_mark_scan_dirty(&ms, &rows[N - 1]);
    struct block_index_flat_cold_span span = {0};
    bool still_clean = block_index_flat_cold_span_view(&ms, &span) &&
                       span.valid && !span.scan_dirtied;
    block_index_flat_cold_span_release(&span);

    /* Mutate cold entry 12 and mark it dirty -> must fall back to full scan. */
    rows[12].nStatus |= BLOCK_HAVE_DATA;
    rows[12].nDataPos = 99u;
    rows[12].nTime = 0;
    block_index_flat_cold_span_mark_scan_dirty(&ms, &rows[12]);

    bool is_dirty = block_index_flat_cold_span_view(&ms, &span) &&
                    span.valid && span.scan_dirtied;
    block_index_flat_cold_span_release(&span);

    struct boot_index_scan got = {0}, ref = {0};
    boot_scan_block_index_map(&ms, &got);
    bool fell_back = !boot_scan_block_index_last_used_cold_for_test();
    boot_scan_block_index_map_full_for_test(&ms, &ref);

    BSC_COLD_CHECK("scan_dirtied ignores hot writes, latches on cold write, falls back cleanly",
                   seeded && still_clean && is_dirty && fell_back &&
                   bsc_scan_eq(&got, &ref) &&
                   got.have_data_count == N && got.missing_header_data == 1);

    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    return failures;
}

static bool bsc_emit_topup_have_data(event_log_t *log,
                                     const struct block_index *row,
                                     const struct block_index *prev)
{
    struct ev_block_header ev = {0};
    memcpy(ev.hash, row->hashBlock.data, 32);
    memcpy(ev.hashPrev, prev->hashBlock.data, 32);
    ev.height = row->nHeight;
    ev.nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
    ev.nFile = 0;
    ev.nDataPos = 128u;
    ev.nTime = row->nTime;
    ev.nBits = row->nBits;
    ev.nVersion = 4;
    ev.nTx = 2u;
    uint8_t buf[512];
    size_t written = 0;
    return ev_block_header_serialize(&ev, NULL, buf, sizeof(buf), &written) &&
           event_log_append(log, EV_BLOCK_HEADER, buf, written) != UINT64_MAX;
}

static int bsc_cold_topup_dirties_scan(void)
{
    int failures = 0;
    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "block_scan", "colddirty");
    snprintf(log_path, sizeof(log_path), "%s/events", dir);
    snprintf(db_path, sizeof(db_path), "%s/projection.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *bip = log
        ? block_index_projection_open(db_path, log) : NULL;

    enum { N = 32, HOT = 4, TARGET = 10 };
    struct block_index rows[N];
    struct main_state ms;
    main_state_init(&ms);
    bool ready = log && bip && bsc_seed_chain(&ms, rows, N, N - 1);
    rows[TARGET].nStatus = BLOCK_VALID_TREE;
    rows[TARGET].nFile = -1;
    rows[TARGET].nDataPos = 0;
    block_index_flat_cold_span_test_set_window((size_t)HOT * sizeof(rows[0]));
    block_index_flat_cold_span_build(&ms, rows, sizeof(rows));

    bool ran = ready &&
               bsc_emit_topup_have_data(log, &rows[TARGET], &rows[TARGET - 1]) &&
               block_index_projection_topup_with(bip, &ms, dir);

    struct block_index_flat_cold_span span = {0};
    bool dirtied = ran && block_index_flat_cold_span_view(&ms, &span) &&
                   span.valid && span.scan_dirtied;
    block_index_flat_cold_span_release(&span);

    struct boot_index_scan got = {0}, ref = {0};
    if (dirtied) {
        boot_scan_block_index_map(&ms, &got);
        boot_scan_block_index_map_full_for_test(&ms, &ref);
    }
    BSC_COLD_CHECK("projection top-up mutating cold entry latches scan_dirtied + falls back",
                   dirtied && !boot_scan_block_index_last_used_cold_for_test() &&
                   bsc_scan_eq(&got, &ref) && got.have_data_count == N);

    block_index_flat_cold_span_test_reset();
    if (bip) block_index_projection_close(bip);
    if (log) event_log_close(log);
    main_state_free(&ms);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int bsc_cold_clearable_failed_fallback(void)
{
    int failures = 0;
    enum { N = 64, HOT = 8 };
    struct block_index rows[N];
    struct main_state ms;
    main_state_init(&ms);
    bool seeded = bsc_seed_chain(&ms, rows, N, N - 1);
    rows[20].nStatus |= BLOCK_FAILED_VALID;
    rows[21].nStatus |= BLOCK_FAILED_CHILD;

    block_index_flat_cold_span_test_set_window((size_t)HOT * sizeof(rows[0]));
    block_index_flat_cold_span_build(&ms, rows, sizeof(rows));

    struct block_index_flat_cold_span span = {0};
    bool flagged = block_index_flat_cold_span_view(&ms, &span) &&
                   span.valid && span.scan_summary.has_clearable_failed;
    block_index_flat_cold_span_release(&span);

    struct boot_index_scan got = {0};
    boot_scan_block_index_map(&ms, &got);
    bool fell_back = !boot_scan_block_index_last_used_cold_for_test();
    bool cleared_bits = (rows[20].nStatus & BLOCK_FAILED_MASK) == 0 &&
                        (rows[21].nStatus & BLOCK_FAILED_MASK) == 0;

    BSC_COLD_CHECK("has_clearable_failed forces full scan and clears cold BLOCK_FAILED bits",
                   seeded && flagged && fell_back && cleared_bits &&
                   got.cleared_failed == 2 && got.have_data_count == N &&
                   got.contiguous_data_h == N - 1);

    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    return failures;
}

static int bsc_cold_contiguous_data_parity(void)
{
    int failures = 0;
    enum { N = 64, HOT = 8 };
    struct block_index rows[N];
    struct main_state ms;
    main_state_init(&ms);
    bool seeded = true;
    uint32_t acc = 0;
    for (int i = 0; i < N; i++) {
        if (i == 10) {
            /* Header-only cold fork: all_have_data_to_genesis=false,
             * have_data_closed_to_genesis=true. */
            bsc_init_row(&rows[i], 9, &rows[8], BLOCK_VALID_TREE, 0u, 0u, 0u,
                         9u, 0x99u);
        } else {
            struct block_index *prev = (i == 0) ? NULL
                : (i == 11 ? &rows[9] : &rows[i - 1]);
            int h = (i > 10) ? i - 1 : i;
            acc += 2u;
            bsc_init_row(&rows[i], h, prev,
                         BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA,
                         64u + (uint32_t)i, 2u, acc, (uint64_t)h + 10u, 0x38u);
        }
        if (!block_map_insert(&ms.map_block_index,
                              &rows[i].hashBlock, &rows[i]))
            seeded = false;
    }
    block_index_flat_cold_span_test_set_window((size_t)HOT * sizeof(rows[0]));
    block_index_flat_cold_span_build(&ms, rows, (size_t)N * sizeof(rows[0]));
    struct block_index_flat_cold_span span = {0};
    bool closure_ok = block_index_flat_cold_span_view(&ms, &span) &&
                      span.valid &&
                      !span.scan_summary.all_have_data_to_genesis &&
                      span.scan_summary.have_data_closed_to_genesis;
    block_index_flat_cold_span_release(&span);

    struct boot_index_scan fast = {0}, ref = {0};
    boot_scan_block_index_map(&ms, &fast);
    bool used_cold = boot_scan_block_index_last_used_cold_for_test();
    boot_scan_block_index_map_full_for_test(&ms, &ref);

    BSC_COLD_CHECK("header-only cold fork keeps have_data_closed_to_genesis + exact parity",
                   seeded && closure_ok && used_cold && bsc_scan_eq(&fast, &ref) &&
                   fast.contiguous_data_h == N - 2);

    block_index_flat_cold_span_test_reset();
    main_state_free(&ms);
    return failures;
}

int run_block_scan_cold(void);
int run_block_scan_cold(void)
{
    int failures = 0;
#if !defined(_WIN32)
    failures += bsc_cold_prot_none_parity();
    failures += bsc_cold_exceptions_parity();
#endif
    failures += bsc_cold_scan_dirtied_fallback();
    failures += bsc_cold_topup_dirties_scan();
    failures += bsc_cold_clearable_failed_fallback();
    failures += bsc_cold_contiguous_data_parity();
    { extern int run_block_index_arena_resume(void);
      failures += run_block_index_arena_resume(); }
    return failures;
}
