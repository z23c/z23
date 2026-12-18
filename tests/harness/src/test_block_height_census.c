/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * block_height_find(): the per-height block census the self-heal conditions
 * use instead of scanning the whole block map on every poll. The census must
 * return exactly what a full scan returns, observe status flags set after it
 * was built, and rebuild when the map, the tip or the best header changes.
 */

#include "test/test_core.h"

#include "conditions/block_height_census.h"
#include "conditions/have_data_unreadable.h"
#include "services/block_index_loader.h"
#include "config/boot_background_workers.h"
#include "config/boot_internal.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "event/event.h"
#include "framework/condition.h"
#include "jobs/reducer_frontier.h"
#include "net/net.h"
#include "services/quorum_oracle_service.h"
#include "services/sync_monitor.h"
#include "sync/sync_planner.h"
#include "util/blocker.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/mman.h>
#include <unistd.h>
#endif

void register_block_failed_mask_at_tip(void);
void block_failed_mask_at_tip_test_reset(void);
bool block_failed_mask_at_tip_test_detect(void);
enum condition_remedy_result block_failed_mask_at_tip_test_remedy(void);
struct block_index *sync_monitor_test_frontier_map_scan(
    struct main_state *ms, int target_height, const struct block_index *prev);
struct block_index *body_fetch_missing_have_data_test_find_target_candidate(
    struct main_state *ms, int target, struct block_index *prev);
bool reducer_ingest_height_is_contested_for_testing(struct main_state *ms,
                                                    int height);
void syncsvc_stall_test_reset(void);

#define BHC_CHECK(name, expr) do {                       \
    printf("block_height_census: %s... ", (name));       \
    if (expr) printf("OK\n");                            \
    else { printf("FAIL\n"); failures++; }               \
} while (0)

static struct block_index *bhc_insert(struct main_state *ms, int h, int salt,
                                      struct block_index *prev,
                                      unsigned status)
{
    struct uint256 hash;
    memset(&hash, 0, sizeof(hash));
    hash.data[0] = (uint8_t)(h & 0xFF);
    hash.data[1] = (uint8_t)((h >> 8) & 0xFF);
    hash.data[2] = (uint8_t)(salt & 0xFF);
    hash.data[3] = (uint8_t)((salt >> 8) & 0xFF);
    hash.data[4] = 0x5C;
    struct block_index *pi =
        chainstate_insert_block_index((struct chainstate *)ms, &hash);
    if (!pi)
        return NULL;
    pi->nHeight = h;
    pi->nStatus = status;
    pi->pprev = prev;
    arith_uint256_set_u64(&pi->nChainWork, (uint64_t)(h + 1));
    return pi;
}

static bool pred_failed(const struct block_index *p, void *ctx)
{
    (void)ctx;
    return (p->nStatus & BLOCK_FAILED_MASK) != 0;
}

static bool pred_any(const struct block_index *p, void *ctx)
{
    (void)p;
    (void)ctx;
    return true;
}

/* Reference: the full-map scan the census replaces. */
static struct block_index *bhc_scan(struct main_state *ms, int h,
                                    block_height_pred_fn pred)
{
    size_t iter = 0;
    struct block_index *p = NULL;
    while (block_map_next(&ms->map_block_index, &iter, NULL, &p))
        if (p && p->nHeight == h && pred(p, NULL))
            return p;
    return NULL;
}

static int bhc_case_matches_scan_and_caches(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();

    struct block_index *g = bhc_insert(&ms, 0, 0, NULL, BLOCK_VALID_TREE);
    struct block_index *a = bhc_insert(&ms, 1, 1, g, BLOCK_VALID_TREE);
    struct block_index *b = bhc_insert(&ms, 1, 2, g, BLOCK_VALID_TREE);
    bhc_insert(&ms, 2, 3, a, BLOCK_VALID_TREE);

    BHC_CHECK("no failed block at h=1",
              block_height_find(&ms, 1, pred_failed, NULL) == NULL);
    unsigned long scans = block_height_census_test_scans();
    BHC_CHECK("first query scans once", scans == 1);

    BHC_CHECK("repeat query reuses the census",
              block_height_find(&ms, 1, pred_failed, NULL) == NULL &&
              block_height_census_test_scans() == scans);

    b->nStatus |= BLOCK_FAILED_VALID;
    BHC_CHECK("status set after the census is observed without a rescan",
              block_height_find(&ms, 1, pred_failed, NULL) == b &&
              block_height_census_test_scans() == scans);
    BHC_CHECK("agrees with the full scan",
              block_height_find(&ms, 1, pred_failed, NULL) ==
              bhc_scan(&ms, 1, pred_failed));
    BHC_CHECK("first match in bucket order",
              block_height_find(&ms, 1, pred_any, NULL) ==
              bhc_scan(&ms, 1, pred_any));
    BHC_CHECK("empty height yields NULL",
              block_height_find(&ms, 9, pred_any, NULL) == NULL);
    main_state_free(&ms);
    return failures;
}

static int bhc_case_rebuilds_on_change(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();

    struct block_index *g = bhc_insert(&ms, 0, 0, NULL, BLOCK_VALID_TREE);
    struct block_index *a = bhc_insert(&ms, 1, 1, g, BLOCK_VALID_TREE);
    BHC_CHECK("nothing failed yet",
              block_height_find(&ms, 1, pred_failed, NULL) == NULL);
    unsigned long scans = block_height_census_test_scans();

    struct block_index *late =
        bhc_insert(&ms, 1, 7, g, BLOCK_VALID_TREE | BLOCK_FAILED_VALID);
    BHC_CHECK("a block inserted after the census is found",
              block_height_find(&ms, 1, pred_failed, NULL) == late &&
              block_height_census_test_scans() == scans + 1);

    scans = block_height_census_test_scans();
    active_chain_move_window_tip(&ms.chain_active, a);
    (void)block_height_find(&ms, 1, pred_failed, NULL);
    BHC_CHECK("a moved tip rebuilds the census",
              block_height_census_test_scans() == scans + 1);

    scans = block_height_census_test_scans();
    ms.pindex_best_header = late;
    (void)block_height_find(&ms, 1, pred_failed, NULL);
    BHC_CHECK("a changed best header rebuilds the census",
              block_height_census_test_scans() == scans + 1);
    scans = block_height_census_test_scans();
    bool grew = block_map_reserve(&ms.map_block_index, 4096);
    BHC_CHECK("a reallocated bucket array rebuilds the census",
              grew && block_height_find(&ms, 1, pred_failed, NULL) == late &&
              block_height_census_test_scans() == scans + 1);
    main_state_free(&ms);
    return failures;
}

static int bhc_case_overflow_falls_back_to_scan(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();

    struct block_index *g = bhc_insert(&ms, 0, 0, NULL, BLOCK_VALID_TREE);
    struct block_index *last = NULL;
    for (int i = 0; i < 100; i++)
        last = bhc_insert(&ms, 1, 100 + i, g,
                          i == 99 ? BLOCK_FAILED_VALID : BLOCK_VALID_TREE);
    BHC_CHECK("height with more blocks than the census holds",
              block_height_find(&ms, 1, pred_failed, NULL) == last);
    BHC_CHECK("overflow result matches the full scan",
              block_height_find(&ms, 1, pred_any, NULL) ==
              bhc_scan(&ms, 1, pred_any));
    unsigned long scans = block_height_census_test_scans();
    (void)block_height_find(&ms, 1, pred_failed, NULL);
    (void)block_height_find(&ms, 1, pred_failed, NULL);
    BHC_CHECK("overflow marker is cached: no census rescan per call",
              block_height_census_test_scans() == scans);
    main_state_free(&ms);
    return failures;
}

static int64_t g_fake_secs;
static int64_t bhc_fake_clock(void)
{
    return g_fake_secs;
}

static int bhc_case_moved_block_not_returned(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();

    struct block_index *g = bhc_insert(&ms, 0, 0, NULL, BLOCK_VALID_TREE);
    struct block_index *x =
        bhc_insert(&ms, 1, 1, g, BLOCK_VALID_TREE | BLOCK_FAILED_VALID);
    BHC_CHECK("failed block found at its height",
              block_height_find(&ms, 1, pred_failed, NULL) == x);
    unsigned long scans = block_height_census_test_scans();
    x->nHeight = 7;
    BHC_CHECK("a block relinked to another height is no longer returned",
              block_height_find(&ms, 1, pred_failed, NULL) == NULL &&
              bhc_scan(&ms, 1, pred_failed) == NULL &&
              block_height_census_test_scans() == scans);
    main_state_free(&ms);
    return failures;
}

static int bhc_case_expiry_rescans(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();
    g_fake_secs = 1000;
    block_height_census_test_set_clock(bhc_fake_clock);

    struct block_index *g = bhc_insert(&ms, 0, 0, NULL, BLOCK_VALID_TREE);
    struct block_index *y = bhc_insert(&ms, 5, 1, g, BLOCK_VALID_TREE);
    y->nHeight = 9; /* height assigned elsewhere after insertion */
    y->nStatus |= BLOCK_FAILED_VALID;
    BHC_CHECK("nothing failed at h=5 yet",
              block_height_find(&ms, 5, pred_failed, NULL) == NULL);
    unsigned long scans = block_height_census_test_scans();
    y->nHeight = 5; /* relinked INTO h=5; map, tip, header unchanged */
    g_fake_secs += 29;
    BHC_CHECK("inside the window the census is reused",
              block_height_find(&ms, 5, pred_failed, NULL) == NULL &&
              block_height_census_test_scans() == scans);
    g_fake_secs += 1;
    BHC_CHECK("after 30 s the census rescans and sees the block",
              block_height_find(&ms, 5, pred_failed, NULL) == y &&
              block_height_census_test_scans() == scans + 1);
    block_height_census_test_reset();
    main_state_free(&ms);
    return failures;
}

static bool bhc_pred_map_unlocked(const struct block_index *p, void *ctx)
{
    struct block_map *map = ctx;
    int rc = pthread_rwlock_trywrlock(&map->rwlock);
    if (rc == 0) pthread_rwlock_unlock(&map->rwlock);
    return rc == 0 && (p->nStatus & BLOCK_FAILED_MASK);
}

static int bhc_case_batch_lock_refusal(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();
    for (int i = 0; i < 512; i++)
        (void)bhc_insert(&ms, i + 1, i + 1, NULL, BLOCK_VALID_TREE);
    struct block_index *target = bhc_insert(&ms, 9000, 9000, NULL,
                                            BLOCK_FAILED_VALID);
    block_height_census_test_fail_batch_after(1);
    struct block_index *first = block_height_find(&ms, 9000, bhc_pred_map_unlocked,
                                                   &ms.map_block_index);
    unsigned long scans = block_height_census_test_scans();
    struct block_index *second = block_height_find(&ms, 9000, bhc_pred_map_unlocked,
                                                    &ms.map_block_index);
    BHC_CHECK("partial batch refusal falls back without caching partial results",
              target && first == target && second == target &&
              block_height_census_test_scans() == scans + 1);
    block_height_census_test_reset();
    block_height_census_test_fail_batch_after(-2);
    struct block_index *refused = block_height_find(&ms, 9000, pred_any, NULL);
    scans = block_height_census_test_scans();
    block_height_census_test_fail_batch_after(-1);
    struct block_index *recovered = block_height_find(&ms, 9000, pred_any, NULL);
    BHC_CHECK("persistent batch lock refusal is not cached as absence",
              refused == NULL && recovered == target &&
              block_height_census_test_scans() == scans + 1);
    block_height_census_test_reset();
    main_state_free(&ms);
    return failures;
}

static int bhc_case_sparse_batches(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();
    ms.map_block_index.capacity = 512;
    ms.map_block_index.buckets = calloc(512, sizeof(*ms.map_block_index.buckets));
    struct block_index rows[34] = {0};
    if (!ms.map_block_index.buckets) {
        BHC_CHECK("sparse batch fixture allocated", false);
        main_state_free(&ms);
        return failures;
    }
    for (size_t i = 0; i < 34; i++) {
        rows[i].nHeight = 90;
        rows[i].nStatus = i == 33 ? BLOCK_FAILED_VALID : 0;
        size_t slot = i < 17 ? i * 7 : 256 + (i - 17) * 7;
        ms.map_block_index.buckets[slot].index = &rows[i];
    }
    ms.map_block_index.size = 34;
    BHC_CHECK("sparse batches preserve order and overflow fallback",
              block_height_find(&ms, 90, pred_failed, NULL) == &rows[33] &&
              block_height_find(&ms, 90, pred_any, NULL) == &rows[0]);
    unsigned long scans = block_height_census_test_scans();
    BHC_CHECK("sparse overflow marker remains cached",
              block_height_find(&ms, 90, pred_failed, NULL) == &rows[33] &&
              block_height_census_test_scans() == scans);
    block_height_census_test_reset();
    main_state_free(&ms);
    return failures;
}

static int bhc_case_foreach_caches_and_shares_slot(void);
static int bhc_case_protected_cold_span(void);
static int bhc_case_boot_scan(void);

int test_block_height_census(void)
{
    printf("\n=== block_height_census tests ===\n");
    int failures = 0;
    failures += bhc_case_matches_scan_and_caches();
    failures += bhc_case_rebuilds_on_change();
    failures += bhc_case_overflow_falls_back_to_scan();
    failures += bhc_case_moved_block_not_returned();
    failures += bhc_case_expiry_rescans();
    failures += bhc_case_batch_lock_refusal();
    failures += bhc_case_sparse_batches();
    failures += bhc_case_foreach_caches_and_shares_slot();
    failures += bhc_case_boot_scan();
    failures += bhc_case_protected_cold_span();
    return failures;
}

static void bhc_seal_entry(struct block_index *bi, int height,
                           struct block_index *prev, uint32_t tag)
{
    block_index_init(bi);
    bi->nHeight = height;
    bi->pprev = prev;
    bi->nStatus = BLOCK_VALID_TREE;
    bi->hashBlock.data[0] = (uint8_t)tag;
    bi->hashBlock.data[1] = (uint8_t)(tag >> 8);
    bi->hashBlock.data[2] = (uint8_t)(tag >> 16);
    bi->hashBlock.data[3] = (uint8_t)(tag >> 24);
    bi->hashBlock.data[4] = (uint8_t)height;
    bi->hashBlock.data[5] = (uint8_t)((unsigned)height >> 8);
    bi->phashBlock = &bi->hashBlock;
}

static bool bhc_map_put(struct main_state *ms, struct block_index *bi)
{
    return block_map_insert(&ms->map_block_index, &bi->hashBlock, bi);
}

static bool bhc_count_visit(const struct block_index *p, void *ctx)
{
    (void)p;
    (*(size_t *)ctx)++;
    return true;
}

static int bhc_case_foreach_caches_and_shares_slot(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    block_height_census_test_reset();
    block_index_flat_cold_span_test_reset();
    g_fake_secs = 2000;
    block_height_census_test_set_clock(bhc_fake_clock);

    struct block_index tip, child1, child2;
    bhc_seal_entry(&tip, 100, NULL, 0xE100u);
    bhc_seal_entry(&child1, 101, &tip, 0xE101u);
    bhc_seal_entry(&child2, 101, &tip, 0xE102u);
    BHC_CHECK("foreach cache: fixture setup",
              bhc_map_put(&ms, &tip) && bhc_map_put(&ms, &child1) &&
              active_chain_move_window_tip(&ms.chain_active, &tip));
    ms.pindex_best_header = &tip;

    size_t n1 = 0, n2 = 0, n3 = 0;
    size_t r1 = block_height_foreach(&ms, 101, bhc_count_visit, &n1);
    size_t r2 = block_height_foreach(&ms, 101, bhc_count_visit, &n2);
    struct block_index *f = block_height_find(&ms, 101, pred_any, NULL);
    bool exists = sync_monitor_active_next_child_exists(&ms, &tip, 101);
    BHC_CHECK("foreach cache: foreach + find + next_child share 1 scan",
              r1 == 1 && n1 == 1 && r2 == 1 && n2 == 1 &&
              f == &child1 && exists &&
              block_height_census_test_scans() == 1);

    BHC_CHECK("foreach cache: map insert invalidates slot",
              bhc_map_put(&ms, &child2));
    size_t r3 = block_height_foreach(&ms, 101, bhc_count_visit, &n3);
    BHC_CHECK("foreach cache: rescan visits both entries",
              r3 == 2 && n3 == 2 && block_height_census_test_scans() == 2);

    block_height_census_test_reset();
    main_state_free(&ms);
    return failures;
}

/* The production scanner, on a tiny arena, with the hot window overridden
 * so the cold prefix is the first 14 of 16 rows. */
static int bhc_case_boot_scan(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    enum { N = 16, EXC = 6, HOT = 2 };
    struct block_index rows[N];
    struct block_index *prev = NULL;
    bool inserted = true;
    for (int i = 0; i < N; i++) {
        int h = 0;
        struct block_index *parent = NULL;
        if (i >= EXC) {
            h = i - EXC + 1;
            parent = (i == EXC) ? &rows[0] : prev;
            prev = &rows[i];
        }
        bhc_seal_entry(&rows[i], h, parent, (uint32_t)i + 1);
        inserted = inserted && bhc_map_put(&ms, &rows[i]);
    }
    size_t bytes = (size_t)N * sizeof(rows[0]);
    size_t window = (size_t)HOT * sizeof(rows[0]);
    block_index_flat_cold_span_test_set_window(window);
    block_index_flat_cold_span_build(&ms, rows, bytes);
    struct block_index_flat_cold_span span;
    bool viewed = block_index_flat_cold_span_view(&ms, &span);
    size_t cold_count = (bytes - window) / sizeof(rows[0]);
    bool ex_ok = viewed && span.valid && span.n_exceptions == EXC &&
                 span.lo == (uintptr_t)rows &&
                 span.hi == (uintptr_t)&rows[cold_count] &&
                 span.max_height == (N - HOT) - EXC;
    for (size_t i = 0; ex_ok && i < EXC; i++)
        ex_ok = span.exceptions[i] == &rows[i];
    /* Reset while holding the view to verify refcounted lifetime across reload. */
    block_index_flat_cold_span_test_reset();
    for (size_t i = 0; ex_ok && i < EXC; i++)
        ex_ok = span.exceptions[i] == &rows[i];
    block_index_flat_cold_span_release(&span);
    main_state_free(&ms);
    BHC_CHECK("boot scan records every cold exception", inserted && ex_ok);
    return failures;
}


#if !defined(_WIN32)
#define BHC_COLD_BLOCKS 4096
#define BHC_COLD_HOT_TAIL 64
#define BHC_COLD_MAX_HEIGHT (BHC_COLD_BLOCKS - BHC_COLD_HOT_TAIL - 1)
#define BHC_COLD_TARGET BHC_COLD_BLOCKS

struct bhc_cold_fixture {
    struct main_state ms;
    struct block_index *arena;
    struct block_index *tip;
    size_t bytes;
    size_t page;
    uintptr_t protect_lo;
    uintptr_t protect_hi;
    bool protected;
};

static void bhc_cold_unprotect(struct bhc_cold_fixture *f)
{
    if (!f->protected)
        return;
    if (mprotect((void *)f->protect_lo, f->protect_hi - f->protect_lo,
                 PROT_READ | PROT_WRITE) == 0)
        f->protected = false;
}

static void bhc_cold_destroy(struct bhc_cold_fixture *f)
{
    bhc_cold_unprotect(f);
    condition_engine_set_main_state(NULL);
    condition_engine_reset_for_testing();
    sync_monitor_set_context(NULL, NULL, NULL);
    reducer_frontier_body_read_note_reset_for_testing();
    blocker_reset_for_testing();
    quorum_oracle_config_reset_for_test();
    quorum_oracle_peer_votes_reset_for_test();
    block_height_census_test_reset();
    event_clear_all_observers();
    main_state_free(&f->ms);
    if (f->arena && !f->protected)
        (void)munmap(f->arena, f->bytes);
}

static bool bhc_cold_fill_blocks(struct bhc_cold_fixture *f)
{
    for (size_t i = 0; i < BHC_COLD_BLOCKS; i++) {
        struct block_index *bi = &f->arena[i];
        block_index_init(bi);
        bi->nHeight = (int)i;
        bi->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        bi->nFile = 0;
        bi->nDataPos = 8;
        bi->nTx = 1;
        bi->nChainTx = (uint32_t)i + 1;
        bi->pprev = i ? &f->arena[i - 1] : NULL;
        memset(&bi->hashBlock, 0, sizeof(bi->hashBlock));
        bi->hashBlock.data[0] = (uint8_t)i;
        bi->hashBlock.data[1] = (uint8_t)(i >> 8);
        bi->hashBlock.data[2] = (uint8_t)(i >> 16);
        bi->hashBlock.data[3] = (uint8_t)(i >> 24);
        bi->hashBlock.data[4] = 0xA5;
        bi->phashBlock = &bi->hashBlock;
        arith_uint256_set_u64(&bi->nChainWork, i + 1);
        /* Rejected and duplicate flat rows leave real arenas with holes. */
        if (i == 17)
            continue;
        if (!block_map_insert(&f->ms.map_block_index, &bi->hashBlock, bi))
            return false;
    }
    return true;
}

static bool bhc_cold_init(struct bhc_cold_fixture *f)
{
    memset(f, 0, sizeof(*f));
    main_state_init(&f->ms);
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return false;
    f->page = (size_t)page;
    f->bytes = BHC_COLD_BLOCKS * sizeof(struct block_index);
    f->arena = mmap(NULL, f->bytes, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (f->arena == MAP_FAILED) {
        f->arena = NULL;
        return false;
    }
    if (!bhc_cold_fill_blocks(f))
        return false;
    f->tip = &f->arena[BHC_COLD_BLOCKS - 1];
    if (!active_chain_move_window_tip(&f->ms.chain_active, f->tip))
        return false;
    f->arena[1].pprev = NULL;
    block_height_census_test_reset();
    block_height_census_test_set_hot_tail(BHC_COLD_HOT_TAIL);
    g_fake_secs = 1000;
    block_height_census_test_set_clock(bhc_fake_clock);
    return block_height_find(&f->ms, BHC_COLD_TARGET, pred_any, NULL) == NULL;
}

static bool bhc_cold_protect(struct bhc_cold_fixture *f)
{
    uintptr_t lo = (uintptr_t)&f->arena[1];
    uintptr_t hi = (uintptr_t)&f->arena[BHC_COLD_MAX_HEIGHT];
    f->protect_lo = (lo + f->page - 1) & ~(f->page - 1);
    f->protect_hi = hi & ~(f->page - 1);
    if (f->protect_hi <= f->protect_lo)
        return false;
    if (mprotect((void *)f->protect_lo, f->protect_hi - f->protect_lo,
                 PROT_NONE) != 0)
        return false;
    f->protected = true;
    return true;
}

static bool bhc_cold_scenario_init(struct bhc_cold_fixture *f)
{
    event_log_init();
    event_clear_all_observers();
    condition_engine_reset_for_testing();
    block_failed_mask_at_tip_test_reset();
    have_data_unreadable_test_reset();
    reducer_frontier_body_read_note_reset_for_testing();
    blocker_reset_for_testing();
    sync_monitor_init();
    quorum_oracle_config_reset_for_test();
    quorum_oracle_peer_votes_reset_for_test();
    return bhc_cold_init(f);
}

static struct block_index *bhc_cold_insert_salt(struct bhc_cold_fixture *f,
                                                unsigned status, unsigned salt)
{
    struct uint256 hash;
    memset(&hash, 0, sizeof(hash));
    hash.data[0] = (uint8_t)BHC_COLD_TARGET;
    hash.data[1] = (uint8_t)(BHC_COLD_TARGET >> 8);
    hash.data[2] = (uint8_t)(BHC_COLD_TARGET >> 16);
    hash.data[4] = (uint8_t)salt;
    hash.data[5] = (uint8_t)(salt >> 8);
    struct block_index *bi =
        chainstate_insert_block_index((struct chainstate *)&f->ms, &hash);
    if (!bi)
        return NULL;
    bi->nHeight = BHC_COLD_TARGET;
    bi->nStatus = status;
    bi->pprev = f->tip;
    bi->nFile = -1;
    bi->nDataPos = 0;
    bi->nTx = 1;
    bi->nChainTx = BHC_COLD_TARGET + 1;
    return bi;
}

static struct block_index *bhc_cold_insert(struct bhc_cold_fixture *f,
                                           unsigned status)
{
    return bhc_cold_insert_salt(f, status, 0xB6);
}

static int bhc_cold_case_failed_valid(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("failed-valid protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    condition_engine_set_main_state(&f.ms);
    register_block_failed_mask_at_tip();
    struct block_index *bi = bhc_cold_insert(
        &f, BLOCK_VALID_TREE | BLOCK_FAILED_VALID);
    f.ms.pindex_best_header = f.tip;
    g_fake_secs += 60;
    bool found = bi && block_height_find(&f.ms, BHC_COLD_TARGET,
                                         pred_failed, NULL) == bi;
    bool detected = block_failed_mask_at_tip_test_detect();
    unsigned long skips = block_height_census_test_cold_skips();
    bhc_cold_unprotect(&f);

    char hex[65] = "";
    if (bi)
        uint256_get_hex(bi->phashBlock, hex);
    (void)quorum_oracle_init(&(struct quorum_oracle_config){ .min_agree = 1 });
    quorum_oracle_record_peer_header_vote(7, BHC_COLD_TARGET, hex);
    enum condition_remedy_result rr = block_failed_mask_at_tip_test_remedy();
    bool healed = bi && !(bi->nStatus & BLOCK_FAILED_MASK);
    BHC_CHECK("PROT_NONE failed-valid detection and exact recovery",
              found && detected && skips > 0 && healed && rr == COND_REMEDY_OK);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_failed_child(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("failed-child protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    struct block_index *bi = bhc_cold_insert(
        &f, BLOCK_VALID_TREE | BLOCK_FAILED_CHILD);
    f.ms.pindex_best_header = f.tip;
    g_fake_secs += 60;
    struct boot_svc_ctx svc = {0};
    svc.state = &f.ms;
    boot_watchdog_test_reset_scans();
    boot_watchdog_test_force_stall(&svc, BHC_COLD_TARGET - 1);
    bool healed = bi && !(bi->nStatus & BLOCK_FAILED_CHILD);
    BHC_CHECK("PROT_NONE failed-child watchdog clears exact child",
              healed && boot_watchdog_test_map_scans() == 1 &&
              block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_unreadable(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("unreadable protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    condition_engine_set_main_state(&f.ms);
    register_have_data_unreadable();
    sync_monitor_test_set_tip_advance_ts(0);
    struct block_index *bi = bhc_cold_insert(
        &f, BLOCK_VALID_TREE | BLOCK_HAVE_DATA);
    f.ms.pindex_best_header = f.tip;
    g_fake_secs += 60;
    condition_engine_tick();
    bool healed = bi && !(bi->nStatus & BLOCK_HAVE_DATA);
    BHC_CHECK("PROT_NONE unreadable successor clears HAVE_DATA",
              healed && have_data_unreadable_test_remedy_calls() == 1 &&
              block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_next_child(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("next-child protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    struct block_index *bi = bhc_cold_insert(&f, BLOCK_VALID_TREE);
    g_fake_secs += 60;
    zcl_mutex_lock(&f.ms.cs_main);
    f.ms.pindex_best_header = f.tip;
    bool found = bi && sync_monitor_active_next_child_exists(
        &f.ms, f.tip, BHC_COLD_TARGET);
    zcl_mutex_unlock(&f.ms.cs_main);
    BHC_CHECK("PROT_NONE next-child probe finds valid successor",
              found && block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_exception(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("exception protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    struct block_index *bi = &f.arena[1];
    bi->nHeight = BHC_COLD_TARGET;
    bi->pprev = f.tip;
    bi->nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_VALID;
    g_fake_secs += 60;
    bool first = block_height_find(&f.ms, BHC_COLD_TARGET,
                                   pred_failed, NULL) == bi;
    bhc_cold_unprotect(&f);
    bool rehashed = block_map_reserve(
        &f.ms.map_block_index, f.ms.map_block_index.capacity * 2);
    bool reprotected = bhc_cold_protect(&f);
    g_fake_secs += 60;
    bool second = block_height_find(&f.ms, BHC_COLD_TARGET,
                                    pred_failed, NULL) == bi;
    BHC_CHECK("PROT_NONE relinked exception survives expiry and rehash",
              first && second && rehashed && reprotected &&
              block_height_census_test_cold_skips() > 0);
    bhc_cold_unprotect(&f);
    BHC_CHECK("exception matches the exact full scan",
              bhc_scan(&f.ms, BHC_COLD_TARGET, pred_failed) == bi);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_failed_history(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f)) {
        BHC_CHECK("failed-history protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    for (size_t i = 2; i < 130; i++)
        f.arena[i].nStatus |= BLOCK_FAILED_VALID;
    block_height_census_test_reset();
    block_height_census_test_set_hot_tail(BHC_COLD_HOT_TAIL);
    block_height_census_test_set_clock(bhc_fake_clock);
    g_fake_secs += 60;
    bool built = block_height_find(&f.ms, BHC_COLD_TARGET,
                                   pred_any, NULL) == NULL;
    if (!built || !bhc_cold_protect(&f)) {
        BHC_CHECK("failed-history cold build", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    g_fake_secs += 60;
    bool quiet = block_height_find(&f.ms, BHC_COLD_TARGET,
                                   pred_any, NULL) == NULL;
    BHC_CHECK("PROT_NONE over 64 failed historical entries stay cold",
              quiet && block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_range(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("range protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    struct block_index *bi = bhc_cold_insert(&f, BLOCK_VALID_TREE);
    size_t matches = block_height_foreach_range(
        &f.ms, BHC_COLD_TARGET, BHC_COLD_TARGET + 511, pred_any, NULL);
    BHC_CHECK("PROT_NONE tip-plus-512 range finds its candidate",
              bi && matches == 1 && block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_frontier_and_body_fetch(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("frontier/body protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    struct block_index *bi = bhc_cold_insert(&f, BLOCK_VALID_TREE);
    struct block_index *frontier = sync_monitor_test_frontier_map_scan(
        &f.ms, BHC_COLD_TARGET, f.tip);
    struct block_index *body =
        body_fetch_missing_have_data_test_find_target_candidate(
            &f.ms, BHC_COLD_TARGET, f.tip);
    BHC_CHECK("PROT_NONE sync frontier and body candidate lookups",
              bi && frontier == bi && body == bi &&
              block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_stall_scan(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("stall-scan protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    struct block_index *bi = bhc_cold_insert(&f, BLOCK_VALID_TREE);
    f.ms.pindex_best_header = bi;
    struct p2p_node node;
    memset(&node, 0, sizeof(node));
    node.starting_height = BHC_COLD_TARGET + 100;
    node.state = PEER_HANDSHAKE_COMPLETE;
    struct sync_stall_recovery recovery;
    syncsvc_stall_test_reset();
    bool planned = syncsvc_build_stall_recovery(
        &recovery, &f.ms, &node, 0, 0, 1000);
    bool found = planned && recovery.alt_count == 1 &&
        recovery.entries_at_next == 1 && recovery.alt_heights &&
        recovery.alt_heights[0] == BHC_COLD_TARGET;
    syncsvc_free_stall_recovery(&recovery);
    syncsvc_stall_test_reset();
    BHC_CHECK("PROT_NONE block-sync stall scan finds descendant",
              bi && found && block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

static int bhc_cold_case_contested(void)
{
    int failures = 0;
    struct bhc_cold_fixture f;
    if (!bhc_cold_scenario_init(&f) || !bhc_cold_protect(&f)) {
        BHC_CHECK("contested protected fixture", false);
        bhc_cold_destroy(&f);
        return 1;
    }
    struct block_index *a = bhc_cold_insert(&f, BLOCK_VALID_TREE);
    struct block_index *b = bhc_cold_insert_salt(
        &f, BLOCK_VALID_TREE | BLOCK_HAVE_DATA, 0xB7);
    bool contested = reducer_ingest_height_is_contested_for_testing(
        &f.ms, BHC_COLD_TARGET);
    BHC_CHECK("PROT_NONE reducer contested-height census",
              a && b && contested && block_height_census_test_cold_skips() > 0);
    bhc_cold_destroy(&f);
    return failures;
}

/* Anonymous arena whose cold pages can be sealed with mprotect. main_state
 * is initialized even when the mapping fails, so destroy is always safe
 * after open returns. */
struct bhc_page_arena {
    struct main_state ms;
    struct block_index *arena;
    size_t bytes;
    size_t page;
    uintptr_t protect_lo;
    uintptr_t protect_hi;
    bool protected;
};

struct bhc_boot_layout {
    size_t hist0;
    int hist_n;
    int query;
};

static bool bhc_page_map(struct bhc_page_arena *a, size_t entries)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return false;
    a->page = (size_t)page;
    size_t need = entries * sizeof(struct block_index);
    size_t pages = (need + a->page - 1) / a->page;
    a->bytes = pages * a->page;
    a->arena = mmap(NULL, a->bytes, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (a->arena == MAP_FAILED) {
        a->arena = NULL;
        return false;
    }
    return true;
}

static bool bhc_page_arena_open(struct bhc_page_arena *a, size_t entries)
{
    memset(a, 0, sizeof(*a));
    main_state_init(&a->ms);
    return bhc_page_map(a, entries);
}

static void bhc_page_arena_destroy(struct bhc_page_arena *a)
{
    if (a->protected)
        (void)mprotect((void *)a->protect_lo, a->protect_hi - a->protect_lo,
                       PROT_READ | PROT_WRITE);
    block_height_census_test_reset();
    block_index_flat_cold_span_test_reset();
    main_state_free(&a->ms);
    if (a->arena)
        (void)munmap(a->arena, a->bytes);
}

static bool bhc_protect_range(struct bhc_page_arena *a, uintptr_t lo,
                              uintptr_t hi)
{
    uintptr_t mask = ~(uintptr_t)(a->page - 1);
    a->protect_lo = (lo + a->page - 1) & mask;
    a->protect_hi = hi & mask;
    if (a->protect_hi <= a->protect_lo)
        return false;
    if (mprotect((void *)a->protect_lo, a->protect_hi - a->protect_lo,
                 PROT_NONE) != 0)
        return false;
    a->protected = true;
    return true;
}

/* 256 height-0 rows, then a page gap, then historical rows 1..hist_n.
 * The gap keeps an exception from sharing a page with a sealed row. */
static bool bhc_boot_open(struct bhc_page_arena *a, struct bhc_boot_layout *lay)
{
    memset(a, 0, sizeof(*a));
    main_state_init(&a->ms);
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        return false;
    size_t stride = sizeof(struct block_index);
    size_t pg = (size_t)page;
    size_t exc_bytes = 256u * stride;
    size_t hist_off = (exc_bytes + pg - 1) & ~(pg - 1);
    lay->hist0 = (hist_off + stride - 1) / stride;
    lay->hist_n = (int)(512 + (2 * pg) / stride + 2);
    lay->query = lay->hist_n + 1;
    size_t entries = lay->hist0 + (size_t)lay->hist_n + 2;
    return bhc_page_map(a, entries);
}

static bool bhc_boot_fill(struct bhc_page_arena *a, size_t hist0, int hist_n,
                          struct block_index **exc)
{
    bool ok = true;
    for (int i = 0; i < 256; i++) {
        bhc_seal_entry(&a->arena[i], 0, NULL, 0xE000u + (uint32_t)i);
        exc[i] = &a->arena[i];
        ok = ok && bhc_map_put(&a->ms, exc[i]);
    }
    struct block_index *prev = exc[0];
    for (int h = 1; h <= hist_n; h++) {
        struct block_index *bi = &a->arena[hist0 + (size_t)(h - 1)];
        bhc_seal_entry(bi, h, prev, 0xC000u + (uint32_t)h);
        prev = bi;
        ok = ok && bhc_map_put(&a->ms, bi);
    }
    return ok;
}

static int bhc_cold_case_boot_many(void)
{
    int failures = 0;
    struct bhc_page_arena a;
    struct bhc_boot_layout lay;
    if (!bhc_boot_open(&a, &lay)) {
        BHC_CHECK("boot-span many-exception arena", false);
        bhc_page_arena_destroy(&a);
        return 1;
    }
    struct block_index *exc[256];
    bool filled = bhc_boot_fill(&a, lay.hist0, lay.hist_n, exc);
    uintptr_t hi = (uintptr_t)&a.arena[lay.hist0 + (size_t)lay.hist_n];
    block_height_census_test_reset();
    block_index_flat_cold_span_test_reset();
    g_fake_secs = 8000;
    block_height_census_test_set_clock(bhc_fake_clock);
    bool armed = filled && block_index_flat_cold_span_test_set(
        &a.ms, (uintptr_t)a.arena, hi, lay.hist_n, exc, 256);
    bool shielded = armed &&
        bhc_protect_range(&a, (uintptr_t)&a.arena[lay.hist0], hi);
    unsigned long before = block_height_census_test_cold_skips();
    struct block_index *miss =
        block_height_find(&a.ms, lay.query, pred_any, NULL);
    size_t each = block_height_foreach(&a.ms, lay.query, pred_any, NULL);
    size_t range = block_height_foreach_range(
        &a.ms, lay.query, lay.query, pred_any, NULL);
    unsigned long mid = block_height_census_test_cold_skips();
    a.arena[1].nHeight = lay.query;
    g_fake_secs += 60;
    struct block_index *hit =
        block_height_find(&a.ms, lay.query, pred_any, NULL);
    bool ok = shielded && miss == NULL && each == 0 && range == 0 &&
              mid > before && hit == &a.arena[1];
    bhc_page_arena_destroy(&a);
    BHC_CHECK("PROT_NONE boot span skips 256 cold exceptions", ok);
    return failures;
}

enum { BHC_DYN_EXC = 128, BHC_DYN_TIP = 512, BHC_DYN_TAIL = 64 };

/* Exceptions sit in the arena between height 1 and height 2, off the
 * pprev chain, so the dynamic span must remember every one of them. */
static bool bhc_dyn_link(struct bhc_page_arena *a)
{
    size_t chain_after = (size_t)BHC_DYN_EXC + 2;
    bhc_seal_entry(&a->arena[0], 0, NULL, 1);
    bhc_seal_entry(&a->arena[1], 1, &a->arena[0], 2);
    bool ok = bhc_map_put(&a->ms, &a->arena[0]) &&
              bhc_map_put(&a->ms, &a->arena[1]);
    for (int i = 0; i < BHC_DYN_EXC; i++) {
        struct block_index *bi = &a->arena[2 + i];
        bhc_seal_entry(bi, 0, NULL, 0xD000u + (uint32_t)i);
        ok = ok && bhc_map_put(&a->ms, bi);
    }
    struct block_index *prev = &a->arena[1];
    for (int h = 2; h <= BHC_DYN_TIP; h++) {
        struct block_index *bi = &a->arena[chain_after + (size_t)(h - 2)];
        bhc_seal_entry(bi, h, prev, 0xA000u + (uint32_t)h);
        prev = bi;
        ok = ok && bhc_map_put(&a->ms, bi);
    }
    return ok && active_chain_move_window_tip(&a->ms.chain_active, prev);
}

static int bhc_cold_case_dynamic_many(void)
{
    int failures = 0;
    struct bhc_page_arena a;
    size_t entries = (size_t)BHC_DYN_EXC + (size_t)BHC_DYN_TIP + 2;
    block_index_flat_cold_span_test_reset();
    if (!bhc_page_arena_open(&a, entries)) {
        BHC_CHECK("dynamic many-exception arena", false);
        bhc_page_arena_destroy(&a);
        return 1;
    }
    bool linked = bhc_dyn_link(&a);
    /* Reset clears the hot tail; put the short tail back before the build. */
    block_height_census_test_reset();
    block_height_census_test_set_hot_tail(BHC_DYN_TAIL);
    g_fake_secs = 9000;
    block_height_census_test_set_clock(bhc_fake_clock);
    int query = BHC_DYN_TIP + 1;
    bool built = linked &&
        block_height_find(&a.ms, query, pred_any, NULL) == NULL;
    size_t chain_after = (size_t)BHC_DYN_EXC + 2;
    int max_h = BHC_DYN_TIP - BHC_DYN_TAIL;
    uintptr_t p_hi = (uintptr_t)&a.arena[chain_after + (size_t)(max_h - 2)];
    bool shielded = built &&
        bhc_protect_range(&a, (uintptr_t)&a.arena[chain_after], p_hi);
    g_fake_secs += 60;
    unsigned long skips = block_height_census_test_cold_skips();
    bool quiet = shielded &&
        block_height_find(&a.ms, query, pred_any, NULL) == NULL &&
        block_height_census_test_cold_skips() > skips;
    a.arena[2].nHeight = query;
    g_fake_secs += 60;
    struct block_index *hit =
        block_height_find(&a.ms, query, pred_any, NULL);
    bool ok = quiet && hit == &a.arena[2];
    bhc_page_arena_destroy(&a);
    BHC_CHECK("PROT_NONE dynamic span keeps over 100 exceptions", ok);
    return failures;
}

static int bhc_case_protected_cold_span(void)
{
    int failures = 0;
    failures += bhc_cold_case_failed_valid();
    failures += bhc_cold_case_failed_child();
    failures += bhc_cold_case_unreadable();
    failures += bhc_cold_case_next_child();
    failures += bhc_cold_case_exception();
    failures += bhc_cold_case_failed_history();
    failures += bhc_cold_case_range();
    failures += bhc_cold_case_frontier_and_body_fetch();
    failures += bhc_cold_case_stall_scan();
    failures += bhc_cold_case_contested();
    failures += bhc_cold_case_boot_many();
    failures += bhc_cold_case_dynamic_many();
    return failures;
}
#else
static int bhc_case_protected_cold_span(void)
{
    return 0;
}
#endif
