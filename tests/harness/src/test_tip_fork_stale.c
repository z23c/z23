/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for the tip_fork_stale Condition — the capstone self-healer for
 * stale data-bearing forks at the active frontier.
 *
 * The Condition's detect/remedy/witness function pointers are static in
 * engine/conditions/src/tip_fork_stale.c. We drive it the canonical way —
 * through condition_engine_tick() — and assert via engine-observable
 * state plus the ZCL_TESTING seams:
 *   - tip_fork_stale_test_force_stall(): satisfy the sustained no-advance
 *     window without waiting TIP_STALL_SECS in wall time.
 *   - tip_fork_stale_test_set_remedy_stubs(): replace the two real side
 *     effects (process_block_invalidate, which reaches the activation
 *     controller, and rebuild_recent, which reaches zclassicd) with test
 *     stubs so we can assert the remedy CALLS them with the right args
 *     without any external dependency.
 *
 * Chain-construction pattern reused from test_orphan_utxo_above_tip.c:
 * a minimal in-RAM main_state chain. We build a MAIN chain (the active
 * tip), then either a same-height sibling or a stale fork branching at the
 * tip, plus a higher-work header-only chain. pindex_best_header points at
 * the higher-work head.
 */

#include "test/test_core.h"

#include "conditions/block_height_census.h"

#include "conditions/tip_fork_stale.h"
#include "core/arith_uint256.h"
#include "core/uint256.h"
#include "framework/condition.h"
#include "jobs/utxo_reorg_reconcile.h"
#include "storage/progress_store.h"
#include "util/result.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"
#include "validation/process_block_invalidate.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define TFS_CHECK(name, expr) do {                 \
    printf("tip_fork_stale: %s... ", (name));      \
    if (expr) printf("OK\n");                       \
    else { printf("FAIL\n"); failures++; }          \
} while (0)

/* Stub remedy side effects: record the calls, never touch real state. */
static _Atomic int g_stub_invalidate_calls;
static _Atomic int g_stub_rebuild_calls;
static _Atomic bool g_stub_rebuild_ret = true;
/* When true, after the (stub) remedy runs we advance the active tip so the
 * witness confirms the heal — modelling a successful invalidate+rebuild. */
static struct main_state *g_advance_ms;
static struct block_index *g_advance_to;

static enum invalidate_result stub_invalidate(struct main_state *ms,
                                              const struct uint256 *hash,
                                              struct uint256 *out_hash)
{
    (void)ms; (void)hash;
    if (out_hash) memset(out_hash, 0, sizeof(*out_hash));
    atomic_fetch_add(&g_stub_invalidate_calls, 1);
    return INVALIDATE_OK;
}

static bool stub_rebuild(int from_height)
{
    (void)from_height;
    atomic_fetch_add(&g_stub_rebuild_calls, 1);
    /* Model a successful canonical rebuild: advance the active tip so the
     * witness (tip advanced beyond detect height) passes. */
    if (g_advance_ms && g_advance_to)
        active_chain_move_window_tip(&g_advance_ms->chain_active, g_advance_to);
    return atomic_load(&g_stub_rebuild_ret);
}

static struct zcl_result stub_queue_body(int height, const char *reason)
{
    (void)height;
    (void)reason;
    return ZCL_OK;
}

static struct block_index *tfs_build_incident_shape(
    struct main_state *ms, struct uint256 *hashes, struct uint256 *canon_hash,
    struct uint256 *hdr_hashes, int tip_h, int salt,
    struct block_index **out_best_header);

static bool tfs_consume_record(const struct utxo_reorg_record *record, void *ctx, bool relay)
{
    (void)record;
    (void)ctx;
    (void)relay;
    return true;
}

static bool tfs_pending_reconcile_holds_remedy(struct main_state *ms, int tip_h)
{
    char dir[256];
    main_state_init(ms);
    test_make_tmpdir(dir, sizeof(dir), "tip_fork_stale", "pending");
    if (!progress_store_open(dir)) return false;
    sqlite3 *db = progress_store_db();
    struct utxo_reorg_record record = {
        .fork_height = 0, .first_height = 1, .last_height = 1
    };
    bool ok = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK &&
              utxo_reorg_record_write(db, &record) &&
              sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
    utxo_reorg_reconcile_bind(tfs_consume_record, NULL);
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    block_height_census_test_reset();
    struct uint256 hashes[256], canonical_hash, header_hashes[8];
    struct block_index *best = NULL;
    struct block_index *tip = tfs_build_incident_shape(
        ms, hashes, &canonical_hash, header_hashes, tip_h, 61, &best);
    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_set_queue_body_stub(stub_queue_body);
    tip_fork_stale_test_force_stall(tip_h, 400);
    condition_engine_tick();
    ok = ok && tip && best && tip_fork_stale_test_invalidate_calls() == 0 &&
         tip_fork_stale_test_rebuild_calls() == 0 &&
         tip_fork_stale_test_queue_body_calls() == 0;
    ok = utxo_reorg_reconcile_consume(db, true) && ok;
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_set_queue_body_stub(stub_queue_body);
    tip_fork_stale_test_force_stall(tip_h, 400);
    condition_engine_tick();
    ok = ok && tip_fork_stale_test_invalidate_calls() == 1;
    utxo_reorg_reconcile_bind(NULL, NULL);
    condition_engine_set_main_state(NULL);
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    progress_store_close();
    test_rm_rf(dir);
    return ok;
}

/* Stands in for utxo_apply_stage_candidate_anomaly_hold_height(): the height the
 * fold is held at by a live apply-candidate anomaly, or -1 for no hold. The real
 * accessor's own lifecycle (note -> blocker -> accessor -> clear) is proven
 * separately in test_utxo_apply_stage.c. */
static _Atomic int64_t g_stub_anomaly_hold = -1;

static int64_t stub_anomaly_hold(void)
{
    return atomic_load(&g_stub_anomaly_hold);
}


/* Insert one block_index at height h with the given prev + chainwork. */
static struct block_index *tfs_insert(struct main_state *ms,
                                      struct uint256 *hash, int salt,
                                      int h, struct block_index *prev,
                                      uint64_t chainwork, unsigned status)
{
    memset(hash, 0, sizeof(*hash));
    hash->data[0] = (uint8_t)(h & 0xFF);
    hash->data[1] = (uint8_t)((h >> 8) & 0xFF);
    hash->data[2] = (uint8_t)(salt & 0xFF);
    hash->data[3] = 0xC5; /* distinct salt from other tests */

    struct block_index *pi =
        chainstate_insert_block_index((struct chainstate *)ms, hash);
    if (!pi) return NULL;
    pi->nHeight = h;
    pi->nBits = 0x1f07ffff;
    pi->nTime = 1000000 + (uint32_t)h * 150;
    pi->nVersion = 4;
    pi->nStatus = status;
    pi->nTx = 1;
    pi->nChainTx = (uint32_t)(h + 1);
    arith_uint256_set_u64(&pi->nChainWork, chainwork);
    pi->pprev = prev;
    return pi;
}

/* Build the common base chain [0..tip_h] (main, active). Returns the tip. */
static struct block_index *tfs_build_main(struct main_state *ms,
                                          struct uint256 *hashes, int tip_h)
{
    struct block_index *prev = NULL;
    for (int h = 0; h <= tip_h; h++) {
        prev = tfs_insert(ms, &hashes[h], 0, h, prev,
                          (uint64_t)(h + 1),
                          BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA);
    }
    active_chain_move_window_tip(&ms->chain_active, prev);
    return prev;
}

/* Build the incident shape of 2026-07-27T01:41Z: a 1-block fork where the
 * ACTIVE tip is a data-bearing same-height sibling of the canonical chain, and
 * the canonical chain carries strictly more header chainwork. Returns the active
 * (stale) tip; *out_best_header gets the higher-work header head. */
static struct block_index *tfs_build_incident_shape(
    struct main_state *ms, struct uint256 *hashes, struct uint256 *canon_hash,
    struct uint256 *hdr_hashes, int tip_h, int salt,
    struct block_index **out_best_header)
{
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);
    struct block_index *canonical_tip = tfs_insert(ms, canon_hash, salt, tip_h,
        tip ? tip->pprev : NULL, (uint64_t)(tip_h + 1000), BLOCK_VALID_TREE);
    struct block_index *prev = canonical_tip;
    struct block_index *best_header = canonical_tip;
    for (int i = 1; i <= 5; i++) {
        prev = tfs_insert(ms, &hdr_hashes[i], salt + i, tip_h + i, prev,
                          (uint64_t)(tip_h + 1000 + i * 1000),
                          BLOCK_VALID_TREE);
        best_header = prev;
    }
    ms->pindex_best_header = best_header;
    if (out_best_header) *out_best_header = best_header;
    return tip;
}

/* Confirmed stale fork: data-bearing tip+1 child off the active tip, with a
 * higher-work header-only chain beside it. Returns the witness aggregate. */
static bool tfs_confirmed_stale_fork_ok(struct main_state *ms, int tip_h)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);
    atomic_store(&g_stub_rebuild_ret, true);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256];
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);

    /* Stale fork: a data-bearing child of the active tip at tip+1, with
     * LOW chainwork (it is the stuck block the node keeps retrying). */
    struct uint256 stale_h;
    struct block_index *stale = tfs_insert(ms, &stale_h, 1, tip_h + 1,
        tip, (uint64_t)(tip_h + 2),
        BLOCK_VALID_TRANSACTIONS | BLOCK_HAVE_DATA);

    /* Higher-work header-only chain: branch off the SAME tip but climb
     * higher with strictly more chainwork. Its block at tip+1 is a
     * DIFFERENT block than the stale child (header only, no data). */
    struct uint256 hdr_h[8];
    struct block_index *prev = tip;
    struct block_index *best_header = NULL;
    for (int i = 1; i <= 5; i++) {
        int h = tip_h + i;
        /* +1000 chainwork per step => strictly more than active tip. */
        prev = tfs_insert(ms, &hdr_h[i], 2 + i, h, prev,
                          (uint64_t)(tip_h + 1 + i * 1000),
                          BLOCK_VALID_TREE); /* header only, no data */
        best_header = prev;
    }
    ms->pindex_best_header = best_header;

    /* Sanity: the stale child is NOT the best-header chain's tip+1. */
    bool setup_ok = (stale != NULL && best_header != NULL);

    condition_engine_set_main_state(ms);
    /* Model a successful heal: rebuild advances the active tip onto the
     * higher-work header chain (use its tip+1 as the new active tip). */
    g_advance_ms = ms;
    g_advance_to = block_index_get_ancestor(best_header, tip_h + 2);

    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    /* Satisfy the sustained no-advance window. */
    tip_fork_stale_test_force_stall(tip_h, 400);

    condition_engine_tick();

    bool ok = setup_ok;
    /* remedy ran: invalidate once, rebuild once. */
    ok = ok && tip_fork_stale_test_invalidate_calls() == 1;
    ok = ok && tip_fork_stale_test_rebuild_calls() == 1;
    /* invalidate targeted the stale tip+1 child height. */
    ok = ok && tip_fork_stale_test_last_invalidate_height() == tip_h + 1;
    /* rebuild started a small margin below detect-time tip. */
    ok = ok && tip_fork_stale_test_last_rebuild_from() == tip_h - 2;
    /* witness confirmed the heal (tip advanced) so condition cleared. */
    ok = ok && condition_engine_get_active_count() == 0;
    return ok;
}

/* A higher-work header may be known before its ancestry is available. */
static bool tfs_missing_ancestry_is_not_stale(struct main_state *ms, int tip_h,
                                               bool zero_hash)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256], child_hash, best_hash, empty_hash = {0};
    struct block_index unknown = {0};
    unknown.nHeight = tip_h + 1;
    unknown.phashBlock = &empty_hash;
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);
    struct block_index *child = tfs_insert(ms, &child_hash, 1, tip_h + 1,
        tip, (uint64_t)(tip_h + 2), BLOCK_VALID_TRANSACTIONS | BLOCK_HAVE_DATA);
    struct block_index *best = tfs_insert(ms, &best_hash, 2, tip_h + 2,
        zero_hash ? &unknown : NULL, (uint64_t)(tip_h + 1000), BLOCK_VALID_TREE);
    ms->pindex_best_header = best;
    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_force_stall(tip_h, 400);
    condition_engine_tick();
    bool ok = tip && child && best &&
              tip_fork_stale_test_invalidate_calls() == 0 &&
              tip_fork_stale_test_rebuild_calls() == 0 &&
              condition_engine_get_active_count() == 0;
    /* The synthetic pre-identity row is stack-owned. */
    if (best && zero_hash) best->pprev = NULL;
    return ok;
}

static bool tfs_unknown_parent_is_not_sibling(struct main_state *ms, int tip_h)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256], canonical_hash, header_hashes[8], empty = {0};
    struct block_index *best = NULL;
    struct block_index *tip = tfs_build_incident_shape(
        ms, hashes, &canonical_hash, header_hashes, tip_h, 23, &best);
    struct block_index *canonical = best ? block_index_get_ancestor(best, tip_h) : NULL;
    if (!tip || !canonical) return false;
    struct block_index *tip_parent = tip->pprev;
    struct block_index *canonical_parent = canonical->pprev;
    struct block_index unknown_a = {0}, unknown_b = {0};
    unknown_a.phashBlock = &empty;
    unknown_b.phashBlock = &empty;
    tip->pprev = &unknown_a;
    canonical->pprev = &unknown_b;
    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_force_stall(tip_h, 400);
    condition_engine_tick();
    bool ok = tip_fork_stale_test_invalidate_calls() == 0 &&
              tip_fork_stale_test_rebuild_calls() == 0 &&
              condition_engine_get_active_count() == 0;
    tip->pprev = tip_parent;
    canonical->pprev = canonical_parent;
    return ok;
}

/* Same-height stale sibling of the best-header chain. */
static bool tfs_same_height_stale_sibling_ok(struct main_state *ms, int tip_h)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);
    atomic_store(&g_stub_rebuild_ret, true);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256];
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);

    /* Same-height canonical sibling: branch off tip's parent at TIP_H
     * with a different hash, then extend headers beyond it. The active
     * tip remains the data-bearing stale sibling. */
    struct uint256 canonical_tip_h;
    struct block_index *canonical_tip = tfs_insert(ms,
        &canonical_tip_h, 7, tip_h, tip ? tip->pprev : NULL,
        (uint64_t)(tip_h + 1000), BLOCK_VALID_TREE);

    struct uint256 hdr_h[8];
    struct block_index *prev = canonical_tip;
    struct block_index *best_header = canonical_tip;
    for (int i = 1; i <= 5; i++) {
        int h = tip_h + i;
        prev = tfs_insert(ms, &hdr_h[i], 7 + i, h, prev,
                          (uint64_t)(tip_h + 1000 + i * 1000),
                          BLOCK_VALID_TREE);
        best_header = prev;
    }
    ms->pindex_best_header = best_header;

    bool setup_ok = (tip != NULL && canonical_tip != NULL &&
                     best_header != NULL &&
                     block_index_get_ancestor(best_header, tip_h) ==
                         canonical_tip &&
                     tip->pprev == canonical_tip->pprev);

    condition_engine_set_main_state(ms);
    g_advance_ms = ms;
    g_advance_to = block_index_get_ancestor(best_header, tip_h + 1);

    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_force_stall(tip_h, 400);

    condition_engine_tick();

    bool ok = setup_ok;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 1;
    ok = ok && tip_fork_stale_test_rebuild_calls() == 1;
    /* Same-height stale sibling: invalidate targets the active tip. */
    ok = ok && tip_fork_stale_test_last_invalidate_height() == tip_h;
    ok = ok && tip_fork_stale_test_last_rebuild_from() == tip_h - 2;
    ok = ok && condition_engine_get_active_count() == 0;
    return ok;
}

/* Same-height stale tip whose zclassicd rebuild returns failure, so the
 * remedy degrades to the native best-header body queue. */
static bool tfs_rebuild_fail_queues_body_ok(struct main_state *ms, int tip_h)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);
    atomic_store(&g_stub_rebuild_ret, false);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256];
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);

    struct uint256 canonical_tip_h;
    struct block_index *canonical_tip = tfs_insert(ms,
        &canonical_tip_h, 11, tip_h, tip ? tip->pprev : NULL,
        (uint64_t)(tip_h + 1000), BLOCK_VALID_TREE);

    struct uint256 hdr_h[8];
    struct block_index *prev = canonical_tip;
    struct block_index *best_header = canonical_tip;
    for (int i = 1; i <= 5; i++) {
        int h = tip_h + i;
        prev = tfs_insert(ms, &hdr_h[i], 11 + i, h, prev,
                          (uint64_t)(tip_h + 1000 + i * 1000),
                          BLOCK_VALID_TREE);
        best_header = prev;
    }
    ms->pindex_best_header = best_header;

    bool setup_ok = (tip != NULL && canonical_tip != NULL &&
                     block_index_get_ancestor(best_header, tip_h) ==
                         canonical_tip);

    condition_engine_set_main_state(ms);
    g_advance_ms = NULL;
    g_advance_to = NULL;

    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_set_queue_body_stub(stub_queue_body);
    tip_fork_stale_test_force_stall(tip_h, 400);

    condition_engine_tick();

    struct condition_runtime_snapshot snap;
    bool got = condition_engine_get_registered_snapshot(
        "tip_fork_stale", &snap);
    bool ok = setup_ok;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 1;
    ok = ok && tip_fork_stale_test_rebuild_calls() == 1;
    ok = ok && tip_fork_stale_test_queue_body_calls() == 1;
    ok = ok && tip_fork_stale_test_last_queue_body_height() == tip_h;
    ok = ok && got && snap.last_outcome == COND_REMEDY_UNWITNESSED;
    ok = ok && condition_engine_get_active_count() == 1;
    return ok;
}

/* Tip+1 child is on the best-header chain (legit catch-up). */
static bool tfs_legit_catchup_on_header_chain_ok(struct main_state *ms,
                                                 int tip_h)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256];
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);

    /* The tip+1 child the node has data for. It will ALSO be the
     * best-header chain's tip+1 (i.e. on the canonical chain). */
    struct uint256 child_h;
    struct block_index *child = tfs_insert(ms, &child_h, 1, tip_h + 1,
        tip, (uint64_t)(tip_h + 2),
        BLOCK_VALID_TRANSACTIONS | BLOCK_HAVE_DATA);

    /* Higher-work header chain that EXTENDS through this same child. */
    struct uint256 hdr_h[8];
    struct block_index *prev = child;
    struct block_index *best_header = child;
    for (int i = 2; i <= 5; i++) {
        int h = tip_h + i;
        prev = tfs_insert(ms, &hdr_h[i], 2 + i, h, prev,
                          (uint64_t)(tip_h + 1 + i * 1000),
                          BLOCK_VALID_TREE);
        best_header = prev;
    }
    ms->pindex_best_header = best_header;

    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_force_stall(tip_h, 400);

    condition_engine_tick();

    bool ok = (child != NULL && best_header != NULL);
    /* get_ancestor(best_header, tip+1) == child -> condition (c) false:
     * the child IS on the canonical chain. Must NOT fire / invalidate. */
    ok = ok && block_index_get_ancestor(best_header, tip_h + 1) == child;
    ok = ok && condition_engine_get_active_count() == 0;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 0;
    ok = ok && tip_fork_stale_test_rebuild_calls() == 0;
    return ok;
}

/* No higher-work header chain: best header is the active tip. */
static bool tfs_no_higher_work_header_ok(struct main_state *ms, int tip_h)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256];
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);

    /* A data-bearing fork child exists, but best_header == active tip
     * (no more-work header chain). Must stay quiet. */
    struct uint256 stale_h;
    (void)tfs_insert(ms, &stale_h, 1, tip_h + 1, tip,
        (uint64_t)(tip_h + 2),
        BLOCK_VALID_TRANSACTIONS | BLOCK_HAVE_DATA);
    ms->pindex_best_header = tip; /* no more-work header */

    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_force_stall(tip_h, 400);

    condition_engine_tick();

    bool ok = condition_engine_get_active_count() == 0;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 0;
    return ok;
}

/* Stale fork plus a higher-work header, but the tip has not stalled. */
static bool tfs_unstalled_tip_stays_quiet_ok(struct main_state *ms, int tip_h)
{
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256];
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);

    struct uint256 stale_h;
    (void)tfs_insert(ms, &stale_h, 1, tip_h + 1, tip,
        (uint64_t)(tip_h + 2),
        BLOCK_VALID_TRANSACTIONS | BLOCK_HAVE_DATA);
    struct uint256 hdr_h[8];
    struct block_index *prev = tip;
    struct block_index *best_header = NULL;
    for (int i = 1; i <= 5; i++) {
        int h = tip_h + i;
        prev = tfs_insert(ms, &hdr_h[i], 2 + i, h, prev,
                          (uint64_t)(tip_h + 1 + i * 1000),
                          BLOCK_VALID_TREE);
        best_header = prev;
    }
    ms->pindex_best_header = best_header;

    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    /* Do NOT force a stall — first tick just records the tip height and
     * arms the timer; the no-advance window is not yet satisfied. */

    condition_engine_tick();

    bool ok = condition_engine_get_active_count() == 0;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 0;
    return ok;
}

/* Incident shape, short age, no corroborating anomaly hold. */
static bool tfs_incident_without_hold_stays_patient_ok(
    struct main_state *ms, int tip_h, int64_t short_age)
{
    /* 7. BEFORE-shape: 15 s in, no corroborating hold -> still silent.
     *    This is exactly what the live node did for 4m45s. */
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);
    atomic_store(&g_stub_anomaly_hold, -1);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256], canon_hash, hdr_h[8];
    struct block_index *best_header = NULL;
    struct block_index *tip = tfs_build_incident_shape(
        ms, hashes, &canon_hash, hdr_h, tip_h, 21, &best_header);

    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_set_anomaly_hold_stub(stub_anomaly_hold);
    tip_fork_stale_test_force_stall(tip_h, short_age);

    condition_engine_tick();

    bool ok = (tip != NULL && best_header != NULL);
    ok = ok && condition_engine_get_active_count() == 0;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 0;
    return ok;
}

/* Incident shape, short age, anomaly hold naming the wedge at tip+1. */
static bool tfs_incident_hold_at_next_fires_ok(struct main_state *ms,
                                              int tip_h, int64_t short_age)
{
    /* 8. AFTER: same 15 s, but the fold has NAMED the wedge at tip+1 ->
     *    detect fires now, on the corroborated 10 s window. */
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);
    atomic_store(&g_stub_rebuild_ret, true);
    atomic_store(&g_stub_anomaly_hold, (int64_t)tip_h + 1);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256], canon_hash, hdr_h[8];
    struct block_index *best_header = NULL;
    struct block_index *tip = tfs_build_incident_shape(
        ms, hashes, &canon_hash, hdr_h, tip_h, 31, &best_header);

    condition_engine_set_main_state(ms);
    g_advance_ms = ms;
    g_advance_to = block_index_get_ancestor(best_header, tip_h + 1);

    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_set_anomaly_hold_stub(stub_anomaly_hold);
    tip_fork_stale_test_force_stall(tip_h, short_age);

    condition_engine_tick();

    bool ok = (tip != NULL && best_header != NULL);
    ok = ok && tip_fork_stale_test_invalidate_calls() == 1;
    /* Same target a 300 s fire would have picked: the stale active tip. */
    ok = ok && tip_fork_stale_test_last_invalidate_height() == tip_h;
    ok = ok && tip_fork_stale_test_rebuild_calls() == 1;
    ok = ok && tip_fork_stale_test_stall_window_at_detect() == 10;
    ok = ok && condition_engine_get_active_count() == 0;
    return ok;
}

/* Incident shape, short age, anomaly hold at an unrelated height. */
static bool tfs_unrelated_anomaly_hold_stays_patient_ok(
    struct main_state *ms, int tip_h, int64_t short_age)
{
    /* 9. SAFETY: an anomaly hold at an UNRELATED height (a stale-script or
     *    coin-backfill replay rewinds the stage cursor far below the tip)
     *    must NOT shorten this condition's patience. */
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);
    atomic_store(&g_stub_anomaly_hold, (int64_t)tip_h - 40);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256], canon_hash, hdr_h[8];
    struct block_index *best_header = NULL;
    struct block_index *tip = tfs_build_incident_shape(
        ms, hashes, &canon_hash, hdr_h, tip_h, 41, &best_header);

    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_set_anomaly_hold_stub(stub_anomaly_hold);
    tip_fork_stale_test_force_stall(tip_h, short_age);

    condition_engine_tick();

    bool ok = (tip != NULL && best_header != NULL);
    ok = ok && condition_engine_get_active_count() == 0;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 0;
    return ok;
}

/* Corroborated hold must still refuse a child that is on the best-header
 * chain. */
static bool tfs_hold_on_canonical_child_refuses_ok(struct main_state *ms,
                                                  int tip_h)
{
    /* 10. SAFETY, the load-bearing one: a corroborated hold at tip+1 does
     *     NOT make the condition willing to invalidate a block that IS on
     *     the best-header chain. Faster must not mean more willing to
     *     delete — gate (c) still refuses. */
    condition_engine_reset_for_testing();
    tip_fork_stale_test_reset();
    atomic_store(&g_stub_invalidate_calls, 0);
    atomic_store(&g_stub_rebuild_calls, 0);
    atomic_store(&g_stub_anomaly_hold, (int64_t)tip_h + 1);

    main_state_init(ms);
    block_height_census_test_reset();
    struct uint256 hashes[256];
    struct block_index *tip = tfs_build_main(ms, hashes, tip_h);

    /* The data-bearing tip+1 child IS the best-header chain's tip+1. */
    struct uint256 child_h;
    struct block_index *child = tfs_insert(ms, &child_h, 51, tip_h + 1,
        tip, (uint64_t)(tip_h + 2),
        BLOCK_VALID_TRANSACTIONS | BLOCK_HAVE_DATA);
    struct uint256 hdr_h[8];
    struct block_index *prev = child;
    struct block_index *best_header = child;
    for (int i = 2; i <= 5; i++) {
        prev = tfs_insert(ms, &hdr_h[i], 51 + i, tip_h + i, prev,
                          (uint64_t)(tip_h + 1 + i * 1000),
                          BLOCK_VALID_TREE);
        best_header = prev;
    }
    ms->pindex_best_header = best_header;

    condition_engine_set_main_state(ms);
    register_tip_fork_stale();
    tip_fork_stale_test_set_remedy_stubs(stub_invalidate, stub_rebuild);
    tip_fork_stale_test_set_anomaly_hold_stub(stub_anomaly_hold);
    /* Well past even the patient window: only gate (c) can refuse here. */
    tip_fork_stale_test_force_stall(tip_h, 400);

    condition_engine_tick();

    bool ok = (child != NULL && best_header != NULL);
    ok = ok && block_index_get_ancestor(best_header, tip_h + 1) == child;
    ok = ok && condition_engine_get_active_count() == 0;
    ok = ok && tip_fork_stale_test_invalidate_calls() == 0;
    return ok;
}

int test_tip_fork_stale(void)
{
    printf("\n=== tip_fork_stale condition tests ===\n");
    int failures = 0;
    const int TIP_H = 100;

    /* ── 1. Confirmed stale fork → detect TRUE, remedy invalidates +
     *      rebuilds, witness confirms advancement. ───────────────── */
    {
        struct main_state ms;
        bool ok = tfs_confirmed_stale_fork_ok(&ms, TIP_H);
        TFS_CHECK("stale fork -> detect true, invalidate+rebuild, witnessed",
                  ok);

        condition_engine_set_main_state(NULL);
        g_advance_ms = NULL; g_advance_to = NULL;
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    {
        struct main_state ms;
        bool ok = tfs_missing_ancestry_is_not_stale(&ms, TIP_H, false);
        TFS_CHECK("missing best-header ancestry does not invalidate", ok);
        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    {
        struct main_state ms;
        bool ok = tfs_missing_ancestry_is_not_stale(&ms, TIP_H, true);
        TFS_CHECK("unknown best-header identity does not invalidate", ok);
        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    {
        struct main_state ms;
        bool ok = tfs_unknown_parent_is_not_sibling(&ms, TIP_H);
        TFS_CHECK("unknown parent identities do not establish siblings", ok);
        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    /* ── 2. Active tip is a same-height stale sibling of the best-header
     *      chain -> detect TRUE, remedy invalidates active tip. ───── */
    {
        struct main_state ms;
        bool ok = tfs_same_height_stale_sibling_ok(&ms, TIP_H);
        TFS_CHECK("same-height stale active tip -> detect true, "
                  "invalidate+rebuild, witnessed", ok);

        condition_engine_set_main_state(NULL);
        g_advance_ms = NULL; g_advance_to = NULL;
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    /* ── 3. Same-height stale tip + zclassicd rebuild unavailable:
     *      degrade to native best-header body queue. ─────────────── */
    {
        struct main_state ms;
        bool ok = tfs_rebuild_fail_queues_body_ok(&ms, TIP_H);
        TFS_CHECK("same-height stale tip + rebuild failure -> queue "
                  "best-header body fallback", ok);

        condition_engine_set_main_state(NULL);
        g_advance_ms = NULL; g_advance_to = NULL;
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    /* ── 4. Legit catch-up: tip+1 child IS on the best-header chain (just
     *      missing body) → detect FALSE, NO invalidate. ──────────── */
    {
        struct main_state ms;
        bool ok = tfs_legit_catchup_on_header_chain_ok(&ms, TIP_H);
        TFS_CHECK("legit catch-up (child on best-header chain) -> detect "
                  "false, NO invalidate", ok);

        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    /* ── 5. No higher-work header chain (normal at-tip) → detect FALSE. ── */
    {
        struct main_state ms;
        bool ok = tfs_no_higher_work_header_ok(&ms, TIP_H);
        TFS_CHECK("no higher-work header chain -> detect false", ok);

        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    /* ── 6. Tip not stalled (fresh advance) → detect FALSE even with a
     *      stale fork + higher-work header. Conservative on catch-up. ── */
    {
        struct main_state ms;
        bool ok = tfs_unstalled_tip_stays_quiet_ok(&ms, TIP_H);
        TFS_CHECK("tip not stalled (no sustained window) -> detect false",
                  ok);

        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    /* ── 7..10. The 2026-07-27T01:41Z incident: a 1-block fork where the
     *      active tip is a stale same-height sibling. The wedge is fully
     *      diagnosable from second one (utxo_apply is held at tip+1 by an
     *      apply-candidate anomaly), yet the un-corroborated condition waits
     *      out its full 300 s patience window before it will look. These four
     *      cases pin the latency AND the safety envelope of the fast path.
     *
     *      SHORT_AGE models "15 s into the wedge". ────────────────────── */
    const int64_t SHORT_AGE = 15;
    {
        /* 7. BEFORE-shape: 15 s in, no corroborating hold -> still silent.
         *    This is exactly what the live node did for 4m45s. */
        struct main_state ms;
        bool ok = tfs_incident_without_hold_stays_patient_ok(
            &ms, TIP_H, SHORT_AGE);
        TFS_CHECK("incident shape, 15s in, NO anomaly hold -> still patient "
                  "(300s window, the 4m45s the live node actually waited)",
                  ok);

        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    {
        /* 8. AFTER: same 15 s, but the fold has NAMED the wedge at tip+1 ->
         *    detect fires now, on the corroborated 10 s window. */
        struct main_state ms;
        bool ok = tfs_incident_hold_at_next_fires_ok(&ms, TIP_H, SHORT_AGE);
        printf("tip_fork_stale: detection window %llds -> %llds "
               "(fired at age=%llds)\n",
               (long long)300, (long long)
               tip_fork_stale_test_stall_window_at_detect(),
               (long long)SHORT_AGE);
        TFS_CHECK("incident shape, 15s in, anomaly hold AT tip+1 -> fires on "
                  "the 10s corroborated window, same invalidate target", ok);

        condition_engine_set_main_state(NULL);
        g_advance_ms = NULL; g_advance_to = NULL;
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    {
        /* 9. SAFETY: an anomaly hold at an UNRELATED height (a stale-script or
         *    coin-backfill replay rewinds the stage cursor far below the tip)
         *    must NOT shorten this condition's patience. */
        struct main_state ms;
        bool ok = tfs_unrelated_anomaly_hold_stays_patient_ok(
            &ms, TIP_H, SHORT_AGE);
        TFS_CHECK("anomaly hold at an unrelated height -> patience NOT "
                  "shortened", ok);

        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    {
        /* 10. SAFETY, the load-bearing one: a corroborated hold at tip+1 does
         *     NOT make the condition willing to invalidate a block that IS on
         *     the best-header chain. Faster must not mean more willing to
         *     delete — gate (c) still refuses. */
        struct main_state ms;
        bool ok = tfs_hold_on_canonical_child_refuses_ok(&ms, TIP_H);
        TFS_CHECK("corroborated hold + child ON best-header chain -> STILL no "
                  "invalidate (faster != more willing to delete)", ok);

        condition_engine_set_main_state(NULL);
        condition_engine_reset_for_testing();
        tip_fork_stale_test_reset();
        main_state_free(&ms);
    }

    {
        struct main_state ms;
        bool ok = tfs_pending_reconcile_holds_remedy(&ms, TIP_H);
        TFS_CHECK("pending reconcile holds stale remedy until consumed", ok);
        main_state_free(&ms);
    }
    return failures;
}
