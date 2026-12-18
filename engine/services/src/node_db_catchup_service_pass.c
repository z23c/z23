/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: drive one node.db catchup pass from the projection cursor
 * to the chain tip, then commit, restore, and report.
 */

// one-result-type-ok:recovery-primitive-int - the catchup job consumes the
// indexed block count or -1 on setup failure; failures are logged before return.

#include "node_db_catchup_service_pass.h"
#include "services/node_db_catchup_service.h"
#include "services/node_db_catchup_owed.h"
#include "services/node_db_catchup_lock_guard.h"
#include "node_db_catchup_internal.h"
#include "jobs/node_pace.h"
#include "models/db_txn.h"
#include "models/explorer_index.h"
#include "primitives/block.h"
#include "core/serialize.h"
#include "chain/chain.h"
#include "validation/chainstate.h"
#include "wallet/wallet.h"
#include "event/event.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <stdint.h>

/* sync_controller helpers. Declared here so this services file does not
 * include a controller header. Definitions live in sync_controller_*.c. */
void sync_job_catchup_progress(int height);
bool node_db_sync_get_tip_height_checked(struct node_db *ndb, int *height_out);
bool node_db_sync_set_tip(struct node_db *ndb, const uint8_t hash[32], int height);

extern volatile sig_atomic_t g_shutdown_requested;

/* True when the wallet holds keys and may own notes at or below the seed, so
 * the walk must not skip that range: its scan is what records them. A wallet
 * without a known birthday floor (0) is treated as older than the seed. */
static bool catchup_wallet_needs_prefix(const struct wallet *w)
{
    int keys = catchup_count_wallet_keys(w);
    if (w)
        keys += (int)w->sapling_keys.num_keys;
    int floor = 0;
    if (w) {
        zcl_mutex_lock(&((struct wallet *)w)->cs);
        floor = w->initial_scan_floor;
        if (w->scan_retry.pending && w->scan_retry.from < floor)
            floor = w->scan_retry.from;
        zcl_mutex_unlock(&((struct wallet *)w)->cs);
    }
    return node_db_catchup_prefix_needed(node_db_catchup_seed_height(), keys, floor);
}

/* First height a pass walks: the cursor next height, or with
 * -catchup-from-seed the first height above the shielded seed. */
static int catchup_first_height(int db_tip, const struct wallet *w)
{
    return node_db_catchup_start_height(node_db_catchup_next_height(db_tip),
                                        catchup_wallet_needs_prefix(w));
}

/* The first height to walk, or -1 when the seed is at or above the tip and
 * there is nothing to walk. */
static int catchup_walk_start(int db_tip, int chain_tip,
                              const struct wallet *w)
{
    int start = catchup_first_height(db_tip, w);
    if (start > chain_tip) {
        LOG_INFO("catchup", "catchup: seed height %d is at or above the tip %d "
                 "\u2014 nothing to walk", start - 1, chain_tip);
        return -1; // raw-return-ok:logged above; there is nothing to walk
    }
    if (node_db_catchup_from_seed() && start == node_db_catchup_next_height(db_tip) &&
        catchup_wallet_needs_prefix(w))
        LOG_INFO("catchup", "catchup: -catchup-from-seed ignored: the wallet "
                 "may hold notes at or below the shielded seed; walking from "
                 "%d", start);
    if (start > node_db_catchup_next_height(db_tip))
        LOG_INFO("catchup", "catchup: -catchup-from-seed starts at %d, above "
                 "the shielded seed; heights %d..%d are not walked",
                 start, node_db_catchup_next_height(db_tip), start - 1);
    return start;
}

/* The LOG_*_IN calls below name node_db_catchup_service_run so a line moved
 * into a helper prints the same "fn():" text it printed in the run body. */

/* Every local of one catchup pass, so the phase helpers below can share it. */
struct catchup_pass {
    bool background;
    bool thermal_deferred;
    struct node_db *ndb;
    const struct active_chain *chain;
    struct wallet *w;
    const char *datadir;
    bool interrupted;
    struct catchup_batch cb;
    bool failed;
    int last_indexed_height;
    const struct block_index *last_indexed_tip;
    struct sync_db_turbo_scope turbo_mode;
    bool restore_ok;
    int start;
    int chain_tip;
    int total;
    int32_t proven_applied;
    bool proven_authority;
    int indexed;
    int wallet_hits;
    int batch_size;
    int64_t t_start;
    int cached_file;
    struct node_db_catchup_block_mapping cached_mapping;
    struct catchup_sapling_tree sapling_tree;
    struct catchup_witness_defer witness_defer;
    struct catchup_parallel_state parallel;
    struct catchup_holes holes;
    uint8_t prev_receipt[32];
    bool receipt_valid;
};

static void catchup_pass_init(struct catchup_pass *ps, struct node_db *ndb,
                              const struct active_chain *chain,
                              struct wallet *w, const char *datadir,
                              int db_tip, int chain_tip)
{
    ps->ndb = ndb;
    ps->chain = chain;
    ps->w = w;
    ps->datadir = datadir;
    /* Keep pre-existing fast path behavior when there is no catchup work. */
    ps->last_indexed_height = db_tip;
    ps->cb.last_committed_height = db_tip;

    ps->start = catchup_first_height(db_tip, w);
    ps->chain_tip = chain_tip;
    ps->total = chain_tip - ps->start + 1;
    catchup_active_begin(ps->start, chain_tip);

    ps->proven_applied = -1;
    ps->proven_authority = node_db_catchup_read_current_proven(&ps->proven_applied);

    int wallet_keys = catchup_count_wallet_keys(w);
    printf("SQLite catchup: %d blocks (%d..%d), lean index + wallet scan"
           " (%d keys)\n", ps->total, ps->start, chain_tip, wallet_keys);
    fflush(stdout);

    /* Turbo mode (no fsync, indexes dropped, larger cache) is for IBD only. */
    ps->cb.bulk_mode = node_db_catchup_lock_guard_bulk_pass(ps->total);
}

/* Leave turbo mode and close the pass after a failed transaction open. */
static void catchup_unwind_open(struct catchup_pass *ps, const char *restore_msg)
{
    if (!sync_db_turbo_scope_end(&ps->turbo_mode)) {
        fprintf(stderr, "%s\n", restore_msg);
        node_db_catchup_owed_defer(&ps->turbo_mode);
    }
    catchup_abort_pass(&ps->restore_ok);
}

enum catchup_open { CATCHUP_OPEN_READY, CATCHUP_OPEN_YIELD, CATCHUP_OPEN_FAILED };

/* Another thread's transaction is open on the shared connection: leave the
 * walk to the next trigger. A turbo scope this pass entered is not restored
 * here (that would run inside the foreign transaction); it is owed, and the
 * next idle pass restores it (node_db_catchup_owed.c). */
static enum catchup_open catchup_yield_open(struct catchup_pass *ps)
{
    node_db_catchup_owed_defer(&ps->turbo_mode);
    node_db_catchup_lock_guard_note_open_yield(ps->start);
    catchup_active_finish();
    return CATCHUP_OPEN_YIELD;
}

static enum db_receipt_read_result catchup_seed_receipt(struct catchup_pass *ps)
{
    ps->receipt_valid = false;
    if (!node_db_catchup_explorer_index_enabled())
        return DB_RECEIPT_READ_FOUND;
    if (ps->start == 0) {
        ps->receipt_valid = true;
        return DB_RECEIPT_READ_FOUND;
    }
    enum db_receipt_read_result seed = db_view_integrity_get_checked(
        ps->ndb, ps->start - 1, ps->prev_receipt);
    ps->receipt_valid = seed == DB_RECEIPT_READ_FOUND;
    return seed;
}

static enum catchup_open catchup_open_pass(struct catchup_pass *ps)
{
    if (node_db_catchup_lock_guard_foreign_txn(ps->ndb))
        return catchup_yield_open(ps);
    if (!sync_db_turbo_scope_begin(&ps->turbo_mode, ps->ndb, ps->cb.bulk_mode)) {
        fprintf(stderr, "catchup: failed to enter turbo mode\n");
        node_db_catchup_lock_guard_note_outcome(true);
        catchup_active_finish();
        return CATCHUP_OPEN_FAILED;
    }
#ifdef ZCL_TESTING
    node_db_catchup_test_after_turbo(ps->ndb);
#endif

    /* Verify connection works before starting. BEGIN IMMEDIATE (all three
     * transaction opens in this run): the writer reservation is taken at
     * BEGIN, where the 10 s busy handler CAN wait out a contender -- a
     * deferred BEGIN would only discover the contention at the first
     * write, as SQLITE_BUSY_SNAPSHOT, which no busy-handler wait can cure. */
    if (!node_db_begin_immediate(ps->ndb)) {
        if (node_db_catchup_lock_guard_foreign_txn(ps->ndb))
            return catchup_yield_open(ps);
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: BEGIN failed \u2014 aborting");
        catchup_unwind_open(ps, "catchup: failed to restore normal mode after BEGIN failure");
        return CATCHUP_OPEN_FAILED;
    }
    node_db_catchup_lock_guard_note_opened();
    ps->cb.tx_open = true;
    if (!node_db_commit(ps->ndb)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: initial COMMIT failed \u2014 aborting");
        node_db_rollback(ps->ndb);
        catchup_unwind_open(ps, "catchup: failed to restore normal mode after initial COMMIT failure");
        return CATCHUP_OPEN_FAILED;
    }
    ps->cb.tx_open = false;

    /* Commit-cadence cap (node_db_catchup_lock_guard.c): the old
     * 100000-block batch held the single WAL write lock across mmap disk
     * reads for minutes -- past every other writer's budget (wallet ~80 s,
     * coins 30 s, this handle's own 10 s busy timeout) -- producing
     * "database is locked" bursts. Commit every batch_size blocks (2000)
     * OR every NODE_DB_CATCHUP_COMMIT_BATCH_MAX_SECS, whichever first.
     * Catchup is an idempotent projection re-run, so finer granularity
     * changes only lock-hold time, never the final state. */
    ps->batch_size = node_db_catchup_lock_guard_batch_size();
    ps->cb.t_start = node_db_catchup_lock_guard_now_ms();
    ps->t_start = (int64_t)platform_time_wall_time_t();

    /* Read-only mapping cache.  The cache owns the source descriptor for the
     * complete mapping lifetime, as required on Windows and POSIX. */
    node_db_catchup_block_mapping_init(&ps->cached_mapping);

    /* Initialize Sapling commitment tree for catchup */
    catchup_sapling_tree_load(ps->ndb, ps->chain, &ps->sapling_tree);

    if (!node_db_begin_immediate(ps->ndb)) {
        if (node_db_catchup_lock_guard_foreign_txn(ps->ndb))
            return catchup_yield_open(ps);
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: failed to open main transaction");
        catchup_unwind_open(ps, "catchup: failed to restore normal mode after tx open failure");
        return CATCHUP_OPEN_FAILED;
    }
    ps->cb.tx_open = true;
    catchup_sapling_tree_persist_dirty(ps->ndb, &ps->sapling_tree);

    enum db_receipt_read_result seed = catchup_seed_receipt(ps);
    if (seed == DB_RECEIPT_READ_ERROR)
        LOG_ERROR("catchup", "catchup: predecessor receipt unreadable at height %d", ps->start - 1);
    if (seed == DB_RECEIPT_READ_ERROR ||
        (seed == DB_RECEIPT_READ_MISSING && !db_integrity_receipt_delete_above(ps->ndb, ps->start - 1))) {
        if (!node_db_rollback(ps->ndb))
            LOG_ERROR("catchup", "catchup: rollback failed after receipt invalidation");
        ps->cb.tx_open = false;
        catchup_unwind_open(ps, "catchup: failed to restore normal mode after receipt invalidation failure");
        return CATCHUP_OPEN_FAILED;
    }
    return CATCHUP_OPEN_READY;
}

/* How one height of the walk ended. NEXT and GO carry on; a hole is NEXT. */
enum catchup_step {
    CATCHUP_STEP_NEXT,
    CATCHUP_STEP_GO,
    CATCHUP_STEP_STOP,
    CATCHUP_STEP_FAIL,
};

/* Shutdown check, batch cycling, then locate and map the block's file. */
static enum catchup_step catchup_walk_locate(struct catchup_pass *ps, int h,
                                             const struct block_index **out)
{
    node_pace_poll();
    if (node_db_catchup_thermal_stop(ps->background, g_shutdown_requested)) {
        ps->thermal_deferred = true;
        return CATCHUP_STEP_STOP;
    }

    if (g_shutdown_requested || node_pace_get() == NODE_PACE_PAUSE)
        return CATCHUP_STEP_STOP;
#ifdef ZCL_TESTING
    node_db_catchup_lock_guard_test_height_delay();
#endif
    if (!catchup_cycle_batch(ps->ndb, h, ps->indexed, ps->last_indexed_tip,
                             ps->last_indexed_height, &ps->cb,
                             &ps->sapling_tree, &ps->witness_defer))
        return CATCHUP_STEP_FAIL;
    catchup_pump_watchdog(h);
    const struct block_index *pindex = active_chain_at(ps->chain, h);
    if (!pindex) {
        if (catchup_hole_missing_index(&ps->holes, h))
            LOG_INFO_IN("node_db_catchup_service_run", "catchup", "catchup: missing active-chain index at "
                        "height %d \u2014 recording lean hole", h);
        return CATCHUP_STEP_NEXT;
    }
    if (!(pindex->nStatus & BLOCK_HAVE_DATA)) {
        if (catchup_hole_missing_data(&ps->holes, h))
            LOG_INFO_IN("node_db_catchup_service_run", "catchup", "catchup: block data missing at height "
                        "%d \u2014 recording lean hole", h);
        return CATCHUP_STEP_NEXT;
    }
    if (pindex->nFile == ps->holes.skip_file) {
        catchup_hole_note(&ps->holes, h);
        return CATCHUP_STEP_NEXT;
    }

    /* Map a new file if needed. */
    struct zcl_result mapped = catchup_map_if_needed(
        &ps->cached_mapping, &ps->cached_file, ps->datadir, pindex->nFile);
    if (!mapped.ok) {
        if (catchup_hole_map_failed(&ps->holes, h, pindex->nFile,
                                    mapped.code))
            LOG_WARN_IN("node_db_catchup_service_run", "catchup",
                        "catchup: mapping failed for blk%05d.dat "
                        "(errno=%d) \u2014 skipping its blocks",
                        pindex->nFile, mapped.code);
        return CATCHUP_STEP_NEXT;
    }

    if ((uint64_t)pindex->nDataPos >= ps->cached_mapping.mapping.size) {
        if (catchup_hole_suspicious(&ps->holes, h))
            LOG_INFO_IN("node_db_catchup_service_run", "catchup", "catchup: malformed block data offset at "
                        "height %d \u2014 recording lean hole", h);
        return CATCHUP_STEP_NEXT;
    }
    *out = pindex;
    return CATCHUP_STEP_GO;
}

/* Decode and hash-bind one block frame; record lean holes on mismatch. */
static enum catchup_step catchup_decode_and_bind_frame(
    struct catchup_pass *ps, const struct block_index *pindex,
    int h, struct block *blk)
{
    size_t remaining = ps->cached_mapping.mapping.size -
                       (size_t)pindex->nDataPos;
    struct byte_stream s;
    stream_init_from_data(&s, ps->cached_mapping.mapping.data +
                              (size_t)pindex->nDataPos,
                          remaining);
    if (!block_deserialize(blk, &s)) {
        if (catchup_hole_suspicious(&ps->holes, h))
            LOG_INFO_IN("node_db_catchup_service_run", "catchup",
                        "catchup: undecodable block frame at height %d -- recording lean hole", h);
        return CATCHUP_STEP_NEXT;
    }
    enum catchup_frame_check frame = catchup_frame_check(blk, pindex);
    if (frame == CATCHUP_FRAME_HASH_MISMATCH) {
        if (catchup_hole_suspicious(&ps->holes, h))
            LOG_INFO_IN("node_db_catchup_service_run", "catchup",
                        "catchup: frame hash mismatch at height %d -- recording lean hole", h);
        return CATCHUP_STEP_NEXT;
    }
    if (frame == CATCHUP_FRAME_NO_INDEX_HASH) {
        if (catchup_hole_suspicious(&ps->holes, h))
            LOG_INFO_IN("node_db_catchup_service_run", "catchup",
                        "catchup: block index missing its hash at height %d -- recording lean hole", h);
        return CATCHUP_STEP_NEXT;
    }
    return CATCHUP_STEP_GO;
}

/* Decode and hash-bind the frame, then lean index, wallet scan and tree step. */
static enum catchup_step catchup_walk_block(struct catchup_pass *ps,
                                            const struct block_index *pindex,
                                            int h)
{
    struct node_db *ndb = ps->ndb;
    struct block blk;
    block_init(&blk);

    enum catchup_step frame_step =
        catchup_decode_and_bind_frame(ps, pindex, h, &blk);
    if (frame_step != CATCHUP_STEP_GO) {
        block_free(&blk);
        return frame_step;
    }

    uint8_t this_receipt[32];
    bool stored = false;
    if (!sync_block_lean(ps->ndb, &blk, pindex,
                         ps->receipt_valid ? ps->prev_receipt : NULL,
                         this_receipt, &stored)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: lean index failed at height %d (sqlite=%s)", h, sqlite3_errmsg(ndb->db));
        block_free(&blk);
        return CATCHUP_STEP_FAIL;
    }
    ps->receipt_valid = stored;
    if (stored) memcpy(ps->prev_receipt, this_receipt, 32);

    size_t i = 0;
    size_t si = 0;
    if (!catchup_witness_defer_before_block(ps->ndb, &blk, &ps->witness_defer)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup",
                    "catchup: witness height flush failed at height %d", h);
        block_free(&blk);
        return CATCHUP_STEP_FAIL;
    }
    enum catchup_wallet_scan scan = catchup_scan_wallet_block_with_pool(
        ps->ndb, &blk, ps->w, h, &ps->wallet_hits, &i, &si, &ps->parallel);
    if (scan == CATCHUP_WALLET_TX_FAILED)
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: wallet tx sync failed at height %d " "(tx=%d)", h, (int)i);
    if (scan == CATCHUP_WALLET_DECRYPT_FAILED)
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: sapling decrypt failed at height %d " "(tx=%d)", h, (int)i);
    if (scan == CATCHUP_WALLET_SPEND_FAILED)
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: sapling spend update failed at height %d " "(tx=%d, spend=%zu)", h, (int)i, si);
    if (scan != CATCHUP_WALLET_OK) {
        block_free(&blk);
        return CATCHUP_STEP_FAIL;
    }

    /* Advance Sapling tree + wallet witnesses */
    if (!catchup_tree_step(ps->ndb, ps->chain, &blk, &ps->sapling_tree, h, ps->w,
                           &ps->witness_defer)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: witness/tree advance failed at height %d", h);
        block_free(&blk);
        return CATCHUP_STEP_FAIL;
    }

    block_free(&blk);
    ps->indexed++;
    ps->last_indexed_height = h;
    ps->last_indexed_tip = pindex;
    sync_job_catchup_progress(h);
    return CATCHUP_STEP_GO;
}

/* After an indexed block: test injection, then commit the batch if due. */
static enum catchup_step catchup_walk_post(struct catchup_pass *ps,
                                           const struct block_index *pindex,
                                           int h)
{
#ifdef ZCL_TESTING
    /* Armed by node_db_catchup_lock_guard_test_force_snapshot_failures:
     * fail this block exactly as a SQLITE_BUSY_SNAPSHOT write failure
     * would, so the rollback + bounded whole-walk restart plumbing is
     * exercised deterministically. */
    if (node_db_catchup_lock_guard_test_consume_snapshot_failure()) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup",
                    "catchup: TEST-INJECTED SQLITE_BUSY_SNAPSHOT write "
                    "failure at height %d", h);
        ps->cb.busy_snapshot = true;
        return CATCHUP_STEP_FAIL;
    }
#endif

    if (!node_db_catchup_batch_due(ps->indexed, ps->batch_size, ps->cb.t_start))
        return CATCHUP_STEP_NEXT;
    if (!catchup_witness_defer_flush(ps->ndb, &ps->sapling_tree,
                                     &ps->witness_defer))
        return CATCHUP_STEP_FAIL;
    if (!catchup_set_batch_tip(ps->ndb, pindex, h, &ps->cb.busy_snapshot))
        return CATCHUP_STEP_FAIL;
    if (!node_db_commit(ps->ndb)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: batch COMMIT failed at height %d", h);
        catchup_note_busy_snapshot(ps->ndb, &ps->cb.busy_snapshot);
        node_db_rollback(ps->ndb);
        ps->cb.tx_open = false;
        return CATCHUP_STEP_FAIL;
    }
    node_db_catchup_lock_guard_note_batch_commit();
    ps->cb.tx_open = false;
    ps->cb.last_committed_height = h;
    catchup_witness_defer_note_commit(ps->ndb, h);
    catchup_batch_committed(ps->ndb, ps->cb.bulk_mode, &ps->sapling_tree,
                            pindex, h, ps->indexed, ps->total,
                            ps->wallet_hits, ps->t_start);
    ps->cb.indexed_at_start = ps->indexed;
    node_db_catchup_lock_guard_yield_to_writers(catchup_db_service(ps->ndb),
                                                !ps->cb.bulk_mode);
    /* The batch just committed is durable no matter what happens
     * next, so a busy reopen is worth waiting out rather than
     * aborting the pass (which stops catchup, withholds the boot
     * watchdog ping, and gets the node killed). */
    if (!catchup_reopen_batch_txn(ps->ndb, h, &ps->cb.busy_snapshot)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: failed to reopen transaction after batch commit");
        return CATCHUP_STEP_FAIL;
    }
    ps->cb.t_start = node_db_catchup_lock_guard_now_ms();
    ps->cb.tx_open = true;
    return CATCHUP_STEP_NEXT;
}

/* After the walk: unmap, snapshot the busy state, roll back a failure. */
static void catchup_close_abort(struct catchup_pass *ps)
{
    node_db_catchup_parallel_free(&ps->parallel);
    node_db_catchup_block_mapping_close(&ps->cached_mapping);

    catchup_capture_busy_snapshot(ps->ndb, ps->failed, &ps->cb);

    if (ps->failed) {
        if (ps->cb.tx_open && !node_db_rollback(ps->ndb))
            LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: rollback failed after failure");
        ps->cb.tx_open = false;
    }
}

/* Final commit, part one: the tip row (or the sparse proven-prefix cursor). */
static void catchup_final_tip(struct catchup_pass *ps)
{
    if (!ps->cb.tx_open || ps->failed ||
        (ps->interrupted && ps->indexed == 0))
        return;
    if (catchup_tip_hashed(ps->last_indexed_tip)) {
        if (!node_db_sync_set_tip(ps->ndb,
                                  ps->last_indexed_tip->phashBlock->data,
                                  ps->last_indexed_height)) {
            LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: failed to set tip before final commit");
            ps->failed = true;
        }
        return;
    }
    /* Body-less genesis only: a HAVE_DATA genesis that failed to index fails. */
    const struct block_index *g0 = active_chain_at(ps->chain, 0);
    if (ps->chain_tip == 0 && ps->indexed == 0 && g0 &&
        !(g0->nStatus & BLOCK_HAVE_DATA))
        return;
    int start = ps->start;
    int chain_tip = ps->chain_tip;
    int first_missing_index_h = ps->holes.first_missing_index_h;
    int sparse_target = catchup_advance_sparse_tip(
        ps->ndb, ps->chain, &ps->holes, ps->indexed, ps->total, ps->start,
        ps->chain_tip, ps->proven_authority, ps->proven_applied);
    if (sparse_target < 0) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: final commit missing tip hash");
        ps->failed = true;
        return;
    }
    ps->last_indexed_height = sparse_target;
    ps->cb.last_committed_height = sparse_target;
    LOG_INFO_IN("node_db_catchup_service_run", "catchup",
                "catchup: sparse proven prefix %d..%d has no block "
                "bodies; advanced SQLite projection cursor to h=%d "
                "without writing block rows (first missing active "
                "slot=%d)",
                start, chain_tip, sparse_target,
                first_missing_index_h);
    event_emitf(EV_RECOVERY_ACTION, 0,
                "action=sparse_projection_tip_advance "
                "start=%d height=%d holes=%d first_missing_index=%d",
                ps->start, sparse_target, ps->holes.lean,
                first_missing_index_h);
}

/* Final commit, part two: the COMMIT itself and its failure handling. */
static void catchup_final_commit(struct catchup_pass *ps)
{
    if (!ps->cb.tx_open || ps->failed)
        return;
    if (!catchup_witness_defer_flush(ps->ndb, &ps->sapling_tree,
                                     &ps->witness_defer)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup",
                    "catchup: witness/tree flush failed before final commit");
        if (!node_db_rollback(ps->ndb))
            LOG_WARN_IN("node_db_catchup_service_run", "catchup",
                        "catchup: rollback failed after final flush");
        ps->cb.tx_open = false;
        ps->failed = true;
        ps->last_indexed_height = ps->cb.last_committed_height;
        return;
    }
    if (node_db_commit(ps->ndb)) {
        catchup_witness_defer_note_commit(ps->ndb, ps->last_indexed_height);
        catchup_final_commit_done(&ps->cb, ps->last_indexed_height,
                                  ps->last_indexed_tip, &ps->sapling_tree);
        return;
    }
    LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: final COMMIT failed");
    catchup_note_busy_snapshot(ps->ndb, &ps->cb.busy_snapshot);
    if (!node_db_rollback(ps->ndb))
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: final ROLLBACK failed");
    ps->cb.tx_open = false;
    ps->failed = true;
    ps->last_indexed_height = ps->cb.last_committed_height;
}

/* Roll back what a failure left open, then restore pragmas and indexes. */
static void catchup_close_restore(struct catchup_pass *ps)
{
    if (ps->failed) {
        if (ps->cb.tx_open && !node_db_rollback(ps->ndb))
            LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: final rollback path failed");
        ps->interrupted = false;
    }

    /* Restore safe pragmas and rebuild indexes */
    if (!sync_db_turbo_scope_end(&ps->turbo_mode)) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup", "catchup: failed to restore normal mode");
        ps->restore_ok = false;
        node_db_catchup_owed_defer(&ps->turbo_mode);
    }
}

static void catchup_log_holes(const struct catchup_holes *hl)
{
    if (hl->lean <= 0)
        return;
    int lean_holes = hl->lean;
    int first_hole_h = hl->first_h;
    int missing_file_holes = hl->missing_file;
    int first_missing_file_h = hl->first_missing_file_h;
    int first_missing_file_num = hl->first_missing_file_num;
    int suspicious_lean_holes = hl->suspicious;
    if (hl->suspicious > 0) {
        LOG_WARN_IN("node_db_catchup_service_run", "catchup",
                    "catchup: %d lean-index hole(s) recorded (first h=%d, "
                    "missing_file_holes=%d first_file=blk%05d.dat@h=%d, "
                    "suspicious=%d) \u2014 unreadable/garbage frames skipped, "
                    "not aborted; those heights stay unindexed until their "
                    "bodies are refetched",
                    lean_holes, first_hole_h, missing_file_holes,
                    first_missing_file_num, first_missing_file_h,
                    suspicious_lean_holes);
    } else {
        LOG_INFO_IN("node_db_catchup_service_run", "catchup",
                    "catchup: %d lean-index hole(s) recorded (first h=%d, "
                    "missing_file_holes=%d first_file=blk%05d.dat@h=%d) \u2014 "
                    "expected sparse/snapshot block bodies skipped",
                    lean_holes, first_hole_h, missing_file_holes,
                    first_missing_file_num, first_missing_file_h);
    }
    event_emitf(EV_RECOVERY_ACTION, 0,
                "action=lean_catchup_holes count=%d first_h=%d",
                lean_holes, first_hole_h);
}

static void catchup_report_summary(const struct catchup_pass *ps)
{
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - ps->t_start;
    catchup_print_summary(ps->interrupted, ps->indexed, elapsed,
                          ps->cb.last_committed_height);
}

/* Returns 1 when the pass is not suppressed and the db tip is behind the
 * chain tip. Both tip outputs are written on every path. */
static int catchup_tips_need_work(struct node_db *ndb,
                                  const struct active_chain *chain,
                                  const struct wallet *w, const char *datadir,
                                  int *db_tip, int *chain_tip)
{
    *db_tip = 0;
    *chain_tip = 0;
    if (catchup_pass_suppressed())
        return 0;
    /* An unreadable tip is not an absent one: read as -1 it would walk the
     * whole chain from genesis in bulk mode, which drops every secondary
     * index. The reader has logged it; this pass does nothing and the
     * background trigger retries. */
    if (!node_db_sync_get_tip_height_checked(ndb, db_tip))
        return 0;  // raw-return-ok:logged by the checked tip reader
    /* A reorg replaces blocks the projection already indexed; heal the cursor
     * before the "caught up" early-out below can hide the stale rows. */
    int heal = node_db_catchup_fork_rewind_at(ndb, chain, *db_tip, datadir);
    if (heal < 0 || (heal && !node_db_sync_get_tip_height_checked(ndb, db_tip)))
        return 0;  // raw-return-ok:deferred (never walk on a loser) or logged
    *chain_tip = active_chain_height(chain);
    if (*db_tip >= *chain_tip)
        return 0;
    return catchup_walk_start(*db_tip, *chain_tip, w) >= 0;
}

/* Walk the pass from its start height through its chain tip, and end the
 * walk on a stop or fail step. */
static void catchup_walk_heights(struct catchup_pass *ps)
{
    for (int h = ps->start; h <= ps->chain_tip; h++) {
        const struct block_index *pindex = NULL;
        enum catchup_step st = catchup_walk_locate(ps, h, &pindex);
        if (st == CATCHUP_STEP_GO)
            st = catchup_walk_block(ps, pindex, h);
        if (st == CATCHUP_STEP_NEXT && ps->receipt_valid &&
            !db_integrity_receipt_delete_above(ps->ndb, h - 1))
            st = CATCHUP_STEP_FAIL;
        if (st == CATCHUP_STEP_NEXT)
            ps->receipt_valid = false;
        if (st == CATCHUP_STEP_GO)
            st = catchup_walk_post(ps, pindex, h);
        if (st >= CATCHUP_STEP_STOP) {
            ps->interrupted = st == CATCHUP_STEP_STOP;
            ps->failed = st == CATCHUP_STEP_FAIL;
            break;
        }
    }
}

int node_db_catchup_service_run_origin(struct node_db *ndb, bool background,
                                       bool *deferred, const struct active_chain *chain,
                                       struct wallet *w, const char *datadir)
{
    /* Unreadable blocks are LOUD HOLES, not abort triggers: on a
     * cold-import datadir the imported index carries the source node's
     * nFile/nDataPos layout, so low-height entries can claim
     * BLOCK_HAVE_DATA yet deserialize as garbage from OUR files. The old
     * abort-on-first-bad-frame turned one such frame into an infinite
     * restart loop that never reached the readable rows the tip needs
     * (garbage reads at low height, catchup aborting forever, tip pinned).
     * Consumers already handle missing lean rows (height_not_found). */
    if (deferred) *deferred = false;
    struct catchup_pass ps = {
        .background = background,
        .cb = {.last_committed_height = -1},
        .restore_ok = true,
        .cached_file = -1,
        .holes = {
            .first_h = -1,
            .first_missing_index_h = -1,
            .first_missing_file_h = -1,
            .first_missing_file_num = -1,
            .skip_file = -1,
        },
    };

    if (catchup_args_invalid(ndb, chain))
        LOG_ERR("sync", "catchup: invalid args (ndb=%p, chain=%p)", (void *)ndb, (void *)chain);
    int gate = node_db_catchup_entry_gate(ndb, background, deferred);
    if (gate <= 0) return gate;

    int db_tip = 0;
    int chain_tip = 0;
    if (!catchup_tips_need_work(ndb, chain, w, datadir, &db_tip, &chain_tip))
        return 0;
    if (!datadir)
        LOG_ERR("sync", "catchup: datadir is NULL (db_tip=%d, chain_tip=%d)",
                db_tip, chain_tip);

    catchup_pass_init(&ps, ndb, chain, w, datadir, db_tip, chain_tip);
    enum catchup_open opened = catchup_open_pass(&ps);
    if (opened == CATCHUP_OPEN_YIELD) {
        node_db_catchup_parallel_free(&ps.parallel);
        return 0;
    }
    if (opened == CATCHUP_OPEN_FAILED) {
        node_db_catchup_parallel_free(&ps.parallel);
        return -1; // raw-return-ok:logged-above
    }

    catchup_walk_heights(&ps);

    catchup_close_abort(&ps);
    catchup_final_tip(&ps);
    catchup_final_commit(&ps);
    catchup_close_restore(&ps);

    /* BUSY_SNAPSHOT restart seatbelt (node_db_catchup_lock_guard.c): the
     * rollback above unwound the poisoned transaction; the only cure for
     * SQLITE_BUSY_SNAPSHOT is a fresh transaction, and the only safe
     * granularity is the WHOLE walk -- the in-memory Sapling tree/witness
     * state is ahead of the rolled-back rows. Catchup is an idempotent
     * projection re-run (tip/receipt/tree all re-derive from persisted
     * state), so a bounded recursion is exact. With BEGIN IMMEDIATE this
     * pass's own writes can no longer produce the class; this covers any
     * residual/regressed deferred writer. */
    if (node_db_catchup_lock_guard_restart_needed(ps.failed, ps.cb.busy_snapshot)) {
        catchup_active_finish();
        int r = node_db_catchup_service_run_origin(
            ndb, background, deferred, chain, w, datadir);
        node_db_catchup_lock_guard_restart_done();
        return r;
    }

    bool failed = ps.failed;
    bool restore_ok = ps.restore_ok;
    int indexed = ps.indexed;

    /* One logical pass = one outcome (the restart path above returns
     * before this, so a restarted attempt never double-counts). Account
     * before LOG_ERR returns from a failed pass. */
    node_db_catchup_lock_guard_note_outcome(failed || !restore_ok);

    /* LOG_ERR (base/log_macros.h) logs AND `return -1;`s -- this branch
     * never falls through to the unconditional catchup_active_finish()
     * at the bottom of this function, so the finish just above already
     * pairs the one begin from the top of this pass exactly once. A
     * plain read of this block (mistaking LOG_ERR for a non-returning
     * log call, like its LOG_WARN/LOG_ERROR neighbors) makes the pairing
     * look broken; it is not. Do not add a second finish on this path,
     * and do not remove this one -- either change puts
     * g_catchup_active_depth off by one on every failed-closed pass. */
    if (failed || !restore_ok) {
        catchup_active_finish();
        LOG_ERR("sync", "catchup: aborting (failed=%d, restore_ok=%d, indexed=%d)",
                failed, restore_ok, indexed);
    }

    catchup_report_summary(&ps);
    catchup_log_holes(&ps.holes);

    /* Checkpoint WAL after bulk catchup to reclaim disk space */
    if (indexed > 10000)
        node_db_wal_checkpoint(ndb);

    if (deferred) *deferred = ps.thermal_deferred;
    catchup_active_finish();
    return indexed;
}

int node_db_catchup_service_run(struct node_db *ndb,
                                const struct active_chain *chain,
                                struct wallet *w, const char *datadir)
{
    return node_db_catchup_service_run_origin(ndb, false, NULL, chain, w, datadir);
}
