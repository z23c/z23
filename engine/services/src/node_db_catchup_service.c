/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* Bulk node database catch-up: block indexing, hole bookkeeping, and the
 * batch commit/reopen path. The pass driver is node_db_catchup_service_pass.c.
 * Decryption and lock-contention recovery live in their dedicated services. */

// one-result-type-ok:recovery-primitive-int — the catchup job consumes the
// indexed block count or -1 on setup failure; failures are logged before return.

#include "platform/time_compat.h"
#include "controllers/sync_controller.h"
#include "services/node_db_catchup_service.h"
#include "jobs/node_pace.h"
#include "services/node_db_catchup_lock_guard.h"
#include "config/db_service.h"
#include "services/db_maintenance.h"
#include "node_db_catchup_internal.h"
#include "node_db_catchup_service_pass.h"
#include "util/boot_progress.h"
#include "models/db_txn.h"
#include "models/wallet_key.h"
#include "models/wallet_tx.h"
#include "models/explorer_index.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "chain/chain.h"
#include "wallet/wallet.h"
#include "wallet/keystore.h"
#include "wallet/sapling_keys.h"
#include "keys/key.h"
#include "core/hash.h"
#include "core/serialize.h"
#include "core/utiltime.h"
#include "script/standard.h"
#include "storage/disk_block_io.h"
#include "storage/dbwrapper.h"
#include "storage/coins_db.h"
#include "coins/undo.h"
#include "validation/chainstate.h"
#include "validation/connect_block.h"
#include "validation/txmempool.h"
#include "validation/process_block.h"
#include "sapling/incremental_merkle_tree.h"
#include "sapling/sapling.h"
#include "sapling/note_encryption.h"
#include "support/cleanse.h"
#include "event/event.h"
#include "config/runtime.h"
#include "jobs/refold_progress.h"
#include "services/invariant_sentinel.h"
#include "storage/progress_store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "services/node_db_catchup_owed.h"
#include <stdatomic.h>
#include <pthread.h>
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"
#include <errno.h>

#define SYNC_PROJECTION_TIP_HASH_KEY   "sync_projection_tip_hash"
#define SYNC_PROJECTION_TIP_HEIGHT_KEY "sync_projection_tip_height"

/* ── Sync-controller helpers reached by forward declaration ──
 * These are defined in the sync_controller_*.c siblings and declared in
 * the controller-private sync_controller_internal.h (which is not on the
 * services include path). The catchup body calls them but does not own
 * them; their declarations are mirrored here verbatim so the contract is
 * a single source of truth. */
/* struct sync_db_turbo_scope and its begin/end live in
 * services/node_db_catchup_owed.h. */

void sync_job_catchup_begin(int start_height, int target_height);
void sync_job_catchup_finish(void);

bool node_db_sync_wallet_tx_checked(struct node_db *ndb,
                                    const struct transaction *tx,
                                    const struct wallet *w,
                                    int block_height,
                                    bool *is_ours_out,
                                    bool *success_out);

bool sync_advance_witnesses_core(struct node_db *ndb, const struct block *blk,
                                 struct incremental_merkle_tree *tree,
                                 int height, struct wallet *wallet,
                                 bool persist_tree);

void node_db_sync_scan_ironwood_block(struct node_db *ndb, const struct block *blk,
                                      int height, struct wallet *wallet);

/* ── "A catchup walk is running" ──────────────────────────────────────
 *
 * db_maintenance asks this before taking the node.db write lock for its
 * periodic wal/analyze/vacuum op, because that op is what pushes this
 * walk's post-commit BEGIN IMMEDIATE past its 10 s busy timeout. A depth
 * counter rather than a flag so the bounded whole-walk restart (which
 * re-enters node_db_catchup_service_run) nests cleanly. Incremented and
 * decremented in lockstep with the sync-controller's own catchup job
 * status, through the two wrappers below — every begin has exactly one
 * finish on every return path. */
static _Atomic int g_catchup_active_depth = 0;

bool node_db_catchup_service_active(void)
{
    return atomic_load(&g_catchup_active_depth) > 0;
}

void catchup_active_begin(int start_height, int target_height)
{
    atomic_fetch_add(&g_catchup_active_depth, 1);
    sync_job_catchup_begin(start_height, target_height);
}

void catchup_active_finish(void)
{
    atomic_fetch_sub(&g_catchup_active_depth, 1);
    sync_job_catchup_finish();
}

/* The serialized writer whose worker thread runs this walk, or NULL when the
 * walk runs on a plain thread. */
struct db_service *catchup_db_service(const struct node_db *ndb)
{
    struct db_service *svc = app_runtime_db_service();
    return svc && db_service_is_started(svc) &&
           db_service_node_db(svc) == ndb ? svc : NULL;
}

#ifdef ZCL_TESTING
/* Reopen-retry fixtures — see node_db_catchup_service.h. */
static _Atomic int  g_test_reopen_busy_armed = 0;
static _Atomic int  g_test_reopen_attempts = 0;
static _Atomic bool g_test_reopen_no_backoff = false;

void node_db_catchup_test_force_reopen_busy(int n)
{
    atomic_store(&g_test_reopen_busy_armed, n > 0 ? n : 0);
    atomic_store(&g_test_reopen_no_backoff, n > 0);
}

int node_db_catchup_test_reopen_attempts(void)
{
    return atomic_load(&g_test_reopen_attempts);
}

void node_db_catchup_test_set_active(bool active)
{
    atomic_store(&g_catchup_active_depth, active ? 1 : 0);
}

int node_db_catchup_test_active_depth(void)
{
    return atomic_load(&g_catchup_active_depth);
}

void node_db_catchup_test_reset_reopen(void)
{
    atomic_store(&g_test_reopen_busy_armed, 0);
    atomic_store(&g_test_reopen_attempts, 0);
    atomic_store(&g_test_reopen_no_backoff, false);
    atomic_store(&g_catchup_active_depth, 0);
}
#endif

/* One BEGIN IMMEDIATE attempt on the post-commit reopen path. Under
 * ZCL_TESTING an armed injection fails the attempt exactly as a plain
 * SQLITE_BUSY would, without touching the handle — so the retry plumbing
 * runs for real against a database that is not actually locked. */
static bool catchup_reopen_attempt(struct node_db *ndb)
{
#ifdef ZCL_TESTING
    atomic_fetch_add(&g_test_reopen_attempts, 1);
    int armed = atomic_load(&g_test_reopen_busy_armed);
    while (armed > 0) {
        if (atomic_compare_exchange_weak(&g_test_reopen_busy_armed,
                                         &armed, armed - 1))
            return false;
    }
#endif
    return node_db_begin_immediate(ndb);
}

/* Backoff before retry number `attempt` (1-based): BASE doubled per prior
 * retry, capped at MAX. */
static int catchup_reopen_backoff_ms(int attempt)
{
#ifdef ZCL_TESTING
    if (atomic_load(&g_test_reopen_no_backoff))
        return 0;
#endif
    int ms = NODE_DB_CATCHUP_REOPEN_BACKOFF_BASE_MS;
    for (int i = 1; i < attempt && ms < NODE_DB_CATCHUP_REOPEN_BACKOFF_MAX_MS;
         i++)
        ms *= 2;
    return ms > NODE_DB_CATCHUP_REOPEN_BACKOFF_MAX_MS
        ? NODE_DB_CATCHUP_REOPEN_BACKOFF_MAX_MS : ms;
}

/* Reopen the batch transaction after a clean COMMIT, surviving a transient
 * SQLITE_BUSY (see the policy comment in node_db_catchup_service.h).
 * Returns true with a write transaction open. On false the caller keeps
 * the unchanged fail-closed abort; *busy_snapshot_out is set when the
 * failure carried the one class no wait can cure, so the whole-walk
 * restart guard answers it instead of this loop. */
bool catchup_reopen_batch_txn(struct node_db *ndb, int h,
                                     bool *busy_snapshot_out)
{
    for (int attempt = 1; attempt <= NODE_DB_CATCHUP_REOPEN_MAX_ATTEMPTS;
         attempt++) {
        if (catchup_reopen_attempt(ndb))
            return true;
        if (node_db_catchup_lock_guard_busy_snapshot(ndb)) {
            *busy_snapshot_out = true;
            return false;
        }
        if (attempt > NODE_DB_CATCHUP_REOPEN_MAX_RETRIES)
            break;
        LOG_WARN("catchup",
                 "catchup: reopen busy, retry %d/%d (height %d)",
                 attempt, NODE_DB_CATCHUP_REOPEN_MAX_RETRIES, h);
        platform_sleep_ms(catchup_reopen_backoff_ms(attempt));
    }
    return false;
}

static bool sync_explorer_projection(
    struct node_db *ndb, const struct block *blk,
    const struct block_index *pindex, const uint8_t prev_receipt[32],
    uint8_t out_receipt[32], bool *receipt_stored)
{
    *receipt_stored = false;
    if (!node_db_catchup_explorer_index_enabled())
        return true;
    if (!explorer_index_block_checked(ndb, blk, pindex, prev_receipt, out_receipt,
                                      NULL, NULL, receipt_stored)) {
        LOG_ERROR_IN("sync_block_lean", "catchup",
                     "sync_block_lean: explorer projection failed at height %d",
                     pindex->nHeight);
        return false;
    }
    if (!node_db_catchup_receipt_store_ok(ndb, prev_receipt != NULL,
                                         *receipt_stored, pindex->nHeight)) {
        LOG_ERROR_IN("sync_block_lean", "catchup",
                     "sync_block_lean: receipt invalidation failed at height %d",
                     pindex->nHeight);
        return false;
    }
    return true;
}

/* Lean index: block header + txid index + optional explorer projections.
 *
 * Per-block write order: stamp the txid index rows (transactions table),
 * run the enabled per-block explorer hook (explorer_index_block, which
 * writes tx_outputs/inputs/op_returns/sapling/joinsplits/sprout_nullifiers
 * + the chained view_integrity receipt), compute the per-block shielded
 * values using the consensus helper, THEN db_block_save_canonical.
 * prev_receipt carries the previous height's receipt
 * forward across the ascending catchup walk (NULL/zeros at genesis);
 * out_receipt receives this height's receipt for the next iteration.
 *
 * A receipt failure is a degraded explorer row, not a block failure. */
bool sync_block_lean(struct node_db *ndb,
                            const struct block *blk,
                            const struct block_index *pindex,
                            const uint8_t prev_receipt[32],
                            uint8_t out_receipt[32], bool *receipt_stored)
{
    if (!ndb || !ndb->open || !blk || !pindex || !pindex->phashBlock || !receipt_stored)
        LOG_FAIL("sync", "sync_block_lean: invalid args (ndb=%p, blk=%p, pindex=%p, hash=%p)",
                 (void *)ndb, (void *)blk, (void *)pindex,
                 (const void *)(pindex ? pindex->phashBlock : NULL));

    struct db_block db_blk;
    memset(&db_blk, 0, sizeof(db_blk));
    memcpy(db_blk.hash, pindex->phashBlock->data, 32);
    db_blk.height = pindex->nHeight;
    /* Get prev_hash from block header (always available) rather than
     * pprev pointer (may be NULL if block_index has gaps) */
    memcpy(db_blk.prev_hash, blk->header.hashPrevBlock.data, 32);
    db_blk.version = blk->header.nVersion;
    memcpy(db_blk.merkle_root,
           blk->header.hashMerkleRoot.data, 32);
    db_blk.time = blk->header.nTime;
    db_blk.bits = blk->header.nBits;
    memcpy(db_blk.nonce, blk->header.nNonce.data, 32);
    db_blk.solution = (uint8_t *)blk->header.nSolution;
    db_blk.solution_len = blk->header.nSolutionSize;
    memcpy(db_blk.chain_work, pindex->nChainWork.pn, 32);
    db_blk.status = pindex->nStatus;
    if ((db_blk.status & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS)
        db_blk.status = (db_blk.status & ~BLOCK_VALID_MASK) |
                        BLOCK_VALID_TRANSACTIONS;
    db_blk.status |= BLOCK_HAVE_DATA;
    db_blk.file_num = pindex->nFile;
    db_blk.data_pos = (int)pindex->nDataPos;
    db_blk.num_tx = (int)blk->num_vtx;

    for (size_t i = 0; i < blk->num_vtx; i++) {
        const struct transaction *tx = &blk->vtx[i];

        struct db_tx_index db_tx;
        memset(&db_tx, 0, sizeof(db_tx));
        memcpy(db_tx.txid, tx->hash.data, 32);
        memcpy(db_tx.block_hash, pindex->phashBlock->data, 32);
        db_tx.block_height = pindex->nHeight;
        db_tx.tx_index = (int)i;
        db_tx.file_num = pindex->nFile;
        db_tx.file_pos = (int)pindex->nDataPos;
        db_tx.is_coinbase = (i == 0);
        if (!db_tx_save(ndb, &db_tx))
            LOG_FAIL("sync", "sync_block_lean: db_tx_save failed at height %d tx %zu",
                     pindex->nHeight, i);
    }

    /* Explorer receipt values retain their existing sign convention. */
    if (!sync_explorer_projection(ndb, blk, pindex, prev_receipt, out_receipt,
                                  receipt_stored))
        return false; // raw-return-ok:the helper logs the failed projection step
    connect_block_shielded_values(blk, &db_blk.sprout_value,
                                  &db_blk.sapling_value, NULL);

    if (!db_block_save_canonical(ndb, &db_blk))
        LOG_FAIL("sync", "sync_block_lean: db_block_save_canonical failed at height %d",
                 pindex->nHeight);

    return true;
}

static bool catchup_set_sparse_projection_tip(struct node_db *ndb,
                                              const uint8_t hash[32],
                                              int height)
{
    if (!ndb || !ndb->open || !hash)
        LOG_FAIL("catchup",
                 "sparse projection tip: invalid args (ndb=%p, hash=%p)",
                 (void *)ndb, (const void *)hash);
    if (!invariant_sentinel_check_pair(ndb, hash, height,
                                       "sparse_projection_tip"))
        return false;
    return node_db_state_set(ndb, SYNC_PROJECTION_TIP_HASH_KEY, hash, 32) &&
           node_db_state_set_int(ndb, SYNC_PROJECTION_TIP_HEIGHT_KEY,
                                 (int64_t)height);
}

/* Try-decrypt Sapling outputs into SQLite moved to
 * node_db_catchup_decrypt.c (E1 file-size ratchet); the walk calls
 * node_db_catchup_try_sapling_decrypt via node_db_catchup_internal.h. */

void catchup_hole_note(struct catchup_holes *hl, int h)
{
    if (++hl->lean == 1)
        hl->first_h = h;
}

/* Returns true while the caller should still log this hole class. */
bool catchup_hole_missing_index(struct catchup_holes *hl, int h)
{
    catchup_hole_note(hl, h);
    hl->missing_index++;
    if (hl->first_missing_index_h < 0)
        hl->first_missing_index_h = h;
    return hl->missing_index <= 3;
}

bool catchup_hole_missing_data(struct catchup_holes *hl, int h)
{
    catchup_hole_note(hl, h);
    hl->missing_data++;
    return hl->missing_data <= 3;
}

bool catchup_hole_suspicious(struct catchup_holes *hl, int h)
{
    catchup_hole_note(hl, h);
    hl->suspicious++;
    return hl->lean <= 3;
}

/* Returns true when the caller should log the mapping failure. */
bool catchup_hole_map_failed(struct catchup_holes *hl, int h,
                                    int nfile, int code)
{
    bool warn = false;
    hl->missing_file++;
    if (hl->first_missing_file_h < 0) {
        hl->first_missing_file_h = h;
        hl->first_missing_file_num = nfile;
    }
    if (code != ENOENT && code != ENOTDIR) {
        hl->suspicious++;
        warn = hl->suspicious <= 3;
    }
    hl->skip_file = nfile;
    catchup_hole_note(hl, h);
    return warn;
}

/* Swap the read-only mapping cache to `nfile`. */
static struct zcl_result catchup_map_file(
    struct node_db_catchup_block_mapping *cache, int *cached_file,
    const char *datadir, int nfile)
{
    node_db_catchup_block_mapping_close(cache);
    struct zcl_result mapped =
        node_db_catchup_block_mapping_open_quiet(cache, datadir, nfile);
    *cached_file = mapped.ok ? nfile : -1;
    return mapped;
}

enum catchup_frame_check catchup_frame_check(
    const struct block *blk, const struct block_index *pindex)
{
    if (!pindex->phashBlock)
        return CATCHUP_FRAME_NO_INDEX_HASH;
    struct uint256 got;
    block_get_hash(blk, &got);
    return uint256_eq(&got, pindex->phashBlock)
        ? CATCHUP_FRAME_BOUND : CATCHUP_FRAME_HASH_MISMATCH;
}

/* Wallet scan of one block. On a failure *tx_i / *spend_i name the
 * offending transaction / spend for the caller's log line. The caller
 * owns `parallel` for the whole pass so the trial pool is not created
 * and joined on every shielded block. */
enum catchup_wallet_scan catchup_scan_wallet_block_with_pool(
    struct node_db *ndb, struct block *blk, struct wallet *w, int h,
    int *wallet_hits, size_t *tx_i, size_t *spend_i,
    struct catchup_parallel_state *parallel)
{
    if (!w)
        return CATCHUP_WALLET_OK;
    for (size_t i = 0; i < blk->num_vtx; i++) {
        *tx_i = i;
        bool tx_is_ours = false;
        bool tx_ok = false;
        if (!node_db_sync_wallet_tx_checked(ndb, &blk->vtx[i], w, h,
                                           &tx_is_ours, &tx_ok) || !tx_ok)
            return CATCHUP_WALLET_TX_FAILED;
        if (tx_is_ours)
            (*wallet_hits)++;
        if (!node_db_catchup_try_sapling_decrypt(ndb, &blk->vtx[i], w, h,
                                                parallel))
            return CATCHUP_WALLET_DECRYPT_FAILED;
        for (size_t si = 0; si < blk->vtx[i].num_shielded_spend; si++) {
            struct transaction *mtx = (struct transaction *)&blk->vtx[i];
            transaction_compute_hash(mtx);
            /* Only ERROR is fatal; NOT_FOUND (not our note) is benign. */
            if (node_db_sync_sapling_spend(ndb,
                    blk->vtx[i].v_shielded_spend[si].nullifier.data,
                    mtx->hash.data) == DB_MARK_SPENT_ERROR) {
                *spend_i = si;
                return CATCHUP_WALLET_SPEND_FAILED;
            }
        }
    }
    node_db_sync_scan_ironwood_block(ndb, blk, h, w);
    return CATCHUP_WALLET_OK;
}

enum catchup_wallet_scan catchup_scan_wallet_block(
    struct node_db *ndb, struct block *blk, struct wallet *w, int h,
    int *wallet_hits, size_t *tx_i, size_t *spend_i)
{
    struct catchup_parallel_state parallel = {0};
    enum catchup_wallet_scan result = catchup_scan_wallet_block_with_pool(
        ndb, blk, w, h, wallet_hits, tx_i, spend_i, &parallel);
    node_db_catchup_parallel_free(&parallel);
    return result;
}

int catchup_count_wallet_keys(const struct wallet *w)
{
    int wallet_keys = 0;
    if (w) {
        for (size_t i = 0; i < w->keystore.num_keys; i++)
            if (w->keystore.keys[i].used) wallet_keys++;
    }
    return wallet_keys;
}

static unsigned catchup_block_shielded_mask(const struct block *blk)
{
    unsigned mask = 0;
    for (size_t i = 0; i < blk->num_vtx && mask != 3u; i++) {
        if (blk->vtx[i].num_shielded_output > 0)
            mask |= 1u;
        if (blk->vtx[i].num_shielded_spend > 0)
            mask |= 2u;
    }
    return mask;
}

/* Flush a deferred witness-height run before this block's wallet scan
 * marks a note spent or its outputs rewrite witness blobs. */
bool catchup_witness_defer_before_block(struct node_db *ndb,
                                        const struct block *blk,
                                        struct catchup_witness_defer *defer)
{
    if (catchup_block_shielded_mask(blk) == 0)
        return true;
    return catchup_witness_defer_flush_height(ndb, defer);
}

/* Append block h to the in-memory tree only when the tree covers h-1.
 * persist_tree stays false: the batch writes the tree pair once, before
 * commit. Live tip blocks still use advance_wallet_witnesses(). */
bool catchup_tree_step(struct node_db *ndb, const struct active_chain *chain,
                              const struct block *blk,
                              struct catchup_sapling_tree *ct, int h,
                              struct wallet *w,
                              struct catchup_witness_defer *defer)
{
    bool may = catchup_sapling_tree_prepare(ct, chain, h);
    catchup_sapling_tree_persist_dirty(ndb, ct);
    if (!may) {
        catchup_sapling_tree_note_skipped(ct, h);
        return true;
    }
    if ((catchup_block_shielded_mask(blk) & 1u) == 0) {
        if (!catchup_witness_defer_note_empty(ndb, defer, h))
            return false; // raw-return-ok:caller logs the failed height
    } else if (!sync_advance_witnesses_core(ndb, blk, &ct->tree, h, w, false)) {
        return false; // raw-return-ok:caller logs the failed height
    }
    catchup_sapling_tree_note_advanced(ct, h);
    defer->tree_pending = true;
    return true;
}

/* Force the completion checkpoint when the tree covers the committed cursor. */
static void catchup_final_checkpoint(const struct catchup_sapling_tree *ct,
                                     const struct block_index *tip, int h)
{
    if (tip && tip->phashBlock && ct->height == h)
        sapling_tree_flat_checkpoint_note(&ct->tree, h,
                                          tip->phashBlock->data, true);
}

void catchup_note_busy_snapshot(struct node_db *ndb, bool *busy_snapshot)
{
    if (node_db_catchup_lock_guard_busy_snapshot(ndb))
        *busy_snapshot = true;
}

/* Record the batch's last indexed block as the projection cursor. */
bool catchup_set_batch_tip(struct node_db *ndb,
                                  const struct block_index *pindex, int h,
                                  bool *busy_snapshot)
{
    if (!pindex->phashBlock) {
        LOG_WARN("catchup", "catchup: missing hash at batch commit %d", h);
        return false;
    }
    if (node_db_sync_set_tip(ndb, pindex->phashBlock->data, h))
        return true;
    LOG_WARN("catchup", "catchup: failed to set tip at batch commit %d", h);
    catchup_note_busy_snapshot(ndb, busy_snapshot);
    return false;
}

/* Close the open batch once it has been held for the time cap, on any height:
 * BEGIN IMMEDIATE holds the write lock even with nothing written, and a
 * stretch of holes (absent or unreadable bodies) loops without reaching the
 * post-index commit check, so without this the lock would be held across the
 * whole stretch. A batch that holds rows first records the last indexed block
 * as the cursor (every height up to it is processed; holes are recorded, not
 * skipped silently); an empty batch just cycles. Then commit, yield, reopen.
 * The cap is also reached early, after NODE_DB_CATCHUP_WAITER_MIN_HOLD_MS,
 * while a detached writer is waiting (node_db_catchup_lock_guard_batch_due).
 * Returns false when the walk must abort; tx_open then says whether the
 * caller still owns an open transaction to roll back. */
bool catchup_cycle_batch(struct node_db *ndb, int h, int indexed,
                                const struct block_index *tip, int tip_h,
                                struct catchup_batch *b,
                                struct catchup_sapling_tree *ct,
                                struct catchup_witness_defer *defer)
{
    int64_t now = node_db_catchup_lock_guard_now_ms();
    if (!node_db_catchup_lock_guard_batch_due(now - b->t_start))
        return true;
    bool rows = indexed != b->indexed_at_start;
    if (!catchup_witness_defer_flush(ndb, ct, defer)) {
        LOG_WARN("catchup", "catchup: witness/tree flush failed at timed batch height %d", h);
        return false;
    }
    if (rows && !catchup_set_batch_tip(ndb, tip, tip_h, &b->busy_snapshot))
        return false;
    if (!node_db_commit(ndb)) {
        LOG_WARN("catchup", "catchup: timed batch COMMIT failed at height %d", h);
        catchup_note_busy_snapshot(ndb, &b->busy_snapshot);
        node_db_rollback(ndb);
        b->tx_open = false;
        return false;
    }
    node_db_catchup_lock_guard_note_batch_commit();
    node_db_catchup_lock_guard_note_timed_commit(rows);
#ifdef ZCL_TESTING
    node_db_catchup_lock_guard_test_note_cycle(now);
#endif
    b->tx_open = false;
    b->indexed_at_start = indexed;
    if (rows)
        b->last_committed_height = tip_h;
    catchup_witness_defer_note_commit(ndb, rows ? tip_h : b->last_committed_height);
    node_db_catchup_lock_guard_yield_to_writers(catchup_db_service(ndb),
                                                !b->bulk_mode);
    if (!catchup_reopen_batch_txn(ndb, h, &b->busy_snapshot)) {
        LOG_WARN("catchup", "catchup: failed to reopen transaction after timed batch");
        return false;
    }
    b->t_start = node_db_catchup_lock_guard_now_ms();
#ifdef ZCL_TESTING
    node_db_catchup_lock_guard_test_note_reopen(
        node_db_catchup_lock_guard_now_ms());
#endif
    b->tx_open = true;
    return true;
}

/* Failure tail shared by the three pre-walk transaction aborts. */

void catchup_abort_pass(bool *restore_ok)
{
    *restore_ok = false;
    node_db_catchup_lock_guard_note_outcome(true);
    catchup_active_finish();
}

/* Post-commit work of one batch: bounded WAL checkpoint, flat-file Sapling
 * checkpoint, progress line. */
void catchup_batch_committed(struct node_db *ndb, bool bulk_mode,
                                    const struct catchup_sapling_tree *ct,
                                    const struct block_index *pindex, int h,
                                    int indexed, int total, int wallet_hits,
                                    int64_t t_start)
{
    /* Turbo WAL bound: the bulk wal_autocheckpoint folds frames
     * rarely and the bulk journal_size_limit only caps the file
     * after a checkpoint — neither truncates a runaway WAL
     * mid-run, which is how single runs reached tens of GB.
     * The transaction just committed, so no write transaction
     * is open and the size-triggered checkpoint below can
     * actually move frames. Best-effort: a false return never
     * aborts the catchup. */
    if (bulk_mode)
        node_db_turbo_maybe_checkpoint(
            ndb, DB_MAINT_DEFAULT_WAL_MAX_BYTES);
    /* Persist the Sapling note-commitment frontier to the flat-file
     * checkpoint (rate-limited to every
     * SAPLING_CHECKPOINT_BLOCK_INTERVAL blocks). {h, block hash,
     * root} are self-consistent here: the tree was just advanced to
     * h by appending this block's outputs. A clean restart resumes
     * replay from this height instead of re-folding from Sapling
     * activation. */
    if (pindex->phashBlock && ct->height == h)
        sapling_tree_flat_checkpoint_note(&ct->tree, h,
                                          pindex->phashBlock->data,
                                          false);
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - t_start;
    int rate = elapsed > 0 ? indexed / (int)elapsed : 0;
    printf("SQLite: %d/%d blocks (height %d, %d blk/s, %d wallet txs)\n",
           indexed, total, h, rate, wallet_hits);
    fflush(stdout);
}

/* Final-commit fallback for a walk that indexed nothing: advance the
 * projection cursor over a proven sparse prefix. Returns the new cursor
 * height, or -1 when no tip could be set. */
int catchup_advance_sparse_tip(
    struct node_db *ndb, const struct active_chain *chain,
    const struct catchup_holes *hl, int indexed, int total, int start,
    int chain_tip, bool proven_authority, int32_t proven_applied)
{
    int sparse_target = node_db_catchup_sparse_prefix_target(
        indexed, total, hl->lean, hl->first_h, start, chain_tip,
        hl->suspicious, hl->missing_index,
        hl->first_missing_index_h, proven_authority, proven_applied);
    const struct block_index *sparse_tip = sparse_target >= start
        ? active_chain_at(chain, sparse_target) : NULL;
    if (sparse_tip && sparse_tip->phashBlock &&
        catchup_set_sparse_projection_tip(ndb,
                                          sparse_tip->phashBlock->data,
                                          sparse_target))
        return sparse_target;
    return -1; // raw-return-ok:caller logs "final commit missing tip hash" and fails the walk
}

bool catchup_args_invalid(const struct node_db *ndb,
                                 const struct active_chain *chain)
{
    return !ndb || !ndb->open || !chain;
}

bool catchup_pass_suppressed(void)
{
    /* Abort-streak park (node_db_catchup_lock_guard.c): after 8 consecutive
     * failed passes the worker parks behind the named blocker
     * "node_db_catchup.abort_storm" and every pass is a no-op until an
     * operator clears it — a pass that always fails must not be re-run
     * forever (each pass burns the 10 s busy timeout). Single chokepoint: both
     * call sites funnel through here. */
    if (node_db_catchup_lock_guard_parked())
        return true;

    /* Skip the node.db catchup while a from-genesis refold runs.
     * The refold re-walks the frozen prefix and indexes ZERO readable blocks
     * during the window, so every ~5 s re-trigger (boot_background_workers.c)
     * would take the node.db writer lock, find no tip hash, log
     * "catchup: final commit missing tip hash", and roll back — pure log spam +
     * lock contention against the fold. Returning 0 ("no work this pass") here
     * short-circuits before turbo-mode setup / node_db_begin, the single
     * chokepoint both call sites (boot loop + sync_controller) funnel through.
     * Mirrors the proven utxo_mirror_sync_run_once guard. The first post-refold
     * pass resumes catchup normally once refold_in_progress() clears. */
    return refold_in_progress();
}

void catchup_pump_watchdog(int h)
{
    /* Pump systemd watchdog liveness during long node_db sync-catchup
     * loops (block indexing replay). */
    if ((h % 100) == 0)
        boot_progress_tick("node_db_sync_catchup");
}

struct zcl_result catchup_map_if_needed(
    struct node_db_catchup_block_mapping *cache, int *cached_file,
    const char *datadir, int nfile)
{
    if (nfile != *cached_file)
        return catchup_map_file(cache, cached_file, datadir, nfile);
    return ZCL_OK;
}

void catchup_capture_busy_snapshot(struct node_db *ndb, bool failed,
                                          struct catchup_batch *cb)
{
    /* Capture the snapshot class of the first write failure BEFORE any
     * rollback (a successful ROLLBACK would clobber the handle errcode).
     * No DB op runs between a failing write and this point on the break
     * paths above. */
    if (failed && !cb->busy_snapshot &&
        node_db_catchup_lock_guard_busy_snapshot(ndb))
        cb->busy_snapshot = true;
}

bool catchup_tip_hashed(const struct block_index *tip)
{
    return tip && tip->phashBlock;
}

void catchup_final_commit_done(struct catchup_batch *cb,
                                      int last_indexed_height,
                                      const struct block_index *last_indexed_tip,
                                      const struct catchup_sapling_tree *ct)
{
    cb->tx_open = false;
    cb->last_committed_height = last_indexed_height;
    /* Force a fresh flat-file checkpoint at catchup completion (including on
     * reaching tip), so the next boot has a checkpoint at the newest applied
     * height. */
    catchup_final_checkpoint(ct, last_indexed_tip, cb->last_committed_height);
}

void catchup_print_summary(bool interrupted, int indexed,
                                  int64_t elapsed, int tip)
{
    printf("SQLite catchup %s: %d blocks in %llds (%d blk/s, tip=%d)\n",
           interrupted ? "stopped" : "complete",
           indexed, (long long)elapsed,
           elapsed > 0 ? indexed / (int)elapsed : indexed,
           tip);
    fflush(stdout);
}


#ifdef ZCL_TESTING
bool node_db_catchup_test_sync_block_lean(struct node_db *ndb,
                                          const struct block *blk,
                                          const struct block_index *pindex)
{
    uint8_t prev[32] = {0};
    uint8_t out[32] = {0};
    bool stored = false;
    return sync_block_lean(ndb, blk, pindex, prev, out, &stored);
}
#endif
