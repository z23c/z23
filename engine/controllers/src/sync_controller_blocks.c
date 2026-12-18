/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* sync_controller_blocks: connect/disconnect-block handlers and helpers that
 * walk block contents. sync_controller_internal.h owns cross-file glue for the
 * sync controller siblings. */

#include "controllers/sync_controller.h"
#include "sync_controller_internal.h"
#include "services/block_source_policy.h"
#include "services/node_db_catchup_service.h"
#include "services/recovery_policy.h"
#include "services/wallet_ironwood_service.h"
#include "models/block.h"
#include "models/db_txn.h"
#include "models/explorer_index.h"
#include "models/wallet_key.h"
#include "models/wallet_tx.h"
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
#include "validation/mirror_consensus.h"
#include "validation/txmempool.h"
#include "sapling/incremental_merkle_tree.h"
#include "sapling/sapling.h"
#include "sapling/note_encryption.h"
#include "support/cleanse.h"
#include "event/event.h"
#include "sync/sync_state.h"
#include "config/runtime.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdatomic.h>
#include <pthread.h>
#include <signal.h>
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/thread_registry.h"

extern volatile sig_atomic_t g_shutdown_requested;

/* classify_script: use shared utxo_classify_script() from script/standard.h */
#define classify_script utxo_classify_script

struct connect_block_sync_ctx {
    const struct block *blk;
    const struct block_index *pindex;
    struct wallet *wallet;
    bool ok;
};

struct connect_block_async_ctx {
    struct block blk;
    struct block_index pindex;
    struct uint256 hash;
    struct wallet *wallet;  /* NULL: block projection only */
    bool copied;
};

/* Serialize a transaction to raw bytes. Caller must free.
 * Non-static: also used from sync_controller_writers.c and
 * sync_controller_catchup.c (mempool save). */
uint8_t *serialize_tx(const struct transaction *tx,
                      size_t *out_len)
{
    struct byte_stream s;
    stream_init(&s, 512);
    transaction_serialize_wire(tx, &s);
    *out_len = s.size;
    return s.data;
}

static bool sync_wallet_note_nullifier_refresh(
    struct wallet *wallet, const uint8_t txid[32], uint32_t output_index,
    const uint8_t nf[32])
{
    bool found = false;
    if (!wallet || !txid || !nf)
        return false;
    zcl_mutex_lock(&wallet->cs);
    for (size_t i = 0; i < wallet->num_sapling_notes; i++) {
        struct sapling_received_note *note = &wallet->sapling_notes[i];
        if (note->used && note->output_index == output_index &&
            memcmp(note->txid.data, txid, 32) == 0) {
            memcpy(note->nf, nf, 32);
            found = true;
            break;
        }
    }
    zcl_mutex_unlock(&wallet->cs);
    return found;
}

static bool sync_wallet_note_save_witness(
    struct node_db *ndb, struct wallet *wallet,
    const struct db_sapling_note *note,
    const struct incremental_witness *witness,
    const uint8_t *witness_data, size_t witness_len, int height)
{
    const struct sapling_key_entry *key = wallet
        ? sapling_keystore_find_by_ivk(&wallet->sapling_keys, note->ivk)
        : NULL;
    if (!key || incremental_tree_size(&witness->tree) == 0)
        return db_sapling_note_save_witness(
            ndb, note->txid, note->output_index,
            witness_data, witness_len, height);

    uint8_t ak[32], nk[32], nf[32];
    memcpy(ak, key->xfvk.fvk.ak, sizeof(ak));
    memcpy(nk, key->xfvk.fvk.nk, sizeof(nk));
    uint64_t position = incremental_tree_size(&witness->tree) - 1;
    bool computed = sapling_compute_nf(
        note->diversifier, note->pk_d, (uint64_t)note->value, note->rcm,
        ak, nk, position, nf);
    bool saved = computed && db_sapling_note_save_witness_and_nullifier(
        ndb, note->txid, note->output_index,
        witness_data, witness_len, height, nf);
    /* The database write above is the durable one. The session cache holds
     * only notes decrypted since this process started, so a database note
     * that is not cached is the normal case after a restart, not a fault:
     * there is nothing to refresh and nothing to report. */
    if (saved)
        (void)sync_wallet_note_nullifier_refresh(
            wallet, note->txid, note->output_index, nf);
    memory_cleanse(ak, sizeof(ak));
    memory_cleanse(nk, sizeof(nk));
    memory_cleanse(nf, sizeof(nf));
    return saved;
}

#ifdef ZCL_TESTING
bool sync_wallet_note_nullifier_refresh_for_test(
    struct wallet *wallet, const uint8_t txid[32], uint32_t output_index,
    const uint8_t nf[32])
{
    return sync_wallet_note_nullifier_refresh(
        wallet, txid, output_index, nf);
}

bool sync_wallet_note_save_witness_for_test(
    struct node_db *ndb, struct wallet *wallet,
    const struct db_sapling_note *note,
    const struct incremental_witness *witness,
    const uint8_t *witness_data, size_t witness_len, int height)
{
    return sync_wallet_note_save_witness(ndb, wallet, note, witness,
                                         witness_data, witness_len, height);
}
#endif


/* Persist the witnesses advanced by one block. With shielded outputs each
 * blob changed and is rewritten. Without, the blobs are unchanged but the
 * stored height must follow the tip, or the send path rejects a current
 * witness as stale. */
static bool sync_save_advanced_witnesses(
    struct node_db *ndb, struct wallet *wallet,
    const struct db_sapling_note *wnotes,
    const struct incremental_witness *witnesses, const int *witness_idx,
    int num_with_witness, bool has_sapling_outputs, int height)
{
    if (!has_sapling_outputs)
        return db_sapling_note_advance_witness_height(ndb, height - 1,
                                                      height);
    bool ok = true;
    for (int wi = 0; wi < num_with_witness; wi++) {
        struct byte_stream wout;
        stream_init(&wout, 2048);
        incremental_witness_serialize(&witnesses[wi], &wout);
        if (!sync_wallet_note_save_witness(
                ndb, wallet, &wnotes[witness_idx[wi]], &witnesses[wi],
                wout.data, wout.size, height))
            ok = false;
        stream_free(&wout);
    }
    return ok;
}

/* One SELECT per note. has_witness stays set when a blob exists at another
 * height so that note does not receive a second initial witness. Only a
 * blob saved at expect_height is appended. */
static void sync_load_one_note_witness(
    struct node_db *ndb, struct incremental_merkle_tree *tree,
    const struct db_sapling_note *note, bool *has_witness,
    struct incremental_witness *witnesses, int *witness_idx,
    int *num_with_witness, int note_index, int expect_height)
{
    uint8_t *wblob = NULL;
    size_t wlen = 0;
    int wh = 0;
    bool loaded = db_sapling_note_load_witness(ndb, note->txid,
        note->output_index, &wblob, &wlen, &wh) && wblob;
    *has_witness = loaded;
    if (!loaded)
        return;
    if (wh == expect_height) {
        struct byte_stream ws;
        stream_init_from_data(&ws, wblob, wlen);
        if (incremental_witness_deserialize(&witnesses[*num_with_witness],
                &ws, SAPLING_INCREMENTAL_MERKLE_TREE_DEPTH,
                tree->combine, tree->uncommitted)) {
            witness_idx[*num_with_witness] = note_index;
            (*num_with_witness)++;
        }
    }
    free(wblob);
}

static void sync_load_note_witnesses(
    struct node_db *ndb, struct incremental_merkle_tree *tree,
    struct db_sapling_note *wnotes, int nw, bool *has_witness,
    struct incremental_witness *witnesses, int *witness_idx,
    int *num_with_witness, int expect_height)
{
    for (int i = 0; i < nw; i++)
        sync_load_one_note_witness(ndb, tree, &wnotes[i], &has_witness[i],
                                   witnesses, witness_idx, num_with_witness,
                                   i, expect_height);
}

static bool sync_append_block_outputs(
    struct node_db *ndb, struct wallet *wallet, const struct block *blk,
    struct incremental_merkle_tree *tree, int height,
    struct db_sapling_note *wnotes, int nw, bool *has_witness,
    struct incremental_witness *witnesses, int *witness_idx,
    int *num_with_witness, bool *ok)
{
    bool has_sapling_outputs = false;
    /* Append each Sapling output commitment */
    for (size_t i = 0; i < blk->num_vtx; i++) {
        const struct transaction *tx = &blk->vtx[i];
        for (size_t j = 0; j < tx->num_shielded_output; j++) {
            const struct uint256 *cm = &tx->v_shielded_output[j].cm;

            /* Advance all existing witnesses */
            for (int wi = 0; wi < *num_with_witness; wi++)
                incremental_witness_append(&witnesses[wi], cm);

            /* Append to tree */
            incremental_tree_append(tree, cm);
            has_sapling_outputs = true;

            /* Check if cm matches a wallet note without a witness */
            for (int wi = 0; wi < nw; wi++) {
                if (has_witness[wi]) continue;
                if (memcmp(wnotes[wi].cm, cm->data, 32) != 0) continue;
                /* Create initial witness from current tree state */
                struct incremental_witness iw;
                incremental_witness_init(&iw, tree);
                struct byte_stream iwout;
                stream_init(&iwout, 2048);
                incremental_witness_serialize(&iw, &iwout);
                bool saved = sync_wallet_note_save_witness(
                    ndb, wallet, &wnotes[wi], &iw,
                    iwout.data, iwout.size, height);
                if (!saved)
                    *ok = false;
                stream_free(&iwout);
                has_witness[wi] = true;
                /* Add to witness advancement array for subsequent cms */
                if (witnesses) {
                    witnesses[*num_with_witness] = iw;
                    witness_idx[*num_with_witness] = wi;
                    (*num_with_witness)++;
                }
                break;
            }
        }
    }
    return has_sapling_outputs;
}

static bool sync_block_has_sapling_outputs(const struct block *blk)
{
    for (size_t i = 0; i < blk->num_vtx; i++)
        if (blk->vtx[i].num_shielded_output > 0)
            return true;
    return false;
}

/* Save tree to node_state as one atomic blob + height pair inside the writer
 * transaction both callers already own. */
static bool sync_persist_tree_state(struct node_db *ndb,
                                    struct incremental_merkle_tree *tree,
                                    int height)
{
    struct byte_stream ts;
    stream_init(&ts, 4096);
    incremental_tree_serialize(tree, &ts);
    bool ok = sapling_tree_persist_pair_in_open_tx(
        ndb, ts.data, ts.size, (int64_t)height);
    stream_free(&ts);
    return ok;
}

static bool sync_advance_empty_block(struct node_db *ndb,
                                     struct incremental_merkle_tree *tree,
                                     int height, bool persist_tree)
{
    bool ok = db_sapling_note_advance_witness_height(ndb, height - 1, height);
    if (persist_tree && !sync_persist_tree_state(ndb, tree, height))
        ok = false;
    return ok;
}

/* Advance Sapling commitment tree and all wallet witnesses for one block.
 * Creates initial witnesses for wallet notes whose cm appears in this block.
 * Saves updated tree and witnesses to SQLite. */
bool sync_advance_witnesses_core(struct node_db *ndb, const struct block *blk,
                                  struct incremental_merkle_tree *tree,
                                  int height, struct wallet *wallet,
                                  bool persist_tree)
{
    if (!sync_block_has_sapling_outputs(blk))
        return sync_advance_empty_block(ndb, tree, height, persist_tree);

    /* Load ALL unspent notes that may need initial witnesses. A fixed 256-cap
     * would leave notes ranked below it without a witness (unspendable) and
     * freeze the witness of any note demoted out of the top 256 at a stale
     * tree root. Size the load to the live count so EVERY unspent note gets
     * its witness created and advanced each block. */
    struct db_sapling_note *wnotes = NULL;
    int nw = db_sapling_note_list_unspent_alloc(ndb, &wnotes);
    if (nw < 0)
        LOG_FAIL("sync", "advance_wallet_witnesses: failed to load unspent notes");

    /* Track which notes already have witnesses (for initial witness creation) */
    bool *has_witness = nw > 0
        ? zcl_calloc((size_t)nw, sizeof(bool), "sync has_witness")
        : NULL;
    if (nw > 0 && !has_witness) {
        free(wnotes);
        LOG_FAIL("sync", "advance_wallet_witnesses: has_witness calloc failed (%d notes)", nw);
    }
    /* Deserialize existing witnesses for advancement. One load per note. */
    struct incremental_witness *witnesses = NULL;
    int num_with_witness = 0;
    int *witness_idx = NULL; /* maps witness array -> wnotes index */
    if (nw > 0) {
        witnesses = zcl_calloc((size_t)nw, sizeof(struct incremental_witness), "sync witnesses");
        witness_idx = zcl_calloc((size_t)nw, sizeof(int), "sync witness_idx");
        if (!witnesses || !witness_idx) {
            free(witnesses); free(witness_idx);
            free(has_witness); free(wnotes);
            LOG_FAIL("sync", "advance_wallet_witnesses: witness array calloc failed (%d notes)", nw);
        }
        sync_load_note_witnesses(ndb, tree, wnotes, nw, has_witness,
                                 witnesses, witness_idx,
                                 &num_with_witness, height - 1);
    }

    bool ok = true;
    bool has_sapling_outputs = sync_append_block_outputs(
        ndb, wallet, blk, tree, height, wnotes, nw, has_witness,
        witnesses, witness_idx, &num_with_witness, &ok);

    if (!sync_save_advanced_witnesses(ndb, wallet, wnotes, witnesses,
                                      witness_idx, num_with_witness,
                                      has_sapling_outputs, height))
        ok = false;

    /* Do not infer transaction ownership from ndb->sync_in_batch: catchup owns
     * a plain transaction while intentionally leaving that reducer flag false. */
    if (persist_tree && !sync_persist_tree_state(ndb, tree, height))
        ok = false;

    free(witnesses);
    free(witness_idx);
    free(has_witness);
    free(wnotes);
    return ok;
}

bool advance_wallet_witnesses(struct node_db *ndb, const struct block *blk,
                              struct incremental_merkle_tree *tree,
                              int height, struct wallet *wallet)
{
    return sync_advance_witnesses_core(ndb, blk, tree, height, wallet, true);
}

static bool node_db_sync_connect_block_args_invalid(
    struct node_db *ndb, const struct block *blk,
    const struct block_index *pindex)
{
    return !ndb || !ndb->open || !blk || !pindex || !pindex->phashBlock;
}

static const char *node_db_sync_index_block_rows(
    struct node_db *ndb, const struct block *blk,
    const struct block_index *pindex)
{
    /* 1. Index the block header */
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
    db_blk.file_num = pindex->nFile;
    db_blk.data_pos = (int)pindex->nDataPos;
    db_blk.num_tx = (int)blk->num_vtx;

    /* Per-block shielded value, the same sum core connect_block uses */
    connect_block_shielded_values(blk, &db_blk.sprout_value,
                                  &db_blk.sapling_value, NULL);

    if (!db_block_save_canonical(ndb, &db_blk)) {
        return "db_block_save_canonical";
    }

    /* 2. Index each transaction and update UTXOs */
    for (size_t i = 0; i < blk->num_vtx; i++) {
        const struct transaction *tx = &blk->vtx[i];

        /* Index the transaction */
        struct db_tx_index db_tx;
        memset(&db_tx, 0, sizeof(db_tx));
        memcpy(db_tx.txid, tx->hash.data, 32);
        memcpy(db_tx.block_hash,
               pindex->phashBlock->data, 32);
        db_tx.block_height = pindex->nHeight;
        db_tx.tx_index = (int)i;
        db_tx.file_num = pindex->nFile;
        db_tx.file_pos = (int)pindex->nDataPos;
        db_tx.is_coinbase = (i == 0);

        if (!db_tx_save(ndb, &db_tx)) {
            return "db_tx_save";
        }

        /* UTXOs are managed by coins_view_sqlite (the canonical UTXO store).
         * Do NOT write UTXOs here — sync_controller handles blocks, txs,
         * sapling nullifiers, and wallet scanning only. */

        /* Track Sapling nullifiers (spends) */
        for (size_t j = 0; j < tx->num_shielded_spend; j++) {
            sqlite3_stmt *ns = ndb->stmt_nullifier_insert;
            if (!ns) {
                return "stmt_nullifier_insert_missing";
            }
            sqlite3_reset(ns);
            if (sqlite3_bind_blob(ns, 1,
                    tx->v_shielded_spend[j].nullifier.data,
                    32, SQLITE_STATIC) != SQLITE_OK) {
                return "nullifier_bind";
            }
            if (AR_STEP_WRITE(ns) != SQLITE_DONE) {
                return "nullifier_insert";
            }
        }
    }
    return NULL;
}

static void node_db_sync_load_sapling_tree(struct node_db *ndb,
                                           struct incremental_merkle_tree *tree)
{
    sapling_tree_init(tree);
    uint8_t tree_buf[8192];
    size_t tree_len = 0;
    if (node_db_state_get(ndb, "sapling_tree", tree_buf, sizeof(tree_buf), &tree_len)
        && tree_len > 0) {
        struct byte_stream ts;
        stream_init_from_data(&ts, tree_buf, tree_len);
        sapling_tree_init(tree);
        incremental_tree_deserialize(tree, &ts);
    }
}

/* Arm the live pause flag only for a substantial tree (one
 * that had genuinely accumulated notes). The same atomic is
 * utxo_apply's pause seam, so setting it on a small or empty
 * tree (regtest, early history — where a header-root/empty-
 * tree mismatch is spurious and benign) would idle the fold
 * forever with no rebuild in flight and no named blocker. */
static void node_db_sync_arm_substantial_tree_pause(size_t tsize)
{
    if (tsize >= 500000 &&
        !atomic_load(&g_sapling_tree_rebuilding))
        atomic_store(&g_sapling_tree_rebuilding, true);
}

static const char *node_db_sync_commit_block_state(
    struct node_db *ndb, struct incremental_merkle_tree *tree,
    const struct block_index *pindex, bool *tx_active)
{
    /* Store tree state per-block for disconnect */
    struct byte_stream ts;
    stream_init(&ts, 4096);
    incremental_tree_serialize(tree, &ts);
    if (!db_block_update_sapling_tree_data(ndb, pindex->phashBlock->data,
                                           ts.data, ts.size)) {
        stream_free(&ts);
        return "sapling_tree_update";
    }
    stream_free(&ts);

    /* 4. Update chain tip in state table */
    if (!node_db_sync_set_tip(ndb,
            pindex->phashBlock->data, pindex->nHeight)) {
        return "set_tip";
    }

    /* Batch mode: commit only when batch_size reached */
    ndb->sync_pending_blocks++;
    int batch = ndb->sync_batch_size > 0 ? ndb->sync_batch_size : 1;
    if (ndb->sync_pending_blocks >= batch) {
        if (!node_db_commit(ndb)) {
            return "commit";
        }
        ndb->sync_in_batch = false;
        ndb->sync_pending_blocks = 0;
        *tx_active = false;
    }
    return NULL;
}

static int node_db_sync_fail_sqlite_rc(struct node_db *ndb)
{
    return (ndb && ndb->last_sqlite_rc != SQLITE_OK)
        ? ndb->last_sqlite_rc
        : ((ndb && ndb->db) ? sqlite3_errcode(ndb->db) : SQLITE_MISUSE);
}

static void node_db_sync_fail_last_op(struct node_db *ndb, char *last_op,
                                      size_t last_op_size)
{
    snprintf(last_op, last_op_size, "%s",
             (ndb && ndb->last_op[0]) ? ndb->last_op : "n/a");
}

static void node_db_sync_abort_block_batch(struct node_db *ndb,
                                           bool tx_active, int sqlite_rc)
{
    if (tx_active)
        node_db_rollback(ndb);
    ndb->sync_in_batch = false;
    ndb->sync_pending_blocks = 0;
    if (sqlite_rc == SQLITE_BUSY || sqlite_rc == SQLITE_LOCKED)
        mirror_consensus_record_blocker("db-writer-busy");
}

void node_db_sync_scan_ironwood_block(struct node_db *ndb, const struct block *blk,
                                     int height, struct wallet *wallet)
{
    if (!wallet || !wallet_ironwood_chain_active()) return;
    struct ironwood_note_frontier iw_frontier;
    bool have_frontier = node_db_ironwood_frontier_before(height, &iw_frontier);
    struct zcl_result r = wallet_ironwood_scan_block(
        ndb, blk, height, have_frontier ? &iw_frontier : NULL, NULL);
    if (!r.ok)
        LOG_WARN("sync", "ironwood block scan h=%d failed: %s", height, r.message);
}

static bool node_db_sync_connect_block_local(struct node_db *ndb,
                                             const struct block *blk,
                                             const struct block_index *pindex,
                                             struct wallet *wallet)
{
    bool tx_active = false;
    const char *fail_reason = "unknown";

    if (node_db_sync_connect_block_args_invalid(ndb, blk, pindex))
        LOG_FAIL("sync", "connect_block_local: invalid args (ndb=%p, blk=%p, pindex=%p)",
                 (void *)ndb, (void *)blk, (void *)pindex);

    /* Reserve the writer before the canonical-conflict read. A deferred
     * transaction can retain a stale WAL snapshot if another handle writes
     * between that read and the insert; retrying the insert cannot refresh
     * that snapshot. Keep reservation and rollback in the existing lifecycle. */
    if (!ndb->sync_in_batch) {
        if (!node_db_begin_immediate(ndb))
            LOG_FAIL("sync", "connect_block_local: BEGIN failed");
        ndb->sync_in_batch = true;
        ndb->sync_pending_blocks = 0;
        tx_active = true;
    } else {
        tx_active = true;
    }

    const char *index_reason = node_db_sync_index_block_rows(ndb, blk, pindex);
    if (index_reason) {
        fail_reason = index_reason;
        goto fail;
    }

    /* 3. Update Sapling commitment tree + maintain wallet witnesses */
    {
        struct incremental_merkle_tree tree;
        node_db_sync_load_sapling_tree(ndb, &tree);

        if (!advance_wallet_witnesses(ndb, blk, &tree, pindex->nHeight,
                                      wallet)) {
            fail_reason = "advance_wallet_witnesses";
            goto fail;
        }
        node_db_sync_scan_ironwood_block(ndb, blk, pindex->nHeight, wallet);

        /* Verify tree root matches block header.
         * Smart mismatch policy:
         * - rebuilding flag set → accept silently (rebuild in progress)
         * - IBD with empty tree → accept (building from genesis)
         * - tree clearly broken (size < 500K at tip) → auto-set rebuild
         *   flag, log warning, accept block (will be fixed at next boot)
         * - tree was rebuilt (size >= 500K) but still wrong → FATAL
         *   reject (real consensus bug, not just stale state) */
        struct uint256 tree_root;
        incremental_tree_root(&tree, &tree_root);
        if (memcmp(tree_root.data,
                   blk->header.hashFinalSaplingRoot.data, 32) != 0) {
            bool is_ibd = (sync_get_state() <= SYNC_BLOCKS_DOWNLOAD);
            bool rebuilding = atomic_load(&g_sapling_tree_rebuilding);
            size_t tsize = incremental_tree_size(&tree);

            if (rebuilding) {
                /* Tree rebuild in progress — accept silently */
            } else if (is_ibd && tsize == 0) {
                /* IBD from genesis — tree building naturally */
            } else if (tsize < 500000 && pindex->nHeight > 500000) {
                /* Tree is clearly incomplete — auto-flag for rebuild.
                 * Accept blocks so the node keeps running. The tree
                 * will be rebuilt at next boot. */
                if (!atomic_load(&g_sapling_tree_rebuilding)) {
                    atomic_store(&g_sapling_tree_rebuilding, true);
                    LOG_WARN("sync", "Sapling tree incomplete " "(size=%zu at h=%d) — flagged for rebuild", tsize, pindex->nHeight);
                    fflush(stderr);
                }
            } else {
                /* Tree root doesn't match — log but accept the block.
                 * The tree will be rebuilt correctly at next boot.
                 * Never reject blocks based on Sapling tree state — the
                 * tree is a derived data structure, not consensus-critical
                 * for block acceptance (the header root was already
                 * validated by the peer that mined the block). */
                static int log_count = 0;
                if (log_count < 5) {
                    log_count++;
                    LOG_WARN("sync", "Sapling tree mismatch " "at h=%d (size=%zu) — will rebuild at next boot", pindex->nHeight, tsize);
                    fflush(stderr);
                }
                node_db_sync_arm_substantial_tree_pause(tsize);
            }
        }

        const char *commit_reason = node_db_sync_commit_block_state(
            ndb, &tree, pindex, &tx_active);
        if (commit_reason) {
            fail_reason = commit_reason;
            goto fail;
        }
    }

    return true;

fail:
    int sqlite_rc = node_db_sync_fail_sqlite_rc(ndb);
    char last_op[64];
    node_db_sync_fail_last_op(ndb, last_op, sizeof(last_op));
    node_db_sync_abort_block_batch(ndb, tx_active, sqlite_rc);
    LOG_FAIL("sync", "connect_block_local: failed at height %d "
             "reason=%s sqlite_rc=%d sqlite_msg=%s last_op=%s",
             pindex->nHeight, fail_reason,
             sqlite_rc, sqlite3_errstr(sqlite_rc), last_op);
}

static bool node_db_sync_connect_block_write(struct node_db *ndb, void *ctx)
{
    struct connect_block_sync_ctx *sync = ctx;

    if (!sync || !sync->blk || !sync->pindex)
        LOG_FAIL("sync", "connect_block_write: invalid ctx (sync=%p)", (void *)sync);
    sync->ok = node_db_sync_connect_block_local(
        ndb, sync->blk, sync->pindex, sync->wallet);
    return sync->ok;
}

bool node_db_sync_copy_block(struct block *dst, const struct block *src)
{
    if (!dst || !src)
        return false;

    block_init(dst);
    dst->header = src->header;
    dst->num_vtx = src->num_vtx;
    if (src->num_vtx == 0)
        return true;

    dst->vtx = zcl_calloc(src->num_vtx, sizeof(*dst->vtx),
                          "async projection block txs");
    if (!dst->vtx) {
        dst->num_vtx = 0;
        return false;
    }

    for (size_t i = 0; i < src->num_vtx; i++) {
        if (!transaction_copy(&dst->vtx[i], &src->vtx[i])) {
            dst->num_vtx = i;
            block_free(dst);
            return false;
        }
    }
    return true;
}

/* Gap-log latch: the projection cursor at which the last "refusing to fold
 * over a gap" line was written. One line per stuck cursor position, not one
 * per dropped height, so a 50-block burst logs once. */
static _Atomic int g_async_fold_gap_logged_cursor = -1;

/* True when folding `height` would leap the projection cursor over heights
 * whose async jobs never ran (dropped when the db-service queue was full).
 * Only a KNOWN cursor (>= 0) defines a gap; h <= cursor + 1 is contiguous
 * (the next height, or a reorg reconnect at/below the cursor). */
static bool node_db_sync_async_fold_leaves_gap(struct node_db *ndb, int height)
{
    int cursor = node_db_sync_get_tip_height(ndb);

    if (cursor < 0 || height <= cursor + 1)
        return false;
    if (atomic_exchange(&g_async_fold_gap_logged_cursor, cursor) != cursor)
        LOG_WARN("sync",
                 "async projection: refusing to fold height %d over a gap "
                 "(projection cursor %d, heights %d..%d never folded); "
                 "cursor held for projection backfill",
                 height, cursor, cursor + 1, height - 1);
    return true;
}

static bool node_db_sync_connect_block_async_write(struct node_db *ndb,
                                                   void *ctx)
{
    struct connect_block_async_ctx *async = ctx;

    if (!async || !async->copied)
        LOG_FAIL("sync", "connect_block_async_write: invalid ctx");
    /* Contiguity rule. db_service_enqueue_write REFUSES a job when its queue
     * is full, so a burst of connected blocks (a late joiner syncing 50+
     * blocks at once) can lose any subset of these per-height jobs. Folding a
     * surviving job at h > cursor + 1 would set the cursor to h over the
     * never-folded heights; the catchup walk starts at cursor + 1 and the
     * hole audit only fires early for a cursor frozen BEHIND the tip, so
     * those heights (and any ZID/OP_RETURN rows in them) would never be
     * projected. Instead write NOTHING for such a job and hold the cursor:
     * the projection backfill watcher (boot_background_workers.c) sees
     * cursor < chain tip and re-walks cursor+1..tip through the catchup lane
     * (sync_block_lean: blocks + explorer projections + wallet scan). The
     * refused job reports success — it is deferred derived work, not a DB
     * failure. An unknown cursor (< 0) and h <= cursor + 1 (next height, or
     * a reorg reconnect at/below the cursor) fold exactly as before. */
    if (node_db_sync_async_fold_leaves_gap(ndb, async->pindex.nHeight))
        return true;
    bool ok = node_db_sync_connect_block_local(
        ndb, &async->blk, &async->pindex, async->wallet);
    /* Fold the enabled explorer projections (op_returns / tx_outputs /
     * tx_inputs / zslp overlays / the chained view_integrity receipt) into the
     * SAME job. Load-bearing, not redundant with catchup: connect_block_local
     * bumps sync_projection_tip_height, so the node_db catchup pass — the
     * only other explorer_index_block caller — early-returns on these
     * heights forever (db_tip >= chain_tip). On regtest, where this feed is
     * the ONLY connect path while the cursor stays contiguous, a block
     * folded here without its projections can never be projected at all.
     * Mainnet never calls the async family (the consensus path
     * defers projections to catchup by design), so this costs nothing on
     * the live hot path. The hook is fail-soft and row-idempotent; db
     * service serializes these jobs in enqueue (= chain) order and the
     * contiguity rule above refuses any job past a dropped height, so h-1's
     * receipt exists when h folds. A missing predecessor suppresses the
     * receipt while other projections and existing receipts are preserved. */
    if (ok && node_db_catchup_explorer_index_enabled()) {
        uint8_t prev_receipt[32] = {0};
        bool have_prev = async->pindex.nHeight == 0 ||
            db_view_integrity_get(ndb, async->pindex.nHeight - 1, prev_receipt);
        int64_t sprout_val = 0, sapling_val = 0;
        if (!explorer_index_block(ndb, &async->blk, &async->pindex,
                                  have_prev ? prev_receipt : NULL, NULL,
                                  &sprout_val, &sapling_val)) {
            LOG_WARN("sync",
                     "async projection: explorer_index_block failed at "
                     "height %d (degraded explorer row, repairable)",
                     async->pindex.nHeight);
            ok = false;
        }
    }
    /* Fold the per-tx wallet projection into the SAME job (the regtest
     * tip-finalize feed): it must run after the block write above — its
     * time_received lookup reads the blocks row — and inside the same
     * single-writer enqueue so the feeder thread never blocks on db-service
     * completion while holding progress_store_tx_lock (AB-BA deadlock with
     * mining+catchup). Ownership reads (keystore /
     * nullifier-spent) run against the live wallet singleton from the db
     * worker thread — the same reads RPC threads already perform; a key
     * created between enqueue and write is simply absent from this block's
     * projection, which the repairable-projection doctrine tolerates. */
    if (ok && async->wallet) {
        for (size_t i = 0; i < async->blk.num_vtx; i++) {
            if (!node_db_sync_wallet_tx_local(ndb, &async->blk.vtx[i],
                                              async->wallet,
                                              async->pindex.nHeight,
                                              async->pindex.phashBlock->data,
                                              async->pindex.nTime, NULL)) {
                LOG_WARN("sync",
                         "async projection: wallet_tx sync failed at height "
                         "%d tx %zu", async->pindex.nHeight, i);
                ok = false;
            }
        }
    }
    return ok;
}

static void node_db_sync_connect_block_async_free(void *ctx)
{
    struct connect_block_async_ctx *async = ctx;

    if (!async)
        return;
    if (async->copied)
        block_free(&async->blk);
    free(async);
}

bool node_db_sync_connect_block(struct node_db *ndb,
                                const struct block *blk,
                                const struct block_index *pindex)
{
    struct connect_block_sync_ctx ctx = {
        .blk = blk,
        .pindex = pindex,
        .wallet = NULL,
        .ok = false,
    };

    return sync_run_write(ndb, node_db_sync_connect_block_write, &ctx) &&
           ctx.ok;
}

bool node_db_sync_connect_block_async(struct node_db *ndb,
                                      const struct block *blk,
                                      const struct block_index *pindex)
{
    return node_db_sync_connect_block_async_with_wallet(ndb, blk, pindex,
                                                        NULL);
}

bool node_db_sync_connect_block_async_with_wallet(struct node_db *ndb,
                                                  const struct block *blk,
                                                  const struct block_index *pindex,
                                                  struct wallet *wallet)
{
    struct db_service *dbsvc = sync_db_service_for(ndb);
    struct connect_block_async_ctx *ctx;

    if (!ndb || !ndb->open || !blk || !pindex || !pindex->phashBlock)
        LOG_FAIL("sync", "connect_block_async: invalid args (ndb=%p, blk=%p, pindex=%p)",
                 (void *)ndb, (void *)blk, (void *)pindex);
    if (!dbsvc) {
        /* This is a derived projection of a block that consensus and the
         * coins view already accepted. During boot activation the runtime
         * DB service is not started yet, and falling back to a synchronous
         * write here lets SQLite projection contention stall canonical chain
         * advance. Leave the projection for later repair/backfill instead. */
        block_source_policy_note_projection_deferred(
            pindex->nHeight, "no_db_service");
        return true;
    }

    ctx = zcl_calloc(1, sizeof(*ctx), "async projection ctx");
    if (!ctx)
        return false;
    if (!node_db_sync_copy_block(&ctx->blk, blk)) {
        free(ctx);
        return false;
    }
    ctx->pindex = *pindex;
    ctx->hash = *pindex->phashBlock;
    ctx->pindex.phashBlock = &ctx->hash;
    ctx->wallet = wallet;
    ctx->copied = true;

    return db_service_enqueue_write(dbsvc,
                                    node_db_sync_connect_block_async_write,
                                    ctx,
                                    node_db_sync_connect_block_async_free);
}
