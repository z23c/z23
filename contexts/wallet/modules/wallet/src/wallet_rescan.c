/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * Wallet rescan: walk a height range, fold each block's transactions into
 * the wallet, and account for what was actually READ versus merely visited.
 *
 * Split out of wallet.c because the coverage accounting here is a concern of
 * its own. A rescan's "found N" is only meaningful alongside how much of the
 * range the node could actually open: wallet_scan_block() historically
 * returned a bare 0 both for "this block holds nothing of yours" and for
 * "this node has no body for that block", which let a rescan over a
 * body-less range (the snapshot-bootstrap state) report zero found and look
 * like a definitive answer. Everything below keeps those two apart. */

#include "wallet/wallet.h"
#include "domain/consensus/check_block.h"
#include "util/log_macros.h"
#include "core/utiltime.h"
#include "platform/time_compat.h"
#include "storage/disk_block_io.h"
#include "primitives/transaction_v6_wire.h"
#include "validation/chainstate.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
/* One transaction's contribution to a block scan: fold it into the wallet,
 * count owned outputs, trial-decrypt Sapling outputs and mark spent
 * nullifiers. Returns outputs + notes found in this transaction. */
static int wallet_scan_one_tx(struct wallet *w, struct transaction *tx,
                              const struct block_index *pindex,
                              struct wallet_rescan_report *r)
{
    int found = 0;
    if (r && tx->version == IRONWOOD_TX_VERSION) {
        struct v6_wire_view view;
        if (!tx->v6_wire.data ||
            v6_core_parse(tx->v6_wire.data, tx->v6_wire.size, &view) != V6_WIRE_OK)
            r->ironwood_observation_failed = true;
        else if (view.ironwood.count > 0)
            r->ironwood_txs_observed++;
    }
    wallet_sync_transaction(w, tx, pindex);
    for (size_t j = 0; j < tx->num_vout; j++) {
        if (wallet_is_mine(w, &tx->vout[j])) {
            found++;
            if (r) r->outputs_found++;
        }
    }
    /* Trial-decrypt Sapling outputs */
    if (tx->num_shielded_output > 0) {
        if (w->sapling_keys.num_keys > 0) {
            struct uint256 txid;
            transaction_compute_hash((struct transaction *)tx);
            txid = tx->hash;
            int z_found = wallet_try_sapling_decrypt(w, tx, &txid);
            found += z_found;
            if (r) r->shielded_notes_found += z_found;
        } else if (r) {
            /* No Sapling key: these outputs were never even tried. The
             * seed-only-restore state. Record it instead of silently
             * skipping — a caller that reports "0 found" here is
             * reporting the absence of a search, not of funds. */
            r->shielded_txs_unscanned++;
        }
    }
    /* Mark spent nullifiers */
    if (tx->num_shielded_spend > 0)
        wallet_mark_sapling_nullifiers_spent(w, tx);
    return found;
}

/* Authenticate transaction data before folding it into the wallet. */
static bool wallet_scan_body_valid(struct block *block)
{
    for (size_t i = 0; i < block->num_vtx; i++)
        transaction_compute_hash(&block->vtx[i]);
    struct zcl_result checked = domain_consensus_check_block_merkle_root(block, NULL, 0, NULL);
    if (!checked.ok)
        LOG_WARN("wallet", "rescan block authentication failed: %s", checked.message);
    return checked.ok;
}

/* One block's contribution to a rescan. `r` is optional; when present every
 * outcome — including the two distinct ways a block yields nothing — is
 * counted into it. Returns outputs + notes found in this block. */
static int wallet_scan_one_block(struct wallet *w,
                                 const struct block_index *pindex,
                                 const char *datadir,
                                 struct wallet_rescan_report *r)
{
    /* The block is indexed but the node holds no body for it. This is NOT
     * "nothing of yours is here" — nothing was looked at. Count it apart. */
    if (!pindex || !(pindex->nStatus & BLOCK_HAVE_DATA)) {
        if (r) r->blocks_missing_data++;
        return 0;
    }

    struct block b;
    block_init(&b);
    if (!read_block_from_disk_index(&b, pindex, datadir) || !wallet_scan_body_valid(&b)) {
        /* Body claimed present but unreadable or unauthenticated.
         * Neither case is evidence that wallet funds are absent. */
        if (r) r->blocks_read_failed++;
        block_free(&b);
        return 0;
    }

    if (r) r->blocks_scanned++;

    int found = 0;
    for (size_t i = 0; i < b.num_vtx; i++) {
        found += wallet_scan_one_tx(w, &b.vtx[i], pindex, r);
    }

    block_free(&b);
    return found;
}

int wallet_scan_block(struct wallet *w, const struct block_index *pindex,
                      const char *datadir)
{
    return wallet_scan_one_block(w, pindex, datadir, NULL);
}

/* Decide whether this rescan's yield is trustworthy, and if not, name why.
 * Ladder is most-severe first; each name is stable and actionable. */
static void wallet_rescan_classify(struct wallet_rescan_report *r)
{
    r->blocker[0] = '\0';
    r->coverage_ok = true;
    r->shielded_scan_skipped = (r->shielded_txs_unscanned > 0 &&
                                r->sapling_key_count == 0);

    int64_t unread = r->blocks_missing_data + r->blocks_read_failed;
    int64_t found  = r->outputs_found + r->shielded_notes_found;

    if (unread <= 0)
        return;  /* every indexed height in range was actually read */

    const char *name = NULL;
    if (r->blocks_indexed > 0 && r->blocks_scanned == 0) {
        /* Not one body in the whole range. A snapshot-bootstrapped node
         * asked to rescan: the answer carries no information at all. */
        name = WALLET_RESCAN_BLOCKER_NO_BLOCK_DATA;
    } else if (r->blocks_indexed > 0 &&
               (r->blocks_scanned * 100) / r->blocks_indexed
                   < WALLET_RESCAN_MIN_COVERAGE_PCT) {
        name = WALLET_RESCAN_BLOCKER_INCOMPLETE;
    } else if (found == 0) {
        /* Coverage is high but not total AND we found nothing. We cannot
         * distinguish "you have no funds" from "your funds are in one of
         * the blocks we could not read." Refuse to imply the former. */
        name = WALLET_RESCAN_BLOCKER_INCONCLUSIVE;
    }

    if (name) {
        r->coverage_ok = false;
        snprintf(r->blocker, sizeof(r->blocker), "%s", name);
    }
}

/* Rows already in the map carry depths measured from the wallet's last
 * baseline. A rescan that starts above it moves the baseline to
 * stop_height without revisiting those rows, so raise them by the same
 * distance — the same adjustment a later connected tip applies through
 * wallet_advance_confirmations. Rows the scan re-finds get fresh depths;
 * a rescan at or under the old baseline changes nothing. */
static void wallet_rescan_rebase_depths(struct wallet *w, int stop_height)
{
    if (stop_height > w->best_block_height)
        (void)wallet_advance_confirmations(w, stop_height);
}

/* One completion line per rescan: heights, counts and milliseconds only. */
static void wallet_rescan_log_done(const struct wallet_rescan_report *r,
                                   int start_height, int stop_height,
                                   int64_t t0_ms)
{
    LOG_INFO("wallet",  // wallet-log-ok:note-count
             "[wallet_rescan] op=wallet_rescan start_height=%d end_height=%d "
             "blocks_scanned=%lld items=%lld elapsed_ms=%lld result=%s",
             start_height, stop_height, (long long)r->blocks_scanned,
             (long long)(r->outputs_found + r->shielded_notes_found),
             (long long)(platform_time_monotonic_ms() - t0_ms),
             r->coverage_ok ? "ok" : "failed");
}

/* A rescan that read every block from the marker to the tip is the read the
 * marker waits for. A partial one (starting above the marker, stopping before
 * the tip, missing a body, leaving shielded outputs untried for want of a
 * key, or holding a stored key that cannot scan while locked) proves nothing
 * about the rest and keeps it. A cutover marker waits for durable binding
 * completion even when this scan reads the entire range. */
#ifdef ZCL_TESTING
static void (*wallet_rescan_before_clear_hook)(void *);
static void *wallet_rescan_before_clear_context;
void wallet_rescan_test_before_clear(void (*hook)(void *), void *context)
{
    wallet_rescan_before_clear_hook = hook;
    wallet_rescan_before_clear_context = context;
}
static void wallet_rescan_run_before_clear(void)
{
    void (*hook)(void *) = wallet_rescan_before_clear_hook;
    void *context = wallet_rescan_before_clear_context;
    wallet_rescan_before_clear_hook = NULL;
    wallet_rescan_before_clear_context = NULL;
    if (hook) hook(context);
}
#endif

static bool wallet_rescan_lock_scan_set(struct wallet *w)
{
    if (!zcl_mutex_trylock(&w->keystore.cs)) return false;
    if (!zcl_mutex_trylock(&w->sapling_keys.cs)) { zcl_mutex_unlock(&w->keystore.cs); return false; }
    return true;
}

static void wallet_rescan_clear_marker(struct wallet *w, int start_height,
                                       int stop_height, int tip,
                                       const struct wallet_rescan_report *r,
                                       bool identified, const uint8_t identity[32])
{
    zcl_mutex_lock(&w->cs);
    bool locked = identified && wallet_rescan_lock_scan_set(w);
    uint8_t current[32];
    if (locked && wallet_scan_identity_locked(w, current) &&
        memcmp(current, identity, sizeof(current)) == 0 &&
        wallet_readiness_get_locked(w).state != WALLET_READINESS_PENDING &&
        w->scan_retry.pending && start_height <= w->scan_retry.from &&
        stop_height >= tip && r->blocks_scanned == r->blocks_in_range &&
        r->shielded_txs_unscanned == 0 && w->sapling_keys.num_unscannable == 0) {
        if (strcmp(w->scan_retry.blocker, WALLET_BIRTHDAY_PENDING) == 0)
            w->initial_scan_floor = 0;
        memset(&w->scan_retry, 0, sizeof(w->scan_retry));
    }
    if (locked) {
        zcl_mutex_unlock(&w->sapling_keys.cs);
        zcl_mutex_unlock(&w->keystore.cs);
    }
    zcl_mutex_unlock(&w->cs);
}

int wallet_rescan_report(struct wallet *w, const struct active_chain *chain,
                         int start_height, int stop_height,
                         const char *datadir,
                         struct wallet_rescan_report *out)
{
    struct wallet_rescan_report local;
    struct wallet_rescan_report *r = out ? out : &local;
    memset(r, 0, sizeof(*r));
    r->coverage_ok = true;
    int64_t t0_ms = platform_time_monotonic_ms();

    if (!w || !chain) {
        r->coverage_ok = false;
        snprintf(r->blocker, sizeof(r->blocker), "RESCAN_NO_WALLET");
        /* LOG_ERR returns -1 — which it must, since every line below
         * dereferences both `w` and `chain`. */
        LOG_ERR("wallet", "rescan called with %s NULL",
                !w ? "wallet" : "chain");
    }

    uint8_t identity[32];
    bool identified = wallet_scan_identity(w, identity);
    int tip = active_chain_height(chain);
    if (stop_height < 0 || stop_height > tip)
        stop_height = tip;
    if (start_height < 0)
        start_height = 0;

    r->start_height = start_height;
    r->stop_height = stop_height;
    r->sapling_key_count = w->sapling_keys.num_keys;

    if (start_height > stop_height)
        return 0;

    r->blocks_in_range = (int64_t)stop_height - start_height + 1;

    LOG_INFO("wallet", "Rescanning blocks %d to %d...", start_height, stop_height);
    int64_t t_start = GetTime();
    int total_found = 0;
    int last_log = start_height;

    /* Re-base stored depths, then measure every depth the scan computes
     * from stop_height so wallet_sync_transaction is correct. */
    wallet_rescan_rebase_depths(w, stop_height);
    w->best_block_height = stop_height;

    for (int h = start_height; h <= stop_height; h++) {
        struct block_index *pindex = active_chain_at(chain, h);
        if (!pindex) {
            r->blocks_no_index++;
            continue;
        }
        r->blocks_indexed++;

        total_found += wallet_scan_one_block(w, pindex, datadir, r);

        if (h - last_log >= 10000) {
            LOG_INFO("wallet", "rescan progress: height %d / %d (%.1f%%)",
                     h, stop_height,
                     100.0 * (h - start_height) / (stop_height - start_height + 1));
            last_log = h;
        }
    }

    struct block_index *final_tip = active_chain_at(chain, stop_height);
    if (final_tip) {
        w->best_block = final_tip;
        w->best_block_height = stop_height;
    }

    wallet_rescan_classify(r);
    #ifdef ZCL_TESTING
    wallet_rescan_run_before_clear();
    #endif
    wallet_rescan_clear_marker(w, start_height, stop_height, tip, r, identified, identity);

    int64_t elapsed = GetTime() - t_start;
    LOG_INFO("wallet",  // wallet-log-ok:note-count
             "Rescan complete: %d..%d, %"PRId64" of %"PRId64" indexed blocks read "
             "in %"PRId64"s, %"PRId64" outputs + %"PRId64" shielded notes found "
             "(%"PRId64" missing body, %"PRId64" unreadable, %"PRId64" unindexed).",
             start_height, stop_height, r->blocks_scanned, r->blocks_indexed,
             elapsed, r->outputs_found, r->shielded_notes_found,
             r->blocks_missing_data, r->blocks_read_failed, r->blocks_no_index);

    if (r->shielded_scan_skipped)
        LOG_WARN("wallet",
                 "Rescan left %"PRId64" shielded transaction(s) untried: the wallet "
                 "holds no Sapling key. Any shielded funds in %d..%d were NOT "
                 "searched for — import the Sapling key, then rescan again.",
                 r->shielded_txs_unscanned, start_height, stop_height);

    if (!r->coverage_ok)
        LOG_ERROR("wallet",  // wallet-log-ok:note-count
                  "%s: rescan of %d..%d read only %"PRId64" of %"PRId64" indexed "
                  "blocks (%"PRId64" have no block body on this node). The result "
                  "(%"PRId64" outputs, %"PRId64" notes) does NOT mean the wallet is "
                  "empty — this node cannot see those blocks' transactions.",
                  r->blocker, start_height, stop_height, r->blocks_scanned,
                  r->blocks_indexed, r->blocks_missing_data + r->blocks_read_failed,
                  r->outputs_found, r->shielded_notes_found);

    wallet_rescan_log_done(r, start_height, stop_height, t0_ms);

    return total_found;
}

int wallet_scanned_through_height(const struct wallet *w)
{
    if (!w)
        return -1;
    if (w->scan_retry.pending && w->scan_retry.from - 1 < w->best_block_height)
        return w->scan_retry.from - 1;
    return w->best_block_height;
}

int wallet_read_scanned_through_height(struct wallet *w)
{
    if (!w)
        return -1;
    zcl_mutex_lock(&w->cs);
    int through = wallet_scanned_through_height(w);
    zcl_mutex_unlock(&w->cs);
    return through;
}

int wallet_rescan(struct wallet *w, const struct active_chain *chain,
                  int start_height, int stop_height, const char *datadir)
{
    return wallet_rescan_report(w, chain, start_height, stop_height,
                                datadir, NULL);
}

bool wallet_note_scan_gap_locked(struct wallet *w, int from)
{
    if (!w || w->scan_retry.pending)
        return false;
    w->scan_retry.pending = true;
    w->scan_retry.from = from < 0 ? 0 : from;
    w->scan_retry.since = GetTime();
    snprintf(w->scan_retry.blocker, sizeof(w->scan_retry.blocker), "%s",
             WALLET_TIP_GAP);
    return true;
}
