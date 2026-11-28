/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Reorg-safe wallet projection rollback for one disconnected block. */

#include "controllers/sync_controller.h"
#include "sync_controller_internal.h"
#include "models/db_txn.h"
#include "models/wallet_tx.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include <stdlib.h>
#include <string.h>

struct wallet_disconnect_block_ctx {
    const struct block *blk;
    const bool *keep_pending;
    const enum db_wallet_tx_place *places;
    bool ok;
    int height;
};

static bool wallet_disconnect_block_ctx_invalid(
    struct node_db *ndb, struct wallet_disconnect_block_ctx *ctx)
{
    return !ndb || !ndb->open || !ctx || !ctx->blk || !ctx->keep_pending;
}

static bool wallet_disconnect_batch_flush_failed(struct node_db *ndb)
{
    return ndb->sync_in_batch && !node_db_sync_flush(ndb);
}

static bool wallet_disconnect_outputs_retract_failed(
    struct node_db *ndb, const struct transaction *tx,
    bool height_only, int height)
{
    if (height_only)
        return !db_wallet_utxo_delete_for_tx_at_height(ndb, tx->hash.data, height) ||
               !db_sapling_note_delete_for_tx_at_height(ndb, tx->hash.data, height);
    return !db_wallet_utxo_delete_for_tx(ndb, tx->hash.data) ||
           !db_sapling_note_delete_for_tx(ndb, tx->hash.data);
}

static bool wallet_disconnect_tx_stays_pending(bool keep_pending,
                                               const struct transaction *tx)
{
    return keep_pending && !transaction_is_coinbase(tx);
}

static bool wallet_disconnect_reservations_release_failed(
    struct node_db *ndb, const struct transaction *tx)
{
    return !db_wallet_utxo_release_spent_by(ndb, tx->hash.data) ||
           !db_sapling_note_release_reservation(ndb, tx->hash.data);
}

static bool wallet_disconnect_found_tx_delete_failed(
    struct node_db *ndb, const struct transaction *tx, bool found)
{
    return found && !db_wallet_tx_delete(ndb, tx->hash.data);
}

static bool wallet_disconnect_one(struct node_db *ndb,
    struct wallet_disconnect_block_ctx *ctx, size_t i)
{
    const struct transaction *tx = &ctx->blk->vtx[i];
    bool found = false;
    if (ctx->places && ctx->places[i] == DB_WALLET_TX_PLACE_ERROR)
        LOG_FAIL("sync", "wallet disconnect lookup failed tx=%zu", i);
    if (ctx->places && ctx->places[i] == DB_WALLET_TX_PLACE_OTHER_BLOCK)
        return true;
    bool height_only = ctx->places && ctx->places[i] == DB_WALLET_TX_PLACE_ABSENT;
    if (wallet_disconnect_outputs_retract_failed(ndb, tx, height_only, ctx->height))
        LOG_FAIL("sync", "wallet disconnect output retract failed tx=%zu", i);
    bool guarded = ctx->places &&
        ctx->places[i] == DB_WALLET_TX_PLACE_THIS_BLOCK;
    bool pending = wallet_disconnect_tx_stays_pending(ctx->keep_pending[i], tx);
    if ((guarded || !pending) &&
        wallet_disconnect_reservations_release_failed(ndb, tx))
        LOG_FAIL("sync", "wallet disconnect reservation release failed tx=%zu", i);
    if (!db_wallet_tx_mark_unconfirmed(ndb, tx->hash.data, &found))
        LOG_FAIL("sync", "wallet disconnect unconfirm failed tx=%zu", i);
    if (!pending && wallet_disconnect_found_tx_delete_failed(ndb, tx, found))
        LOG_FAIL("sync", "wallet disconnect delete failed tx=%zu", i);
    return true;
}

static int wallet_disconnect_txid_compare(const void *a, const void *b)
{
    return memcmp(((const struct db_wallet_txid_ref *)a)->txid,
                  ((const struct db_wallet_txid_ref *)b)->txid, 32);
}

static bool wallet_disconnect_clear_witnesses(
    struct node_db *ndb, struct wallet_disconnect_block_ctx *ctx)
{
    if (!ctx->places) return db_sapling_note_clear_witnesses_from(ndb, ctx->height);
    size_t count = 0;
    for (size_t i = 0; i < ctx->blk->num_vtx; i++) {
        if (ctx->places[i] == DB_WALLET_TX_PLACE_ERROR)
            LOG_FAIL("sync", "wallet disconnect witness guard failed tx=%zu", i);
        if (ctx->places[i] != DB_WALLET_TX_PLACE_THIS_BLOCK) count++;
    }
    if (!count) return db_sapling_note_clear_witnesses_from(ndb, ctx->height);
    struct db_wallet_txid_ref *excluded = zcl_calloc(
        count, sizeof(*excluded), "wallet disconnect witness exclusions");
    if (!excluded) return false; /* raw-return-ok:allocation logged */
    size_t n = 0;
    for (size_t i = 0; i < ctx->blk->num_vtx; i++)
        if (ctx->places[i] != DB_WALLET_TX_PLACE_THIS_BLOCK)
            memcpy(excluded[n++].txid, ctx->blk->vtx[i].hash.data, 32);
    qsort(excluded, count, sizeof(*excluded), wallet_disconnect_txid_compare);
    bool ok = db_sapling_note_clear_witnesses_from_except(
        ndb, ctx->height, excluded, count);
    free(excluded);
    return ok;
}

static bool wallet_disconnect_block_write(struct node_db *ndb, void *opaque)
{
    struct wallet_disconnect_block_ctx *ctx = opaque;
    if (wallet_disconnect_block_ctx_invalid(ndb, ctx))
        LOG_FAIL("sync", "wallet disconnect block: invalid context");
    if (wallet_disconnect_batch_flush_failed(ndb))
        LOG_FAIL("sync", "wallet disconnect block: pending batch flush failed");
    DB_TXN_SCOPE(txn, ndb, "wallet.disconnect_block");
    if (!txn)
        LOG_FAIL("sync", "wallet disconnect block: transaction begin failed");

    /* Witnesses that already contain this block (or a later one) describe a
     * chain that no longer exists; the tip path rebuilds them. */
    if (!wallet_disconnect_clear_witnesses(ndb, ctx))
        LOG_FAIL("sync", "wallet disconnect witness clear failed h=%d",
                 ctx->height);
    for (size_t i = 0; i < ctx->blk->num_vtx; i++) {
        /* Outputs from the losing block are no longer confirmed money;
         * reconnect recreates them idempotently. */
        if (!wallet_disconnect_one(ndb, ctx, i))
            return false; /* raw-return-ok:callee logged */
    }
    if (!(ctx->ok = db_txn_commit(txn)))
        LOG_FAIL("sync", "wallet disconnect transaction commit failed");
    return true;
}

bool node_db_sync_wallet_disconnect_block(struct node_db *ndb,
                                           const struct block *blk,
                                           const bool *keep_pending,
                                           int height,
                                           const enum db_wallet_tx_place *places)
{
    struct wallet_disconnect_block_ctx ctx = {
        .blk = blk, .keep_pending = keep_pending, .ok = false,
        .height = height, .places = places,
    };
    if (!ndb || !ndb->open || !blk || !keep_pending)
        LOG_FAIL("sync", "wallet disconnect block: invalid arguments");
    return sync_run_write(ndb, wallet_disconnect_block_write, &ctx) && ctx.ok;
}
