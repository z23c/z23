/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Reorg-safe wallet projection rollback for one disconnected block. */

#include "controllers/sync_controller.h"
#include "sync_controller_internal.h"
#include "models/db_txn.h"
#include "models/tx_index.h"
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
    /* A release pass ends only the transactions the mempool refused for
     * good; every other one stays pending with its reservations. */
    const bool *refused;
    enum db_wallet_tx_place *places;
    bool *skips;
    const uint8_t *displaced_hash;
    bool ok;
    int height;
};

static bool wallet_disconnect_block_ctx_invalid(
    struct node_db *ndb, struct wallet_disconnect_block_ctx *ctx)
{
    return !ndb || !ndb->open || !ctx || !ctx->blk ||
           (!ctx->keep_pending && !ctx->refused);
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

static bool wallet_disconnect_tx_stays_pending(
    const struct wallet_disconnect_block_ctx *ctx, size_t i)
{
    if (transaction_is_coinbase(&ctx->blk->vtx[i])) return false;
    if (ctx->refused) return !ctx->refused[i];
    return ctx->keep_pending[i];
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

/* True when this pass has nothing to change for transaction i: it is
 * recorded at another block, or an earlier pass already unconfirmed it and
 * this is not the release pass that may still have to end it. */
static bool wallet_disconnect_skipped(
    const struct wallet_disconnect_block_ctx *ctx, size_t i)
{
    if (ctx->places[i] == DB_WALLET_TX_PLACE_OTHER_BLOCK) return true;
    return ctx->places[i] == DB_WALLET_TX_PLACE_UNCONFIRMED && !ctx->refused;
}

/* True when only rows stamped with this block's height may be removed: the
 * transaction has no row, or its row was already unconfirmed. */
static bool wallet_disconnect_height_only(
    const struct wallet_disconnect_block_ctx *ctx, size_t i)
{
    return ctx->places[i] == DB_WALLET_TX_PLACE_UNCONFIRMED ||
           ctx->places[i] == DB_WALLET_TX_PLACE_ABSENT;
}

static bool wallet_disconnect_one(struct node_db *ndb,
    struct wallet_disconnect_block_ctx *ctx, size_t i, bool *ended)
{
    const struct transaction *tx = &ctx->blk->vtx[i];
    bool found = false;
    if (ended) *ended = false;
    if (ctx->skips[i])
        return true;
    if (wallet_disconnect_outputs_retract_failed(ndb, tx,
            wallet_disconnect_height_only(ctx, i), ctx->height))
        LOG_FAIL("sync", "wallet disconnect output retract failed tx=%zu", i);
    bool pending = wallet_disconnect_tx_stays_pending(ctx, i);
    if (!pending &&
        wallet_disconnect_reservations_release_failed(ndb, tx))
        LOG_FAIL("sync", "wallet disconnect reservation release failed tx=%zu", i);
    if (!db_wallet_tx_mark_unconfirmed(ndb, tx->hash.data, &found))
        LOG_FAIL("sync", "wallet disconnect unconfirm failed tx=%zu", i);
    if (!pending && wallet_disconnect_found_tx_delete_failed(ndb, tx, found))
        LOG_FAIL("sync", "wallet disconnect delete failed tx=%zu", i);
    if (ended) *ended = true;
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

static bool wallet_disconnect_plan_error(struct wallet_disconnect_block_ctx *ctx,
                                          size_t ref, const char *cause)
{
    struct uint256 hash;
    memcpy(hash.data, ctx->displaced_hash, 32);
    char hex[65];
    uint256_get_hex(&hash, hex);
    LOG_FAIL("sync", "wallet disconnect block=%s h=%d ref=%zu: %s",
             hex, ctx->height, ref, cause);
}

static bool wallet_disconnect_plan_one(struct node_db *ndb,
    struct wallet_disconnect_block_ctx *ctx, size_t i, size_t ref)
{
    const struct transaction *tx = &ctx->blk->vtx[i];
    ctx->places[i] = db_wallet_tx_place_at_block(
        ndb, tx->hash.data, ctx->displaced_hash);
    if (ctx->places[i] == DB_WALLET_TX_PLACE_ERROR)
        return wallet_disconnect_plan_error(ctx, ref, "placement read failed");
    ctx->skips[i] = wallet_disconnect_skipped(ctx, i);
    if (ctx->places[i] == DB_WALLET_TX_PLACE_ABSENT) {
        struct db_tx_index row = {0};
        bool present = false;
        if (!db_tx_find_checked(ndb, tx->hash.data, &row, &present))
            return wallet_disconnect_plan_error(ctx, ref, "projection read failed");
        if (present && memcmp(row.block_hash, ctx->displaced_hash, 32) != 0) {
            ctx->skips[i] = true;
            LOG_INFO("sync", "wallet disconnect preserves transaction at another block tx=%zu", ref);
        }
    }
    return true;
}

static bool wallet_disconnect_read_places(struct node_db *ndb,
                                          struct wallet_disconnect_block_ctx *ctx)
{
    for (size_t i = 0; i < ctx->blk->num_vtx; i++)
        if (!wallet_disconnect_plan_one(ndb, ctx, i, i))
            return false; /* raw-return-ok:callee logged */
    return true;
}

/* Placement and tx-index decisions precede all writes. Model reads, prepares,
 * binds and allocations can still fail after saves: node-db rows (and release
 * ended[]) roll back, but wallet-view seen events do not (EV-1). The derived
 * view may show a released output or an unconfirmed transaction until retry
 * re-emits; boot_recover_wallet_projection re-emits UTXOs, not transactions.
 * Canonical wallet tables remain atomic per call. */
static bool wallet_disconnect_block_apply(struct node_db *ndb,
                                          struct wallet_disconnect_block_ctx *ctx)
{
    size_t count = ctx->blk->num_vtx;
    ctx->places = zcl_calloc(count ? count : 1, sizeof(*ctx->places),
                             "wallet disconnect transaction placements");
    if (!ctx->places) return false; /* raw-return-ok:allocation logged */
    ctx->skips = zcl_calloc(count ? count : 1, sizeof(*ctx->skips),
                            "wallet disconnect transaction decisions");
    if (!ctx->skips) {
        free(ctx->places);
        ctx->places = NULL;
        return false; /* raw-return-ok:allocation logged */
    }
    bool ok = wallet_disconnect_read_places(ndb, ctx);
    if (ok && !ctx->refused) ok = wallet_disconnect_clear_witnesses(ndb, ctx);
    for (size_t i = 0; ok && i < count; i++) {
        if (ctx->refused && !ctx->refused[i]) continue;
        ok = wallet_disconnect_one(ndb, ctx, i, NULL);
    }
    free(ctx->places);
    free(ctx->skips);
    ctx->places = NULL;
    ctx->skips = NULL;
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

    if (!wallet_disconnect_block_apply(ndb, ctx))
        LOG_FAIL("sync", "wallet disconnect block apply failed h=%d", ctx->height);
    if (!(ctx->ok = db_txn_commit(txn)))
        LOG_FAIL("sync", "wallet disconnect transaction commit failed");
    return true;
}

bool node_db_sync_wallet_disconnect_block(struct node_db *ndb,
                                           const struct block *blk,
                                           const bool *keep_pending,
                                           int height,
                                           const uint8_t displaced_hash[32])
{
    struct wallet_disconnect_block_ctx ctx = {
        .blk = blk, .keep_pending = keep_pending, .ok = false,
        .height = height, .displaced_hash = displaced_hash,
    };
    if (!ndb || !ndb->open || !blk || !keep_pending || !displaced_hash)
        LOG_FAIL("sync", "wallet disconnect block: invalid arguments");
    return sync_run_write(ndb, wallet_disconnect_block_write, &ctx) && ctx.ok;
}

struct wallet_release_segment_ctx {
    const struct wallet_reorg_release_ref *refs;
    size_t count;
    bool *ended;
    struct wallet_release_plan *plans;
};

struct wallet_release_plan {
    enum db_wallet_tx_place place;
    bool skip;
};

static bool wallet_release_plan_one(struct node_db *ndb,
    const struct wallet_reorg_release_ref *ref, size_t index,
    struct wallet_release_plan *plan)
{
    struct transaction tx = {0};
    memcpy(tx.hash.data, ref->txid, 32);
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool refused = true;
    struct wallet_disconnect_block_ctx ctx = {
        .blk = &block, .refused = &refused, .places = &plan->place, .skips = &plan->skip,
        .height = ref->height, .displaced_hash = ref->displaced_hash,
    };
    return wallet_disconnect_plan_one(ndb, &ctx, 0, index);
}

static bool wallet_release_one(struct node_db *ndb,
    const struct wallet_reorg_release_ref *ref, struct wallet_release_plan *plan,
    bool *ended, size_t index)
{
    struct transaction tx = {0};
    memcpy(tx.hash.data, ref->txid, 32);
    struct block block = {.vtx = &tx, .num_vtx = 1};
    bool refused = true;
    struct wallet_disconnect_block_ctx ctx = {
        .blk = &block, .refused = &refused, .places = &plan->place, .skips = &plan->skip,
        .height = ref->height, .displaced_hash = ref->displaced_hash,
    };
    if (!wallet_disconnect_one(ndb, &ctx, 0, ended))
        return wallet_disconnect_plan_error(&ctx, index, "transaction release failed");
    return true;
}

/* A crash after this commit but before record deletion may retry a now-ended
 * transaction; a later admission has the same end state as peer re-relay. */
/* Placement and tx-index decisions precede all writes. Model reads, prepares,
 * binds and allocations can still fail after saves: node-db rows and ended[]
 * roll back, but wallet-view seen events do not (EV-1). The derived view may
 * show a released output or an unconfirmed transaction until retry re-emits;
 * boot_recover_wallet_projection re-emits UTXOs, not transaction rows.
 * Canonical wallet tables remain atomic per call. */
static bool wallet_release_segment_write(struct node_db *ndb, void *opaque)
{
    struct wallet_release_segment_ctx *ctx = opaque;
    if (wallet_disconnect_batch_flush_failed(ndb))
        LOG_FAIL("sync", "wallet release segment: batch flush failed");
    DB_TXN_SCOPE(txn, ndb, "wallet.release_segment");
    if (!txn) LOG_FAIL("sync", "wallet release segment: transaction begin failed");
    for (size_t i = 0; i < ctx->count; i++)
        if (!wallet_release_plan_one(ndb, &ctx->refs[i], i, &ctx->plans[i]))
            return false; /* raw-return-ok:callee logged */
    for (size_t i = 0; i < ctx->count; i++)
        if (!wallet_release_one(ndb, &ctx->refs[i], &ctx->plans[i], &ctx->ended[i], i))
            return false; /* raw-return-ok:callee logged */
    if (!db_txn_commit(txn))
        LOG_FAIL("sync", "wallet release segment: transaction commit failed");
    return true;
}

bool node_db_sync_wallet_release_segment(struct node_db *ndb,
    const struct wallet_reorg_release_ref *refs, size_t count, bool *ended)
{
    if (!ndb || !ndb->open || (count && (!refs || !ended)))
        LOG_FAIL("sync", "wallet release segment: invalid arguments");
    if (!count) return true;
    memset(ended, 0, count * sizeof(*ended));
    bool *result = zcl_calloc(count, sizeof(*result), "wallet release results");
    if (!result) return false; /* raw-return-ok:allocation logged */
    struct wallet_release_plan *plans = zcl_calloc(count, sizeof(*plans), "wallet release plans");
    if (!plans) {
        free(result);
        return false; /* raw-return-ok:allocation logged */
    }
    struct wallet_release_segment_ctx ctx = {
        .refs = refs, .count = count, .ended = result, .plans = plans};
    bool ok = sync_run_write(ndb, wallet_release_segment_write, &ctx);
    if (ok) memcpy(ended, result, count * sizeof(*ended));
    free(plans);
    free(result);
    return ok;
}
