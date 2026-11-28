/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Boot tip-publication hooks — the process_block -> chain-state seam.
 *
 * When the validation engine publishes a new active tip (or clears it on a
 * disconnect-past-genesis), it calls these hooks, which route through the
 * chain_evidence_controller when evidence is present, else the chain_state
 * repository (csr) single-writer. boot_register_process_block_hooks() wires
 * them — plus the gap-fill kick — into process_block during app_init_services.
 *
 * These are pure adapters: every input arrives by parameter, so the file owns
 * no shared boot state. boot_internal.h supplies boot_svc_ctx + the main_state
 * and coins types; the rest come from the service/validation headers below.
 */

#include "config/boot_internal.h"
#include "config/db_service.h"
#include "validation/accept_to_mempool.h"
#include "validation/process_block.h"
#include "validation/process_block_invalidate.h"
#include "storage/disk_block_io.h"
#include "services/chain_state_service.h"
#include "services/chain_evidence_authority_service.h"
#include "services/chain_tip.h"          /* chain_set_active_tip, TIP_FROM_* (ZCL_TESTING paths) */
#include "services/node_db_catchup_service.h"
#include "services/gap_fill_service.h"
#include "validation/mirror_consensus.h"
#include "controllers/sync_controller.h"
#include "models/wallet_tx.h"
#include "jobs/tip_finalize_wallet_reconcile.h"
#include "jobs/utxo_reorg_reconcile.h"
#include "util/log_macros.h"
#include "util/log_throttle.h"
#include "util/safe_alloc.h"
#include "util/util.h"  /* GetDataDir(true): net-specific block body root */
#include "platform/time_compat.h"

#include <stdlib.h>
#include <limits.h>

#ifdef ZCL_TESTING
static size_t g_test_live_retracts, g_test_segment_releases, g_test_unguarded_restores;
void boot_reorg_trace_reset_for_test(void)
{
    g_test_live_retracts = g_test_segment_releases = g_test_unguarded_restores = 0;
}
void boot_reorg_trace_read_for_test(size_t *live, size_t *release, size_t *unguarded)
{
    *live = g_test_live_retracts;
    *release = g_test_segment_releases;
    *unguarded = g_test_unguarded_restores;
}
static void (*g_reorg_observer)(int, bool, void *);
static void *g_reorg_observer_ctx;
void boot_reorg_observer_set_for_test(void (*fn)(int, bool, void *), void *ctx)
{
    g_reorg_observer = fn;
    g_reorg_observer_ctx = ctx;
}
void boot_reorg_observe_for_test(int event, bool relay)
{
    if (g_reorg_observer) g_reorg_observer(event, relay, g_reorg_observer_ctx);
}

/* Tests script the re-admission verdict to reach the admitted and the
 * refused end states without a consensus-valid block body. */
static enum mempool_accept_result (*g_admit_for_test)(
    const struct transaction *tx, void *ctx);
static void *g_admit_for_test_ctx;
void boot_restore_admit_set_for_test(
    enum mempool_accept_result (*fn)(const struct transaction *, void *),
    void *ctx)
{
    g_admit_for_test = fn;
    g_admit_for_test_ctx = ctx;
}
#endif

static void boot_gap_fill_kick(void *ctx)
{
    (void)ctx;
    gap_fill_kick();
}

static void boot_restore_result_reset(
    struct process_block_mempool_restore_result *out)
{
    if (out)
        memset(out, 0, sizeof(*out));
}

/* Net-specific block body root, falling back to the configured datadir. */
static const char *boot_restore_body_datadir(
    const struct boot_svc_ctx *svc, char *net_datadir, size_t size)
{
    GetDataDir(true, net_datadir, size);
    return net_datadir[0] ? net_datadir : svc->datadir;
}

static bool boot_restore_args_valid(
    const struct boot_svc_ctx *svc,
    const struct block_index *first_disconnected,
    const struct block_index *old_active_tip,
    enum process_block_mempool_segment_action action)
{
    return svc && svc->mempool && svc->coins_tip && svc->state &&
           svc->params && svc->datadir && first_disconnected &&
           old_active_tip && first_disconnected->phashBlock &&
           old_active_tip->nHeight >= first_disconnected->nHeight &&
           (action == PROCESS_BLOCK_MEMPOOL_RESTORE_DISCONNECTED ||
            action == PROCESS_BLOCK_MEMPOOL_REMOVE_RECONNECTED);
}

/* Build the active-path array [first_disconnected .. old_active_tip] or return
 * NULL (freeing it) when the segment identity proof fails. */
static struct block_index **boot_restore_build_path(
    struct block_index *first_disconnected,
    struct block_index *old_active_tip,
    int depth)
{
    struct block_index **path = zcl_malloc(
        (size_t)depth * sizeof(*path), "invalidate_mempool_path");
    if (!path)
        return NULL;

    struct block_index *walk = old_active_tip;
    for (int i = depth - 1; i >= 0; i--) {
        if (!walk || walk->nHeight != first_disconnected->nHeight + i) {
            free(path);
            return NULL;
        }
        path[i] = walk;
        walk = walk->pprev;
    }
    if (!path[0]->phashBlock ||
        !uint256_eq(path[0]->phashBlock, first_disconnected->phashBlock)) {
        free(path);
        return NULL;
    }
    return path;
}

static bool boot_restore_read_block(
    struct boot_svc_ctx *svc,
    struct block_index *path_index,
    const char *body_datadir,
    struct block *blk,
    struct process_block_mempool_restore_result *out)
{
    /* chain[] may name a bodiless snapshot/header twin.  The block map is
     * the durable body/status owner for this exact hash; resolve through
     * it before pread, while retaining the active path only as the segment
     * identity proof above. */
    struct block_index *body_index = path_index->phashBlock
        ? block_map_find(&svc->state->map_block_index,
                         path_index->phashBlock)
        : NULL;
    if (!body_index)
        body_index = path_index;
    block_init(blk);
    if (!read_block_from_disk_index_pread(blk, body_index, body_datadir))
        return false;
    if (out)
        out->blocks_read++;
    return true;
}

static void boot_restore_invalidate_block_coins(
    struct boot_svc_ctx *svc, struct block *blk)
{
    /* The reducer inverse changed these exact coins without passing
     * through coins_view_cache::batch_write.  Drop stale cache entries
     * before the ordinary admission gate proves inputs against coins_kv. */
    for (size_t t = 0; t < blk->num_vtx; t++) {
        struct transaction *tx = &blk->vtx[t];
        (void)coins_view_cache_invalidate(svc->coins_tip, &tx->hash);
        if (!transaction_is_coinbase(tx)) {
            for (size_t v = 0; v < tx->num_vin; v++)
                (void)coins_view_cache_invalidate(
                    svc->coins_tip, &tx->vin[v].prevout.hash);
        }
    }
}

static void boot_restore_remove_reconnected(
    struct boot_svc_ctx *svc,
    struct block *blk,
    const struct block_index *path_index,
    struct process_block_mempool_restore_result *out)
{
    for (size_t t = 0; t < blk->num_vtx; t++) {
        struct transaction *tx = &blk->vtx[t];
        if (transaction_is_coinbase(tx))
            continue;
        if (out) {
            out->txs_attempted++;
            if (tx_mempool_exists(svc->mempool, &tx->hash))
                out->txs_removed++;
        }
    }
    tx_mempool_remove_for_block(svc->mempool, blk->vtx, blk->num_vtx,
                                (unsigned int)path_index->nHeight);
}

/* True when there is no wallet or the wallet reconcile succeeded. */
static bool boot_restore_wallet_reconcile(
    struct boot_svc_ctx *svc, struct block_index *path_index)
{
    return !svc->wallet || tip_finalize_run_wallet_reconcile(path_index);
}

static bool boot_restore_alloc_flags(
    const struct block *blk, bool **flags, const char *what)
{
    *flags = zcl_calloc(blk->num_vtx, sizeof(**flags), what);
    return !(blk->num_vtx > 0 && !*flags);
}

static enum mempool_accept_result boot_restore_admit(
    struct boot_svc_ctx *svc, struct transaction *tx,
    char *detail, size_t detail_size)
{
#ifdef ZCL_TESTING
    if (g_admit_for_test) {
        memset(detail, 0, detail_size);
        return g_admit_for_test(tx, g_admit_for_test_ctx);
    }
#endif
    return accept_to_mempool_detailed(svc->mempool, svc->coins_tip,
                                      svc->state, svc->params, tx,
                                      detail, detail_size);
}

/* Try to re-admit one disconnected tx.  Returns true only when the mempool
 * refused it (result and detail are then filled for the caller to log). */
static bool boot_restore_accept_tx(
    struct boot_svc_ctx *svc,
    struct transaction *tx,
    bool *keep_pending,
    struct process_block_mempool_restore_result *out,
    char *detail, size_t detail_size,
    enum mempool_accept_result *ar_out, bool relay)
{
    if (transaction_is_coinbase(tx))
        return false;
    if (out)
        out->txs_attempted++;
    enum mempool_accept_result ar = boot_restore_admit(svc, tx,
                                                      detail, detail_size);
    *ar_out = ar;
    if (ar == MEMPOOL_ACCEPT_OK || ar == MEMPOOL_ACCEPT_DUPLICATE) {
        *keep_pending = true;
        if (out)
            out->txs_accepted++;
        if (relay && svc->connman) {
            connman_relay_transaction(svc->connman, &tx->hash);
            if (out)
                out->txs_relayed++;
        }
        return false;
    }
    if (ar == MEMPOOL_ACCEPT_UNVERIFIABLE || ar == MEMPOOL_ACCEPT_INTERNAL_ERROR) {
        *keep_pending = true;
        return true;
    }
    if (out)
        out->txs_rejected++;
    return true;
}

/* True when there is no live wallet or the retract succeeded. */
static bool boot_restore_wallet_retract_tx(
    struct boot_svc_ctx *svc, struct transaction *tx, bool keep_pending,
    enum db_wallet_tx_place place, int height, const uint8_t displaced_hash[32])
{
    if (!svc->wallet) return true;
#ifdef ZCL_TESTING
    g_test_live_retracts++;
#endif
    if (place != DB_WALLET_TX_PLACE_ABSENT)
        return wallet_disconnect_transaction(svc->wallet, tx, keep_pending, displaced_hash);
    uint32_t *indices = NULL;
    size_t count = 0;
    if (!db_sapling_note_indices_at_height(svc->node_db, tx->hash.data,
                                            height, &indices, &count))
        return false; /* raw-return-ok:model logs the failure */
    bool ok = wallet_disconnect_transaction_selected(svc->wallet, tx, keep_pending, displaced_hash,
                                                      indices, count);
    free(indices);
    return ok;
}

/* True when there is no node db or the durable retract succeeded. */
static bool boot_restore_node_db_retract(
    struct boot_svc_ctx *svc, struct block *blk, bool *keep_pending, int height,
    const uint8_t displaced_hash[32])
{
    return !svc->node_db ||
           node_db_sync_wallet_disconnect_block(
               svc->node_db, blk, keep_pending, height, displaced_hash);
}

static void boot_restore_rewind_wallet(
    struct boot_svc_ctx *svc,
    enum process_block_mempool_segment_action action,
    const struct block_index *first_disconnected)
{
    if (action == PROCESS_BLOCK_MEMPOOL_RESTORE_DISCONNECTED && svc->wallet)
        (void)wallet_rewind_confirmations(
            svc->wallet, first_disconnected->nHeight - 1);
}

static bool boot_restore_places(struct boot_svc_ctx *svc,
    const struct block *blk, const uint8_t *displaced_hash,
    enum db_wallet_tx_place **places)
{
    *places = NULL;
    if (!displaced_hash || !blk->num_vtx)
        return true;
    *places = zcl_calloc(blk->num_vtx, sizeof(**places),
                            "reorg wallet transaction decisions");
    if (!*places) return false; /* raw-return-ok:allocation logged */
    for (size_t t = 0; t < blk->num_vtx; t++)
        (*places)[t] = db_wallet_tx_place_at_block(
            svc->node_db, blk->vtx[t].hash.data, displaced_hash);
    return true;
}

static void boot_restore_accept_block(struct boot_svc_ctx *svc,
    struct block *blk, const struct block_index *index, bool *keep_pending,
    struct process_block_mempool_restore_result *out, bool *complete, bool relay,
    bool *durable_ok, bool *refused)
{
    for (size_t t = 0; t < blk->num_vtx; t++) {
        struct transaction *tx = &blk->vtx[t];
        char detail[96] = {0};
        enum mempool_accept_result ar = MEMPOOL_ACCEPT_OK;
        if (!boot_restore_accept_tx(svc, tx, &keep_pending[t], out,
                                    detail, sizeof(detail), &ar, relay))
            continue;
        if (ar == MEMPOOL_ACCEPT_UNVERIFIABLE || ar == MEMPOOL_ACCEPT_INTERNAL_ERROR) {
            static struct log_throttle throttle = LOG_THROTTLE_INIT;
            uint64_t repeats = 0;
            if (durable_ok) *durable_ok = false;
            *complete = false;
            if (log_throttle_should_emit(&throttle, 0, platform_time_wall_unix(),
                                         60, &repeats)) {
                char hash[65] = "(unknown)";
                if (index->phashBlock) uint256_get_hex(index->phashBlock, hash);
                LOG_WARN("validation", "reorg mempool admission unavailable block=%s h=%d result=%d; retrying",
                         hash, index->nHeight, (int)ar);
            }
            continue;
        }
        char txid[65];
        uint256_get_hex(&tx->hash, txid);
        *complete = false;
        if (refused) refused[t] = true;
        LOG_WARN("validation", "invalidate: disconnected tx mempool restore refused "
                 "h=%d txid=%s result=%d detail=%s",
                 index->nHeight, txid, (int)ar, detail[0] ? detail : "none");
    }
}

static void boot_restore_live_retract(
    struct boot_svc_ctx *svc, struct block *blk, struct block_index *index,
    bool *keep_pending, enum db_wallet_tx_place *places,
    bool *complete, bool *durable_ok, const uint8_t displaced_hash[32])
{
    for (size_t t = 0; t < blk->num_vtx; t++) {
        /* Recorded elsewhere, or already unconfirmed by an earlier pass. */
        if (places && (places[t] == DB_WALLET_TX_PLACE_OTHER_BLOCK ||
                       places[t] == DB_WALLET_TX_PLACE_UNCONFIRMED))
            continue;
        if (places && places[t] == DB_WALLET_TX_PLACE_ERROR) {
            LOG_WARN("validation", "reorg wallet lookup failed h=%d tx=%zu",
                     index->nHeight, t);
            *complete = false;
            if (durable_ok) *durable_ok = false;
            continue;
        }
        enum db_wallet_tx_place place = places ? places[t] : DB_WALLET_TX_PLACE_THIS_BLOCK;
        if (!boot_restore_wallet_retract_tx(svc, &blk->vtx[t], keep_pending[t],
                                             place, index->nHeight, displaced_hash)) {
            LOG_WARN("validation", "invalidate: live wallet retract failed h=%d tx=%zu",
                     index->nHeight, t);
            *complete = false;
            if (durable_ok) *durable_ok = false;
            if (places) places[t] = DB_WALLET_TX_PLACE_ERROR;
        }
    }
}

static void boot_restore_disconnect_transactions(
    struct boot_svc_ctx *svc, struct block *blk, struct block_index *index,
    bool *keep_pending, struct process_block_mempool_restore_result *out,
    bool *complete, bool *durable_ok, bool relay,
    const uint8_t *displaced_hash)
{
    enum db_wallet_tx_place *places = NULL;
    if (!boot_restore_places(svc, blk, displaced_hash, &places)) {
        *complete = false;
        if (durable_ok) *durable_ok = false;
        return;
    }
    if (displaced_hash) {
        for (size_t t = 0; t < blk->num_vtx; t++)
            keep_pending[t] = true;
    } else {
        boot_restore_accept_block(svc, blk, index, keep_pending, out,
                                  complete, relay, NULL, NULL);
    }
    struct uint256 block_hash;
    if (!displaced_hash) {
        if (index->phashBlock) displaced_hash = index->phashBlock->data;
        else {
            block_get_hash(blk, &block_hash);
            displaced_hash = block_hash.data;
        }
    }
    boot_restore_live_retract(svc, blk, index, keep_pending, places, complete, durable_ok, displaced_hash);
    if (!boot_restore_node_db_retract(svc, blk, keep_pending, index->nHeight, displaced_hash)) {
        LOG_WARN("validation", "invalidate: durable wallet retract failed h=%d",
                 index->nHeight);
        *complete = false;
        if (durable_ok) *durable_ok = false;
    }
    free(places);
}

static bool boot_restore_read_guarded(
    struct boot_svc_ctx *svc, struct block_index *index, const char *datadir,
    struct block *blk, struct process_block_mempool_restore_result *out,
    enum process_block_mempool_segment_action action, bool guarded)
{
    if (guarded && !index->phashBlock) {
        block_init(blk);
        LOG_FAIL("validation", "reorg reconcile missing block hash h=%d",
                 index->nHeight);
    }
    if (!boot_restore_read_block(svc, index, datadir, blk, out)) {
        static struct log_throttle throttle = LOG_THROTTLE_INIT;
        uint64_t repeats = 0;
        if (log_throttle_should_emit(&throttle, 0, platform_time_wall_unix(),
                                     60, &repeats)) {
            char hash[65] = "(unknown)";
            if (index->phashBlock) uint256_get_hex(index->phashBlock, hash);
            LOG_WARN("validation", "%s: unreadable displaced block=%s h=%d",
                     action == PROCESS_BLOCK_MEMPOOL_RESTORE_DISCONNECTED
                         ? "invalidate" : "reconsider", hash, index->nHeight);
        }
        return false; /* raw-return-ok:throttled failure logged */
    }
    return true;
}

struct boot_release_refs {
    struct wallet_reorg_release_ref *items;
    size_t count, capacity;
};

static bool boot_restore_append_ref(struct boot_release_refs *refs,
    const struct transaction *tx, const struct block_index *index)
{
    char hash[65];
    uint256_get_hex(index->phashBlock, hash);
    if (refs->count == refs->capacity) {
        if (refs->capacity > SIZE_MAX / 2 / sizeof(*refs->items))
            LOG_FAIL("validation", "reorg release block=%s h=%d: reference overflow", hash, index->nHeight);
        size_t capacity = refs->capacity ? refs->capacity * 2 : 8;
        void *items = zcl_realloc(refs->items, capacity * sizeof(*refs->items),
                                  "reorg release references");
        if (!items) LOG_FAIL("validation", "reorg release block=%s h=%d: reference allocation failed", hash, index->nHeight);
        refs->items = items;
        refs->capacity = capacity;
    }
    struct wallet_reorg_release_ref *ref = &refs->items[refs->count++];
    memcpy(ref->txid, tx->hash.data, 32);
    memcpy(ref->displaced_hash, index->phashBlock->data, 32);
    ref->height = index->nHeight;
    return true;
}

static bool boot_restore_collect_refused(struct boot_release_refs *refs,
    const struct block *blk, const struct block_index *index, const bool *refused)
{
    for (size_t t = 0; t < blk->num_vtx; t++)
        if (refused[t] && !boot_restore_append_ref(refs, &blk->vtx[t], index))
            return false; /* raw-return-ok:callee logged */
    return true;
}

/* Admit the transactions of one displaced block.  Returns false when the
 * block could not be read or its decisions could not be allocated, in which
 * case admission stops for the whole segment. */
static bool boot_restore_admit_block(
    struct boot_svc_ctx *svc, struct block_index *index, const char *datadir,
    struct process_block_mempool_restore_result *out, bool *complete,
    bool relay, bool *durable, struct boot_release_refs *refs)
{
    struct block blk;
    bool *keep_pending = NULL;
    bool *refused = NULL;
    bool read = boot_restore_read_guarded(svc, index, datadir, &blk, NULL,
            PROCESS_BLOCK_MEMPOOL_RESTORE_DISCONNECTED, true) &&
        boot_restore_alloc_flags(&blk, &refused, "reorg refused transactions");
    bool allocated = read &&
        boot_restore_alloc_flags(&blk, &keep_pending,
                                 "reorg wallet pending decisions");
    if (allocated) {
        boot_restore_accept_block(svc, &blk, index, keep_pending, out,
                                  complete, relay, durable, refused);
        allocated = boot_restore_collect_refused(refs, &blk, index, refused);
    }
    free(refused);
    free(keep_pending);
    block_free(&blk);
    return allocated; /* raw-return-ok:reader and allocator log the failure */
}

static bool boot_restore_release_refs(struct boot_svc_ctx *svc,
                                     const struct boot_release_refs *refs)
{
    if (!refs->count) return true;
    struct uint256 first;
    memcpy(first.data, refs->items[0].displaced_hash, 32);
    char hex[65];
    uint256_get_hex(&first, hex);
    if (!svc->node_db)
        LOG_FAIL("validation", "reorg release block=%s: node database unavailable", hex);
    bool *ended = zcl_calloc(refs->count, sizeof(*ended), "reorg release results");
    if (!ended) return false; /* raw-return-ok:allocation logged */
#ifdef ZCL_TESTING
    g_test_segment_releases++;
#endif
    bool ok = node_db_sync_wallet_release_segment(svc->node_db, refs->items,
                                                  refs->count, ended);
    for (size_t i = 0; ok && svc->wallet && i < refs->count; i++)
        if (ended[i])
            ok = wallet_disconnect_transaction_by_id(svc->wallet, refs->items[i].txid,
                                                      refs->items[i].displaced_hash);
    free(ended);
    if (!ok) LOG_WARN("validation", "reorg release block=%s: durable or live release failed", hex);
    return ok;
}

/* Only after the complete wallet/node-db pass may re-admission begin.  A
 * disconnected transaction keeps its reservations while it is pending; only
 * a final refusal ends it, and only once every admission in this pass has a
 * final answer (a retry admits again whatever is still pending). */
static bool boot_restore_adopted_mempool(
    struct boot_svc_ctx *svc, struct block_index **path, int depth,
    const char *datadir, struct process_block_mempool_restore_result *out,
    bool *complete, bool relay)
{
    bool durable = true;
    struct boot_release_refs refs = {0};
    for (int i = 0; i < depth; i++) {
        if (!boot_restore_admit_block(svc, path[i], datadir, out, complete,
                                      relay, &durable, &refs)) {
            durable = false;
            break;
        }
    }
    if (durable) durable = boot_restore_release_refs(svc, &refs);
    free(refs.items);
    return durable;
}
static bool boot_restore_one_block(
    struct boot_svc_ctx *svc, struct block_index *index, const char *datadir,
    enum process_block_mempool_segment_action action,
    struct process_block_mempool_restore_result *out, bool *complete,
    bool *durable_ok, bool relay, bool guarded)
{
    struct block blk;
    if (!boot_restore_read_guarded(svc, index, datadir, &blk, out, action, guarded)) {
        block_free(&blk);
        *complete = false;
        if (durable_ok) *durable_ok = false;
        return false;
    }
    boot_restore_invalidate_block_coins(svc, &blk);
    if (action == PROCESS_BLOCK_MEMPOOL_REMOVE_RECONNECTED) {
        boot_restore_remove_reconnected(svc, &blk, index, out);
        if (!boot_restore_wallet_reconcile(svc, index)) {
            LOG_WARN("validation", "reconsider: wallet reconciliation failed h=%d",
                     index->nHeight);
            *complete = false;
        }
    } else {
        bool *keep_pending;
        if (!boot_restore_alloc_flags(&blk, &keep_pending,
                                      "invalidate wallet pending decisions")) {
            block_free(&blk);
            *complete = false;
            if (durable_ok) *durable_ok = false;
            return false;
        }
        boot_restore_disconnect_transactions(svc, &blk, index, keep_pending,
            out, complete, durable_ok, relay, guarded ? index->phashBlock->data : NULL);
        free(keep_pending);
    }
    block_free(&blk);
    return true;
}

/* A body lost after this preflight can leave idempotent partial progress:
 * already-retracted entries are guarded on retry, and admitted transactions
 * are duplicates; the record remains pending. */
static bool boot_restore_preflight_segment(struct boot_svc_ctx *svc,
    struct block_index **path, int depth, const char *datadir,
    enum process_block_mempool_segment_action action)
{
    for (int i = 0; i < depth; i++) {
        struct block blk;
        bool ok = boot_restore_read_guarded(svc, path[i], datadir, &blk, NULL, action, true);
        block_free(&blk);
        if (!ok) return false; /* raw-return-ok:reader logged */
    }
    return true;
}

static bool boot_restore_preflight_if_guarded(struct boot_svc_ctx *svc,
    struct block_index **path, int depth, const char *datadir,
    enum process_block_mempool_segment_action action,
    const struct utxo_reorg_record *guard, bool *durable_ok)
{
    if (!guard || boot_restore_preflight_segment(svc, path, depth, datadir, action))
        return true;
    if (durable_ok) *durable_ok = false;
    return false; /* raw-return-ok:reader logged */
}

static bool boot_process_block_restore_mempool_impl(
    void *ctx,
    struct block_index *first_disconnected,
    struct block_index *old_active_tip,
    enum process_block_mempool_segment_action action,
    struct process_block_mempool_restore_result *out, bool *durable_ok,
    bool relay, const struct utxo_reorg_record *guard)
{
    struct boot_svc_ctx *svc = ctx;
    if (durable_ok) *durable_ok = false;
    boot_restore_result_reset(out);
    if (!boot_restore_args_valid(svc, first_disconnected, old_active_tip,
                                 action))
        return false;

    int depth = old_active_tip->nHeight - first_disconnected->nHeight + 1;
    struct block_index **path = boot_restore_build_path(
        first_disconnected, old_active_tip, depth);
    if (!path)
        return false;

    if (durable_ok) *durable_ok = true;
    bool complete = true;
    char net_datadir[2048] = {0};
    const char *body_datadir = boot_restore_body_datadir(
        svc, net_datadir, sizeof(net_datadir));
    if (!boot_restore_preflight_if_guarded(svc, path, depth, body_datadir,
                                           action, guard, durable_ok)) {
        free(path);
        return false; /* raw-return-ok:reader logged */
    }
    for (int i = 0; i < depth; i++) {
        if (!boot_restore_one_block(svc, path[i], body_datadir, action, out,
                                    &complete, durable_ok, relay, guard != NULL))
            break;
    }
    if (!guard || !durable_ok || *durable_ok)
        boot_restore_rewind_wallet(svc, action, first_disconnected);
    if (guard && durable_ok && *durable_ok &&
        !boot_restore_adopted_mempool(svc, path, depth, body_datadir,
                                      out, &complete, relay))
        *durable_ok = false;
    free(path);
    return complete;
}

static bool boot_process_block_restore_mempool(
    void *ctx, struct block_index *first, struct block_index *last,
    enum process_block_mempool_segment_action action,
    struct process_block_mempool_restore_result *out)
{
#ifdef ZCL_TESTING
    g_test_unguarded_restores++;
#endif
    return boot_process_block_restore_mempool_impl(ctx, first, last, action,
                                                   out, NULL, true, NULL);
}

struct boot_projection_unwind {
    const char *datadir;
    const struct block_index *fork;
    struct block_index **path;
    int depth;
    bool deferred;
    bool ok;
};

static bool boot_projection_unwind_write(struct node_db *ndb, void *opaque)
{
    struct boot_projection_unwind *work = opaque;
    /* A catchup job may service ordinary queued jobs between batches while
     * retaining its old walk state. It must finish before this rewind. */
    if (node_db_catchup_service_active()) {
        work->deferred = true;
        return true;
    }
    work->ok = node_db_catchup_unwind_known_fork(
        ndb, work->datadir, work->fork, work->path, work->depth, &work->deferred);
    return true; /* work->ok and deferred carry the unwind outcome */
}

static bool boot_projection_run_write(struct boot_svc_ctx *svc,
                                      struct boot_projection_unwind *work)
{
    struct db_service *dbsvc = boot_db_service(svc);
    if (dbsvc && db_service_is_started(dbsvc) &&
        db_service_node_db(dbsvc) == svc->node_db) {
        if (!db_service_run_write(dbsvc, boot_projection_unwind_write, work)) {
            LOG_WARN("validation", "reorg projection write lane unavailable; retrying");
            work->deferred = true;
        }
    } else {
        (void)boot_projection_unwind_write(svc->node_db, work);
    }
    return !work->deferred;
}

/* Run the projection unwind synchronously before wallet/mempool work. Only
 * guard/transaction contention defers custody; other errors keep the existing
 * explorer failure policy. No guard remains held after this call returns. */
static bool boot_reconcile_projection(struct boot_svc_ctx *svc,
                                      const struct utxo_reorg_record *record,
                                      struct block_index *first,
                                      struct block_index *last)
{
    int64_t depth64 = (int64_t)record->last_height - record->first_height + 1;
    if (depth64 < 1 || depth64 > INT_MAX) {
        LOG_WARN("validation", "reorg projection path invalid fork=%d depth=%lld",
                 record->fork_height, (long long)depth64);
        return true;
    }
    struct block_index **path = boot_restore_build_path(first, last, (int)depth64);
    if (!path) {
        LOG_WARN("validation", "reorg projection path unavailable fork=%d depth=%lld",
                 record->fork_height, (long long)depth64);
        return true;
    }
    const struct block_index *fork = first->pprev;
    char net_datadir[2048] = {0};
    const char *datadir = boot_restore_body_datadir(svc, net_datadir,
                                                     sizeof(net_datadir));
    struct boot_projection_unwind work = {
        .datadir = datadir, .fork = fork, .path = path, .depth = (int)depth64
    };
    if ((fork ? fork->nHeight : -1) != record->fork_height) {
        LOG_WARN("validation", "reorg projection parent mismatch fork=%d",
                 record->fork_height);
    } else if (boot_projection_run_write(svc, &work) && !work.ok) {
        LOG_WARN("validation", "reorg projection unwind failed fork=%d; custody continues",
                 record->fork_height);
    }
    free(path);
    return !work.deferred;
}

static bool boot_reconcile_adopted_fork(const struct utxo_reorg_record *record,
                                         void *ctx, bool relay)
{
    struct boot_svc_ctx *svc = ctx;
#ifdef ZCL_TESTING
    boot_reorg_observe_for_test(1, relay);
#endif
    if (svc->wallet && wallet_readiness_get(svc->wallet).state != WALLET_READINESS_READY) {
        static struct log_throttle throttle = LOG_THROTTLE_INIT;
        uint64_t repeats = 0;
        if (log_throttle_should_emit(&throttle, 0, platform_time_wall_unix(),
                                     60, &repeats))
            LOG_WARN("validation", "reorg reconcile continuing with wallet not ready");
    }
    struct uint256 first_hash, last_hash;
    memcpy(first_hash.data, record->first_hash, 32);
    memcpy(last_hash.data, record->last_hash, 32);
    struct block_index *first = block_map_find(&svc->state->map_block_index,
                                               &first_hash);
    struct block_index *last = block_map_find(&svc->state->map_block_index,
                                              &last_hash);
    if (!first || !last || first->nHeight != record->first_height ||
        last->nHeight != record->last_height) {
        LOG_WARN("validation", "reorg reconcile index missing first=%d last=%d",
                 record->first_height, record->last_height);
        return false;
    }
    if (!boot_reconcile_projection(svc, record, first, last))
        return false;
    struct process_block_mempool_restore_result result;
    bool durable = false;
    (void)boot_process_block_restore_mempool_impl(
        svc, first, last, PROCESS_BLOCK_MEMPOOL_RESTORE_DISCONNECTED,
        &result, &durable, relay, record);
    char first_hex[65], last_hex[65];
    uint256_get_hex(&first_hash, first_hex);
    uint256_get_hex(&last_hash, last_hex);
    if (durable)
        LOG_INFO("validation", "reorg reconcile fork=%d first=%d:%s last=%d:%s durable=%d rejected=%zu",
                 record->fork_height, record->first_height, first_hex,
                 record->last_height, last_hex, durable, result.txs_rejected);
    return durable;
}

#ifdef ZCL_TESTING
bool boot_restore_mempool_for_test(
    void *ctx, struct block_index *first, struct block_index *last,
    struct process_block_mempool_restore_result *out)
{
    return boot_process_block_restore_mempool(ctx, first, last,
        PROCESS_BLOCK_MEMPOOL_RESTORE_DISCONNECTED, out);
}
#endif

static enum process_block_tip_publish_result
boot_process_block_result_from_csr(enum csr_result rc)
{
    switch (rc) {
    case CSR_OK:
        return PROCESS_BLOCK_TIP_PUBLISH_OK;
    case CSR_REJECTED_NOT_INITIALIZED:
        return PROCESS_BLOCK_TIP_PUBLISH_REJECTED_NOT_INITIALIZED;
    case CSR_REJECTED_DB_BUSY:
        return PROCESS_BLOCK_TIP_PUBLISH_REJECTED_DB_BUSY;
    case CSR_REJECTED_PERSIST:
        return PROCESS_BLOCK_TIP_PUBLISH_REJECTED_PERSIST;
    default:
        return PROCESS_BLOCK_TIP_PUBLISH_REJECTED;
    }
}

static enum process_block_tip_publish_result
boot_process_block_result_from_cec(enum chain_evidence_controller_result rc)
{
    switch (rc) {
    case CEC_OK:
        return PROCESS_BLOCK_TIP_PUBLISH_OK;
    case CEC_REJECTED_PERSIST:
        return PROCESS_BLOCK_TIP_PUBLISH_REJECTED_PERSIST;
    default:
        return PROCESS_BLOCK_TIP_PUBLISH_REJECTED;
    }
}

static struct chain_evidence_record boot_process_block_evidence(
    const struct process_block_tip_evidence *src)
{
    struct chain_evidence_record out = {0};

    if (!src)
        return out;
    out.header_ancestry_linked = src->header_ancestry_linked;
    out.chainwork_recomputed = src->chainwork_recomputed;
    out.nakamoto_selected_best_work = src->nakamoto_selected_best_work;
    out.block_bytes_hash_checked = src->block_bytes_hash_checked;
    out.utxo_sha3_verified = src->utxo_sha3_verified;
    out.mmb_flyclient_proof_verified = src->mmb_flyclient_proof_verified;
    out.chunk_hash_coverage_verified = src->chunk_hash_coverage_verified;
    out.full_validation_complete = src->full_validation_complete;
    return out;
}

static bool boot_commit_tip_use_evidence(
    const struct boot_svc_ctx *svc,
    const struct process_block_tip_evidence *verified)
{
    return verified && svc && svc->node_db && csr_instance()->initialized;
}

static enum chain_evidence_controller_result boot_commit_tip_promote(
    struct boot_svc_ctx *svc,
    struct block_index *new_tip,
    const char *reason,
    bool update_header_tip,
    const struct process_block_tip_evidence *verified)
{
    struct chain_evidence_controller authority;
    struct chain_evidence_controller_tip_request req = {
        .new_tip = new_tip,
        .utxo_max_height = new_tip->nHeight,
        .update_header_tip = update_header_tip,
        .reason = reason ? reason : "process_block.commit_tip",
        .verified = boot_process_block_evidence(verified),
    };
    chain_evidence_controller_init(&authority, svc->node_db,
                                   csr_instance());
    return chain_evidence_controller_promote_tip(&authority, &req);
}

static struct chain_state_rollback_authorization
boot_commit_tip_rollback_auth(const struct main_state *ms,
                              const struct block_index *new_tip,
                              const char *reason)
{
    struct chain_state_rollback_authorization rollback_auth = {
        .source = CSR_ROLLBACK_SOURCE_VALIDATION,
        .decision = POLICY_ALLOW,
        .from_height = ms ? active_chain_height(&ms->chain_active) : -1,
        .to_height = new_tip->nHeight,
        .max_depth = INT64_MAX,
        .evidence_class = "validation_path_vetted",
        .reason = reason ? reason : "process_block.commit_tip",
    };
    return rollback_auth;
}

#ifdef ZCL_TESTING
static bool boot_commit_tip_uninit_fallback(
    struct main_state *ms,
    struct coins_view_cache *coins_tip,
    struct block_index *new_tip,
    const char *reason,
    bool update_header_tip)
{
    struct zcl_result result = chain_set_active_tip(
        ms, new_tip, TIP_FROM_CONNECT, reason ? reason : "csr_uninit_fallback");
    if (!result.ok) return false;
    if (update_header_tip)
        ms->pindex_best_header = new_tip;
    if (coins_tip)
        coins_view_cache_set_best_block(coins_tip, new_tip->phashBlock);
    return true;
}
#endif

static void boot_commit_tip_record_blocker(enum csr_result rc)
{
    if (rc == CSR_REJECTED_DB_BUSY)
        mirror_consensus_record_blocker("db-writer-busy");
    else if (rc == CSR_REJECTED_PERSIST)
        mirror_consensus_record_blocker("csr-persist-failed");
}

static enum process_block_tip_publish_result boot_process_block_commit_tip(
    void *ctx,
    struct main_state *ms,
    struct coins_view_cache *coins_tip,
    struct block_index *new_tip,
    const char *reason,
    bool update_header_tip,
    bool persist_coins_best,
    const struct process_block_tip_evidence *verified)
{
    struct boot_svc_ctx *svc = ctx;

#ifndef ZCL_TESTING
    (void)coins_tip;
#endif
    if (!new_tip || !new_tip->phashBlock)
        return PROCESS_BLOCK_TIP_PUBLISH_REJECTED;

    if (boot_commit_tip_use_evidence(svc, verified)) {
        enum chain_evidence_controller_result er =
            boot_commit_tip_promote(svc, new_tip, reason, update_header_tip,
                                    verified);
        if (er == CEC_OK)
            return PROCESS_BLOCK_TIP_PUBLISH_OK;
        LOG_WARN("validation",
                 "evidence controller rejected process-block tip (%s) h=%d reason=%s",
                 chain_evidence_controller_result_name(er),
                 new_tip->nHeight, reason ? reason : "");
        return boot_process_block_result_from_cec(er);
    }

    struct chain_state_rollback_authorization rollback_auth =
        boot_commit_tip_rollback_auth(ms, new_tip, reason);
    struct chain_state_commit commit = {
        .new_tip = new_tip,
        .new_coins_best = *new_tip->phashBlock,
        .expected_utxo_count = 0,
        .update_header_tip = update_header_tip,
        .persist_coins_best = persist_coins_best,
        .rollback_auth = &rollback_auth,
        .wallet_scan_height = -1,
        .reason = reason,
    };
    enum csr_result rc = csr_commit_tip(csr_instance(), &commit);

#ifdef ZCL_TESTING
    if (rc == CSR_REJECTED_NOT_INITIALIZED && ms) {
        return boot_commit_tip_uninit_fallback(ms, coins_tip, new_tip, reason,
                                               update_header_tip)
            ? PROCESS_BLOCK_TIP_PUBLISH_OK : PROCESS_BLOCK_TIP_PUBLISH_REJECTED;
    }
#endif
    if (rc != CSR_OK) {
        LOG_WARN("validation", "csr rejected process-block tip (%s) h=%d reason=%s",
                 csr_result_name(rc), new_tip->nHeight, reason ? reason : "");
        boot_commit_tip_record_blocker(rc);
    }
    return boot_process_block_result_from_csr(rc);
}

static enum process_block_tip_publish_result boot_process_block_clear_tip(
    void *ctx,
    struct main_state *ms,
    const char *reason)
{
    (void)ctx;
    struct chain_state_rollback_authorization rollback_auth = {
        .source = CSR_ROLLBACK_SOURCE_VALIDATION,
        .decision = POLICY_ALLOW,
        .from_height = ms ? active_chain_height(&ms->chain_active) : -1,
        .to_height = -1,
        .max_depth = INT64_MAX,
        .evidence_class = "validation_disconnect_complete",
        .reason = reason ? reason : "disconnect_past_genesis",
    };
    struct chain_state_clear_commit clear = {
        .rollback_auth = &rollback_auth,
        .reason = reason ? reason : "disconnect_past_genesis",
    };
    enum csr_result rc = csr_clear_active_tip(csr_instance(), &clear);

#ifdef ZCL_TESTING
    if (rc == CSR_REJECTED_NOT_INITIALIZED && ms) {
        struct zcl_result result = chain_set_active_tip(
            ms, NULL, TIP_FROM_DISCONNECT,
            reason ? reason : "disconnect_past_genesis");
        return result.ok ? PROCESS_BLOCK_TIP_PUBLISH_OK
                         : PROCESS_BLOCK_TIP_PUBLISH_REJECTED;
    }
#endif
    if (rc != CSR_OK)
        LOG_WARN("validation", "csr rejected process-block tip clear (%s)",
                 csr_result_name(rc));
    return boot_process_block_result_from_csr(rc);
}

/* Wire the tip-publication hooks + the gap-fill kick into the validation
 * engine. Called once from app_init_services; the teardown counterpart
 * (process_block_set_tip_publication_hooks(NULL, NULL, NULL)) stays inline in
 * app_shutdown_svc since it references no moved symbol. */
void boot_register_process_block_hooks(struct boot_svc_ctx *svc)
{
    process_block_set_gap_fill_kick(boot_gap_fill_kick, svc);
    process_block_set_mempool_restore_hook(
        boot_process_block_restore_mempool, svc);
    utxo_reorg_reconcile_bind(boot_reconcile_adopted_fork, svc);
    process_block_set_tip_publication_hooks(boot_process_block_commit_tip,
                                            boot_process_block_clear_tip,
                                            svc);
}
