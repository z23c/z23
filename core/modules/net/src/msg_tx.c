/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* msg_tx.c — Transaction relay message processing.
 * Split from msgprocessor.c for maintainability. */

#include "platform/time_compat.h"
#include "net/msg_internal.h"
#include "primitives/transaction_v6_decode.h"
#include "primitives/transaction_v6_wire.h"
#include "net/msg_bounds_guard.h"
#include "net/peer_scoring.h"
#include "net/dandelion.h"
#include "net/download.h"
#include "sync/sync_state.h"
#include "validation/check_transaction.h"
#include "validation/accept_to_mempool.h"
#include "consensus/validation.h"
#include "consensus/upgrades.h"
#include "event/event.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/sync.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

/* ── Dandelion++ tx propagation ────────────────────────────────── */
struct dandelion_state g_dandelion;
bool g_dandelion_init = false;

/* ── incoming `tx` classification + scoring ──────────────
 *
 * Before, this handler silently upserted every deserialised tx,
 * ran no fee policy, and — critically — ran NO cryptographic
 * verification: a tx with a valid shape and existing prevouts but a
 * forged signature or shielded proof was admitted and fluffed
 * network-wide before block-connect rejected it.
 *
 * The acceptance gate (structural + shielded-proof + per-input
 * scriptSig verification + fee/conflict policy) now lives in the ONE
 * shared accept_to_mempool() helper (core/modules/validation), used by BOTH this
 * P2P path and the RPC sendrawtransaction path so they can never drift.
 * This wrapper only translates the shared result onto the net layer's
 * tx_accept_result, which the handler maps to peer ban-scoring. */
static enum tx_accept_result msg_tx_classify(struct msg_processor *mp,
                                              struct transaction *tx)
{
    if (!mp || !tx || !mp->mempool)
        return TX_ACCEPT_INTERNAL_ERROR;

    enum mempool_accept_result r =
        accept_to_mempool(mp->mempool, mp->coins_tip, mp->main_state,
                          mp->params, tx);

    switch (r) {
    case MEMPOOL_ACCEPT_OK:             return TX_ACCEPT_OK;
    case MEMPOOL_ACCEPT_INVALID:        return TX_ACCEPT_INVALID;
    case MEMPOOL_ACCEPT_DUPLICATE:      return TX_ACCEPT_DUPLICATE;
    case MEMPOOL_ACCEPT_CONFLICT:       return TX_ACCEPT_CONFLICT;
    case MEMPOOL_ACCEPT_BELOW_FEE:      return TX_ACCEPT_BELOW_FEE;
    case MEMPOOL_ACCEPT_MISSING_INPUTS: return TX_ACCEPT_MISSING_INPUTS;
    case MEMPOOL_ACCEPT_NONFINAL:       return TX_ACCEPT_NONFINAL;
    case MEMPOOL_ACCEPT_EXPIRING_SOON:  return TX_ACCEPT_EXPIRING_SOON;
    case MEMPOOL_ACCEPT_TOO_LONG_CHAIN: return TX_ACCEPT_TOO_LONG_CHAIN;
    case MEMPOOL_ACCEPT_INTERNAL_ERROR: return TX_ACCEPT_INTERNAL_ERROR;
    case MEMPOOL_ACCEPT_UNVERIFIABLE:   return TX_ACCEPT_UNVERIFIABLE;
    }
    return TX_ACCEPT_INTERNAL_ERROR;
}

/* Fixed window shared by scored floods and unscored local retry limits. */
static bool msg_tx_window_exceeded(int64_t *window_start,
                                   uint32_t *window_count,
                                   int64_t window_secs,
                                   uint32_t window_max)
{
    int64_t now = (int64_t)platform_time_wall_time_t();

    if (*window_start == 0 || now - *window_start >= window_secs) {
        *window_start = now;
        *window_count = 0;
    }
    (*window_count)++;
    return *window_count > window_max;
}

static void msg_tx_score_result(struct msg_processor *mp,
                                struct p2p_node *node,
                                enum tx_accept_result ar)
{
    if (!mp || !node || !mp->net_mgr)
        return;
    if (ar == TX_ACCEPT_INVALID) {
        peer_scoring_record(mp->net_mgr, node,
                            PEER_OFFENCE_INVALID_MESSAGE, "invalid tx");
    } else if (ar == TX_ACCEPT_MISSING_INPUTS || ar == TX_ACCEPT_NONFINAL) {
        if (msg_tx_window_exceeded(&node->retry_tx_window_start,
                                   &node->retry_tx_window_count,
                                   TX_RETRY_WINDOW_SECS, TX_RETRY_WINDOW_MAX))
            peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_FLOOD,
                                "missing-input or nonfinal tx flood");
    } else if (ar == TX_ACCEPT_CONFLICT) {
        if (msg_tx_window_exceeded(&node->conflict_tx_window_start,
                                   &node->conflict_tx_window_count,
                                   TX_CONFLICT_WINDOW_SECS,
                                   TX_CONFLICT_WINDOW_MAX))
            peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_FLOOD,
                                "double-spend flood");
    } else if (ar == TX_ACCEPT_UNVERIFIABLE) {
        if (msg_tx_window_exceeded(&node->unverifiable_tx_window_start,
                                   &node->unverifiable_tx_window_count,
                                   TX_UNVERIFIABLE_WINDOW_SECS,
                                   TX_UNVERIFIABLE_WINDOW_MAX))
            peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_FLOOD,
                                "unverifiable tx rate");
    }
}

enum tx_accept_result msg_tx_accept(struct msg_processor *mp,
                                    struct p2p_node *node,
                                    struct transaction *tx)
{
    enum tx_accept_result ar = msg_tx_classify(mp, tx);

    /* Peer scoring: only clearly-malicious outcomes get ban-score.
     * Missing inputs (orphan), duplicates, below-relay-fee, and occasional
     * mempool conflicts (which honest peers legitimately relay around block
     * and expiry boundaries, matching zclassicd's 0-DoS conflict policy)
     * are not single-shot misbehaviour. Both TX_ACCEPT_UNVERIFIABLE and
     * TX_ACCEPT_CONFLICT remain rate-capped per peer via PEER_OFFENCE_FLOOD
     * so sustained floods are still penalized. */
    msg_tx_score_result(mp, node, ar);
    return ar;
}

static void inv_handle_block(struct msg_processor *mp, struct p2p_node *node,
                             struct inv_item inv, struct byte_stream *getdata,
                             uint64_t *request_count)
{
    if (block_already_seen(&inv.hash))
        return;
    /* Don't request blocks during snapshot sync */
    if (msg_processor_snapshot_active(mp))
        return;
    struct block_index *bi = block_map_find(
        &mp->main_state->map_block_index, &inv.hash);
    struct block_index *tip = active_chain_tip(
        &mp->main_state->chain_active);
    /* Match ZClassic C++ IsInitialBlockDownload + inv handling:
     * Request blocks directly when our tip is recent (within
     * PoWTargetSpacing*20 = 75*20 = 1500s of now). During IBD,
     * rely on headers-first sync instead.
     *
     * Old logic used node->starting_height - 1000 which kept
     * the node in headers-only mode too long after catchup. */
    bool in_ibd = !tip || !tip->nTime ||
                  ((int64_t)tip->nTime <
                   (int64_t)platform_time_wall_time_t() - 75 * 20);
    bool need_data = !bi || !(bi->nStatus & BLOCK_HAVE_DATA);
    if (need_data && !in_ibd) {
        /* ZClassic C++: send getheaders FIRST, then getdata.
         * Headers arrive before (or with) the block, preventing
         * orphan rejection if the block's parent is unknown. */
        push_getheaders_from(mp, node, tip);
        /* Register the request with the download manager so a dropped
         * or stalled serving peer is caught by dl_check_timeouts (run
         * every cycle for ALL peers in msg_send_messages) and reassigned
         * to another peer. Without this the at-tip path was untracked: a
         * peer drop mid-body stalled new-block ingest until the 600s
         * tip-stale watchdog. dl_mark_requested returns false when the
         * hash is already in-flight, de-duping concurrent announces. */
        struct download_manager *dm = get_download_mgr();
        int32_t req_height = bi ? (int32_t)bi->nHeight : -1;
        if (dl_mark_requested(dm, &inv.hash, req_height,
                              (uint32_t)node->id)) {
            inv_item_serialize(&inv, getdata);
            (*request_count)++;
        }
    } else if (need_data && in_ibd) {
        /* Ask for headers instead */
        push_getheaders_from(mp, node, tip);
    }
    if (tip && bi && active_chain_contains(
            &mp->main_state->chain_active, bi)) {
        node->hash_continue = inv.hash;
    }
}

/* The message thread owns both caches, just like tx_mark_seen. Keep the
 * full request batch across peers, including retries after missing inputs. */
static struct uint256 requested[MAX_INV_SZ];
static size_t request_next, request_used;

static bool tx_requested(const struct uint256 *hash)
{
    for (size_t i = 0; i < request_used; ++i)
        if (uint256_eq(hash, &requested[i]))
            return true;
    return false;
}

static void tx_fluff(struct msg_processor *mp, struct p2p_node *source,
                     const struct uint256 *hash)
{
    if (!mp->net_mgr)
        return;
    struct inv_item inv;
    inv_item_init_typed(&inv, MSG_TX, hash);
    if (g_dandelion_init) {
        g_dandelion.stat_fluffed++;
        dandelion_stempool_remove(&g_dandelion, hash);
    }
    zcl_mutex_lock(&mp->net_mgr->cs_nodes);
    for (size_t i = 0; i < mp->net_mgr->num_nodes; i++) {
        struct p2p_node *peer = mp->net_mgr->nodes[i];
        if ((!source || peer->id != source->id) &&
            peer->state >= PEER_HANDSHAKE_COMPLETE &&
            !peer->disconnect && peer->relay_txes)
            p2p_node_push_inventory(peer, &inv);
    }
    zcl_mutex_unlock(&mp->net_mgr->cs_nodes);
}

static void orphan_expire(int64_t now);
static bool orphan_contains(const struct uint256 *hash);

static void inv_handle_tx(struct msg_processor *mp, struct p2p_node *node,
                          struct inv_item inv, struct byte_stream *getdata,
                          uint64_t *request_count)
{
    bool was_stemmed = g_dandelion_init &&
        dandelion_stempool_remove(&g_dandelion, &inv.hash);
    if (was_stemmed && mp->net_mgr && tx_mempool_exists(mp->mempool, &inv.hash)) {
        tx_fluff(mp, node, &inv.hash);
        return;
    }
    if (tx_already_seen(&inv.hash) || orphan_contains(&inv.hash) ||
        tx_mempool_exists(mp->mempool, &inv.hash))
        return;
    requested[request_next] = inv.hash;
    request_next = (request_next + 1) % MAX_INV_SZ;
    if (request_used < MAX_INV_SZ)
        request_used++;
    inv_item_serialize(&inv, getdata);
    (*request_count)++;
}

bool process_inv(struct msg_processor *mp, struct p2p_node *node,
                 struct byte_stream *s)
{
    uint64_t count;
    if (!stream_read_compact_size(s, &count))
        LOG_FAIL("net", "failed to read inv count from %s",
                 node->addr_name);

    if (msg_count_exceeds("net", "inv", count, MAX_INV_SZ, node->addr_name)) {
        event_emitf(EV_PEER_MISBEHAVE, (uint32_t)node->id,
                    "inv too large (%llu) from %s",
                    (unsigned long long)count, node->addr_name);
        /* PEER_OFFENCE_FLOOD's own doc comment names "inv" as covered —
         * score it like headers does for the same oversized-count
         * violation, so this specific abuse still accrues toward the
         * ban threshold across reconnects instead of only disconnecting. */
        peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_FLOOD,
                            "inv count exceeds MAX_INV_SZ");
        printf("Peer %s: inv message too large (%llu)\n",
               node->addr_name, (unsigned long long)count);
        (void)p2p_node_request_disconnect(
            node, P2P_DISCONNECT_RESOURCE_LIMIT,
            P2P_DISCONNECT_SOURCE_RESOURCE_GOVERNOR,
            node->endpoint_generation);
        return false;
    }

    struct byte_stream getdata;
    stream_init(&getdata, 256);
    uint64_t request_count = 0;
    orphan_expire((int64_t)platform_time_wall_time_t());

    for (uint64_t i = 0; i < count; i++) {
        struct inv_item inv;
        if (!inv_item_deserialize(&inv, s)) {
            stream_free(&getdata);
            LOG_FAIL("net", "failed to deserialize inv[%llu] from %s",
                     (unsigned long long)i, node->addr_name);
        }

        p2p_node_add_inventory_known(node, &inv);

        if (inv.type == MSG_BLOCK)
            inv_handle_block(mp, node, inv, &getdata, &request_count);
        else if (inv.type == MSG_TX)
            inv_handle_tx(mp, node, inv, &getdata, &request_count);
    }

    if (request_count > 0) {
        struct byte_stream msg;
        stream_init(&msg, getdata.size + 8);
        stream_write_compact_size(&msg, request_count);
        stream_write(&msg, getdata.data, getdata.size);

        p2p_node_begin_message(node, "getdata", mp->params->pchMessageStart);
        p2p_node_write_message_data(node, msg.data, msg.size);
        p2p_node_end_message(node);
        stream_free(&msg);
    }
    stream_free(&getdata);
    return true;
}

static bool tx_send_stem(struct msg_processor *mp, struct p2p_node *peer,
                         struct transaction *tx, struct inv_item *inv)
{
    struct byte_stream bs;
    stream_init(&bs, 512);
    bool sent = false;
    if (transaction_serialize_wire(tx, &bs) && !bs.error) {
        p2p_node_begin_message(peer, "tx", mp->params->pchMessageStart);
        p2p_node_write_message_data(peer, bs.data, bs.size);
        sent = p2p_node_end_message(peer);
        if (sent)
            p2p_node_add_inventory_known(peer, inv);
    }
    stream_free(&bs);
    return sent;
}

void msg_tx_track_stem(struct msg_processor *mp, const struct uint256 *hash,
                       node_id_t source)
{
    struct uint256 evicted;
    if (dandelion_stempool_add_evict(&g_dandelion, hash, source, &evicted))
        tx_fluff(mp, NULL, &evicted);
}

static bool tx_try_stem(struct msg_processor *mp, struct p2p_node *node,
                        struct transaction *tx, struct inv_item *inv)
{
    if (!g_dandelion_init || tx_requested(&inv->hash))
        return false;
    dandelion_maybe_rotate_epoch(&g_dandelion, mp->net_mgr);
    if (!dandelion_should_stem(&g_dandelion, node->id))
        return false;
    node_id_t id = dandelion_get_stem_peer(&g_dandelion, node->id);
    if (id == DANDELION_NODE_ID_NONE)
        return false;

    bool sent = false;
    zcl_mutex_lock(&mp->net_mgr->cs_nodes);
    for (size_t i = 0; i < mp->net_mgr->num_nodes; ++i) {
        struct p2p_node *peer = mp->net_mgr->nodes[i];
        if (peer->id == id && peer->state >= PEER_HANDSHAKE_COMPLETE &&
            peer->relay_txes && !peer->disconnect) {
            sent = tx_send_stem(mp, peer, tx, inv);
            break;
        }
    }
    zcl_mutex_unlock(&mp->net_mgr->cs_nodes);
    if (sent) {
        g_dandelion.stat_stem_sent++;
        msg_tx_track_stem(mp, &inv->hash, node->id);
    }
    return sent;
}

enum { ORPHAN_MAX = 100, ORPHAN_PEER_MAX = 10, ORPHAN_TTL = 1200 };

struct tx_orphan {
    struct uint256 hash;
    struct uint256 *parents;
    size_t inputs;
    struct byte_stream wire;
    node_id_t source;
    int64_t added;
};

static struct tx_orphan orphans[ORPHAN_MAX];
static size_t orphan_count;
static atomic_bool retry_after_block;

void msg_tx_note_block(void)
{
    /* Async intake cannot touch message-thread state. Coalesce notifications. */
    atomic_store(&retry_after_block, true);
}

void msg_tx_retry_after_block(struct msg_processor *mp)
{
    if (atomic_exchange(&retry_after_block, false) && orphan_count)
        msg_tx_process_orphans_for_tx(mp, NULL);
}

static void orphan_erase(size_t i)
{
    free(orphans[i].parents);
    stream_free(&orphans[i].wire);
    --orphan_count;
    memmove(orphans + i, orphans + i + 1, (orphan_count - i) * sizeof(*orphans));
}

void msg_tx_reset_relay(void)
{
    while (orphan_count)
        orphan_erase(orphan_count - 1);
    request_used = request_next = 0;
    atomic_store(&retry_after_block, false);
}

static void orphan_expire(int64_t now)
{
    while (orphan_count && now - orphans[0].added >= ORPHAN_TTL)
        orphan_erase(0);
}

static bool tx_transparent(const struct transaction *tx)
{
    if (tx->num_joinsplit || tx->num_shielded_spend || tx->num_shielded_output)
        return false;
    if (!tx->v6_wire.size)
        return true;
    struct v6_wire_view v;
    return v6_core_parse(tx->v6_wire.data, tx->v6_wire.size, &v) == V6_WIRE_OK &&
           !v.orchard.count && !v.ironwood.count;
}

static bool orphan_contains(const struct uint256 *hash)
{
    for (size_t i = 0; i < orphan_count; ++i)
        if (uint256_eq(&orphans[i].hash, hash))
            return true;
    return false;
}

/* Keep wire bytes and parent IDs only. Decoded scripts have fixed-size
 * buffers that can dwarf a compact transaction with many inputs. */
bool msg_tx_store_orphan(struct transaction *tx, node_id_t source, size_t bytes)
{
    if (bytes > 100 * 1024 || !tx->num_vin || !tx_transparent(tx))
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    orphan_expire(now);
    if (orphan_contains(&tx->hash))
        return false;
    size_t first = orphan_count, peers = 0;
    for (size_t i = 0; i < orphan_count; ++i) {
        if (orphans[i].source == source && peers++ == 0)
            first = i;
    }
    struct tx_orphan entry = { .hash = tx->hash, .source = source,
                               .added = now, .inputs = tx->num_vin };
    stream_init(&entry.wire, bytes);
    if (!transaction_serialize_wire(tx, &entry.wire) || entry.wire.error ||
        entry.wire.size > 100 * 1024) {
        stream_free(&entry.wire);
        return false;
    }
    entry.parents = zcl_calloc(entry.inputs, sizeof(*entry.parents), "orphan parents");
    if (!entry.parents) {
        stream_free(&entry.wire);
        return false;
    }
    for (size_t i = 0; i < entry.inputs; ++i)
        entry.parents[i] = tx->vin[i].prevout.hash;
    if (peers >= ORPHAN_PEER_MAX)
        orphan_erase(first);
    else if (orphan_count == ORPHAN_MAX)
        orphan_erase(0);
    orphans[orphan_count++] = entry;
    return true;
}

/* Resolve unconfirmed parents lazily under the shared acceptor's backend
 * guard. Never write a mempool output into the chain's coin cache. */
static bool orphan_get_coins(void *ctx, const struct uint256 *hash, struct coins *out)
{
    struct msg_processor *mp = ctx;
    if (coins_view_cache_get_coins(mp->coins_tip, hash, out))
        return true;
    struct transaction parent;
    transaction_init(&parent);
    bool found = tx_mempool_lookup(mp->mempool, hash, &parent) &&
                 coins_from_transaction(out, &parent, MEMPOOL_HEIGHT);
    transaction_free(&parent);
    return found;
}

static enum tx_accept_result tx_accept_with_parents(struct msg_processor *mp,
                                                      struct p2p_node *node,
                                                      struct transaction *tx)
{
    if (!mp->mempool || !mp->coins_tip || !tx_transparent(tx) ||
        !tx_mempool_size(mp->mempool))
        return msg_tx_accept(mp, node, tx);
    static struct coins_view_vtable ops = { .get_coins = orphan_get_coins };
    struct coins_view backing = { .vtable = &ops, .impl = mp };
    struct coins_view_cache view;
    coins_view_cache_init(&view, &backing);
    struct msg_processor retry = {
        .main_state = mp->main_state, .params = mp->params,
        .mempool = mp->mempool, .coins_tip = &view
    };
    enum tx_accept_result result = msg_tx_accept(&retry, NULL, tx);
    coins_view_cache_free(&view);
    msg_tx_score_result(mp, node, result);
    return result;
}

static bool orphan_spends(const struct tx_orphan *entry, const struct uint256 *hash)
{
    for (size_t i = 0; i < entry->inputs; ++i)
        if (uint256_eq(&entry->parents[i], hash))
            return true;
    return false;
}

static bool tx_decode(struct transaction *tx, struct byte_stream *s)
{
    if (transaction_v6_decode_is_prefix(s))
        return transaction_v6_decode_prefix(tx, s, MAX_PROTOCOL_MESSAGE_LENGTH) &&
               !stream_remaining(s);
    return transaction_deserialize(tx, s);
}

static enum tx_accept_result orphan_process(struct msg_processor *mp,
                                             struct tx_orphan *entry)
{
    struct transaction tx;
    transaction_init(&tx);
    entry->wire.read_pos = 0;
    enum tx_accept_result result = TX_ACCEPT_INTERNAL_ERROR;
    if (tx_decode(&tx, &entry->wire)) {
        tx.hash = entry->hash;
        /* Never score a parent sender for someone else's child. */
        result = tx_accept_with_parents(mp, NULL, &tx);
    }
    if (result == TX_ACCEPT_OK) {
        tx_mark_seen(&entry->hash);
        event_emit(EV_TX_ACCEPTED, (uint32_t)entry->source, entry->hash.data, 32);
        tx_fluff(mp, NULL, &entry->hash);
        if (mp->wallet_tx_accepted)
            mp->wallet_tx_accepted(&tx, mp->wallet_tx_accepted_ctx);
    }
    transaction_free(&tx);
    return result;
}

void msg_tx_process_orphans_for_tx(struct msg_processor *mp,
                                   const struct uint256 *parent)
{
    orphan_expire((int64_t)platform_time_wall_time_t());
    struct uint256 work[ORPHAN_MAX + 1];
    if (parent)
        work[0] = *parent;
    size_t used = 1, attempts = 0;
    for (size_t j = 0; j < used; ++j) {
        for (size_t i = 0; i < orphan_count;) {
            struct tx_orphan *entry = &orphans[i];
            /* A block may supply any of the missing prevouts. */
            if ((j || parent) && !orphan_spends(entry, &work[j])) {
                i++;
                continue;
            }
            if (attempts++ == ORPHAN_MAX)
                return;
            enum tx_accept_result result = orphan_process(mp, entry);
            if (result == TX_ACCEPT_MISSING_INPUTS) {
                i++;
                continue;
            }
            if (result == TX_ACCEPT_OK)
                work[used++] = entry->hash;
            orphan_erase(i);
        }
    }
}

static void tx_rejected(const struct msg_processor *mp, struct p2p_node *node,
                        enum tx_accept_result result,
                        struct transaction *tx, size_t bytes)
{
    if (result == TX_ACCEPT_UNVERIFIABLE || result == TX_ACCEPT_CONFLICT ||
        result == TX_ACCEPT_MISSING_INPUTS || result == TX_ACCEPT_NONFINAL ||
        (result == TX_ACCEPT_INTERNAL_ERROR && mp && mp->mempool != NULL &&
         !msg_tx_window_exceeded(&node->internal_tx_window_start,
                                 &node->internal_tx_window_count,
                                 TX_RETRY_WINDOW_SECS, TX_RETRY_WINDOW_MAX)))
        tx_clear_seen(&tx->hash);
    if (result == TX_ACCEPT_MISSING_INPUTS)
        (void)msg_tx_store_orphan(tx, node->id, bytes);
}

bool process_tx_msg(struct msg_processor *mp, struct p2p_node *node,
                    struct byte_stream *s)
{
    struct transaction tx;
    transaction_init(&tx);
    size_t bytes = stream_remaining(s);
    if (!tx_decode(&tx, s)) {
        event_emitf(EV_MSG_DESERIALIZATION_FAIL, (uint32_t)node->id, "tx");
        peer_scoring_record(mp->net_mgr, node, PEER_OFFENCE_INVALID_MESSAGE,
                            "malformed tx");
        transaction_free(&tx);
        LOG_FAIL("net", "failed to deserialize tx from %s",
                 node->addr_name);
    }

    struct uint256 hash;
    transaction_compute_hash(&tx);
    hash = tx.hash;

    if (tx_already_seen(&hash)) {
        transaction_free(&tx);
        return true;
    }
    tx_mark_seen(&hash);

    enum tx_accept_result ar = tx_accept_with_parents(mp, node, &tx);

    if (ar == TX_ACCEPT_OK) {
        node->last_tx_time = (int64_t)platform_time_wall_time_t();
        event_emit(EV_TX_ACCEPTED, (uint32_t)node->id,
                   hash.data, 32);
        struct inv_item inv;
        inv_item_init_typed(&inv, MSG_TX, &hash);
        p2p_node_add_inventory_known(node, &inv);

        if (mp->net_mgr && !tx_try_stem(mp, node, &tx, &inv))
            tx_fluff(mp, node, &hash);

        if (mp->wallet_tx_accepted)
            mp->wallet_tx_accepted(&tx, mp->wallet_tx_accepted_ctx);
        msg_tx_process_orphans_for_tx(mp, &hash);
    } else {
        tx_rejected(mp, node, ar, &tx, bytes);
        event_emit(EV_TX_REJECTED, (uint32_t)node->id,
                   hash.data, 32);
    }

    transaction_free(&tx);
    return true;
}

/* test hook: when non-NULL, process_mempool calls this instead
 * of zcl_malloc for the scratch buffer. Returning NULL simulates OOM.
 * File-scope so the hook can only influence this one call site. */
static void *(*g_process_mempool_alloc_hook)(size_t) = NULL;

void msgprocessor_test_set_mempool_alloc_hook(void *(*hook)(size_t))
{
    g_process_mempool_alloc_hook = hook;
}

bool process_mempool(struct msg_processor *mp, struct p2p_node *node)
{
    size_t bytes = (size_t)MAX_INV_SZ * sizeof(struct uint256);
    struct uint256 *hashes = g_process_mempool_alloc_hook
        ? g_process_mempool_alloc_hook(bytes)
        : zcl_malloc(bytes, "mempool_inv_hashes");
    if (!hashes)
        LOG_FAIL("net", "process_mempool: OOM (%zu bytes)", bytes);

    size_t num = 0;
    tx_mempool_query_hashes(mp->mempool, hashes, MAX_INV_SZ, &num);

    for (size_t i = 0; i < num; i++) {
        struct inv_item inv;
        inv_item_init_typed(&inv, MSG_TX, &hashes[i]);
        p2p_node_push_inventory(node, &inv);
    }
    free(hashes);
    return true;
}

/* ── mempool sync-on-connect ──────────────────────────────────────
 *
 * A fresh node never proactively pulls a peer's mempool — it only
 * serves others' "mempool" requests (process_mempool above) and waits
 * for passive inv/tx relay. That leaves a freshly (re)connected node's
 * mempool view cold until the first spontaneous inv arrives. Pull once,
 * right after handshake, from any peer that told us it will relay. */
static bool msg_tx_deep_in_ibd(void)
{
    enum sync_state st = sync_get_state();
    return st == SYNC_HEADERS_DOWNLOAD ||
           st == SYNC_BLOCKS_DOWNLOAD ||
           st == SYNC_CONNECTING_BLOCKS;
}

bool msg_tx_maybe_request_mempool(struct msg_processor *mp,
                                  struct p2p_node *node)
{
    if (!mp || !node || !mp->params)
        return false;
    if (node->mempool_requested)
        return false;
    if (!node->relay_txes)
        return false;
    /* Bulk historical sync: mempool inventory is irrelevant and would
     * only compete with header/block bandwidth. */
    if (msg_tx_deep_in_ibd())
        return false;

    /* Set the guard before queuing the send so this stays exactly-once
     * per peer even if the caller somehow re-enters (e.g. a peer that
     * resends verack). */
    node->mempool_requested = true;

    p2p_node_begin_message(node, "mempool", mp->params->pchMessageStart);
    p2p_node_end_message(node);
    return true;
}
