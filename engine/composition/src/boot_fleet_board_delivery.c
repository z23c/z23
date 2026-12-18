/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: The sender's record of a fleet push, per post and peer. The push
 * stream's close callback runs under the stream lane lock, where nothing may
 * touch the store, so it only copies the receipt into a small bounded ring;
 * the board lane tick, which already owns the store, writes the ring into
 * fleet_board_deliveries (models/fleet_board_delivery.h) and keeps that
 * table to its newest FLEET_BOARD_DELIVERY_KEEP rows. A full ring discards a
 * local observation before an answer; otherwise it drops the oldest answer
 * and counts it. The record is evidence for the sender, never
 * a condition of delivery, and the pull carries the post either way. */

#include "boot_fleet_board_frame_internal.h"
#include "boot_fleet_board_authority_internal.h"
#include "boot_fleet_board_push_internal.h"
#include "config/boot_fleet_board.h"

#include "models/fleet_board_delivery.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

/* Machine names for the board results a receipt can carry. */
static const char *const k_result_names[] = {
    [FLEET_BOARD_OK] = "",
    [FLEET_BOARD_ERR_ARGS] = "args",
    [FLEET_BOARD_ERR_KIND] = "kind",
    [FLEET_BOARD_ERR_SCOPE] = "scope",
    [FLEET_BOARD_ERR_ROOM] = "room",
    [FLEET_BOARD_ERR_AGENT] = "agent",
    [FLEET_BOARD_ERR_SLUG] = "slug",
    [FLEET_BOARD_ERR_TITLE] = "title",
    [FLEET_BOARD_ERR_RECEIPT] = "receipt",
    [FLEET_BOARD_ERR_TEXT] = "text",
    [FLEET_BOARD_ERR_TTL] = "ttl",
    [FLEET_BOARD_ERR_FUTURE] = "clock_future",
    [FLEET_BOARD_ERR_EXPIRED] = "expired",
    [FLEET_BOARD_ERR_TRUNCATED] = "truncated",
    [FLEET_BOARD_ERR_TRAILING] = "trailing",
    [FLEET_BOARD_ERR_CAPACITY] = "store_full",
    [FLEET_BOARD_ERR_ID] = "id_mismatch",
    [FLEET_BOARD_ERR_SIGNATURE] = "signature",
    [FLEET_BOARD_ERR_ROLE] = "no_role",
    [FLEET_BOARD_ERR_QUOTA] = "key_quota",
    [FLEET_BOARD_ERR_BUSY] = "busy",
    [FLEET_BOARD_ERR_STORAGE] = "storage",
    [FLEET_BOARD_ERR_WIKI_QUOTA] = "wiki_quota",
    [FLEET_BOARD_ERR_WIKI_FULL] = "wiki_full",
};

/* A push the receiver answered without judging its records: the verdict
 * every record takes. Its reason is the push code's own name. */
static const uint8_t k_code_verdict[FLEET_BOARD_PUSH_CODES] = {
    [FLEET_BOARD_PUSH_CODE_COMMITTED] = FLEET_BOARD_DELIVERY_STORED,
    [FLEET_BOARD_PUSH_CODE_MALFORMED] = FLEET_BOARD_DELIVERY_REFUSED,
    [FLEET_BOARD_PUSH_CODE_AUTHOR] = FLEET_BOARD_DELIVERY_REFUSED,
    [FLEET_BOARD_PUSH_CODE_INBOX_FULL] = FLEET_BOARD_DELIVERY_DEFERRED,
    [FLEET_BOARD_PUSH_CODE_BUSY] = FLEET_BOARD_DELIVERY_DEFERRED,
    [FLEET_BOARD_PUSH_CODE_REVOKED] = FLEET_BOARD_DELIVERY_REFUSED,
    [FLEET_BOARD_PUSH_CODE_UNAVAILABLE] = FLEET_BOARD_DELIVERY_DEFERRED,
};

static zcl_mutex_t g_delivery_lock;
static zcl_once_t g_delivery_once = ZCL_ONCE_INIT;
static struct db_fleet_board_delivery g_ring[FLEET_BOARD_DELIVERY_RING];
static size_t g_ring_head;
static size_t g_ring_len;
static _Atomic size_t g_ring_count;
static _Atomic uint64_t g_ring_dropped;

/* Volatile observations. Each post counts up to 32 distinct peer keys.
 * New posts replace entries in ring order. */
static struct pull_delivery_entry {
    uint8_t id[32];
    uint8_t peers[BOARD_PULL_DELIVERY_PEER_CAP][32];
    struct board_pull_delivery counts;
} g_pulls[128];
static size_t g_pull_next;

static void delivery_lock_init(void)
{
    zcl_mutex_init(&g_delivery_lock);
}

static void delivery_lock(void)
{
    (void)zcl_once_call(&g_delivery_once, delivery_lock_init);
    zcl_mutex_lock(&g_delivery_lock);
}

static struct pull_delivery_entry *delivery_pull_slot(const uint8_t id[32])
{
    for (size_t i = 0; i < sizeof g_pulls / sizeof g_pulls[0]; i++) {
        struct pull_delivery_entry *entry = &g_pulls[i];
        if (entry->counts.pulls_served && memcmp(entry->id, id, 32) == 0)
            return entry;
    }
    return NULL;
}

static void delivery_pull_count_peer(struct pull_delivery_entry *entry,
                                     const uint8_t peer[32])
{
    uint64_t n = entry->counts.pulled_by_peers;
    if (n == sizeof entry->peers / sizeof entry->peers[0])
        return;
    for (uint64_t i = 0; i < n; i++)
        if (memcmp(entry->peers[i], peer, 32) == 0)
            return;
    memcpy(entry->peers[n], peer, 32);
    entry->counts.pulled_by_peers++;
}

void board_delivery_note_pull(const uint8_t id[32], const uint8_t peer[32],
                              int64_t at)
{
    if (!id || at <= 0)
        return;
    delivery_lock();
    struct pull_delivery_entry *entry = delivery_pull_slot(id);
    if (!entry) {
        entry = &g_pulls[g_pull_next];
        g_pull_next = (g_pull_next + 1) % (sizeof g_pulls / sizeof g_pulls[0]);
        entry->counts = (struct board_pull_delivery){0};
        memcpy(entry->id, id, 32);
    }
    if (entry->counts.pulls_served < INT64_MAX)
        entry->counts.pulls_served++;
    if (at > entry->counts.last_pulled_at)
        entry->counts.last_pulled_at = at;
    if (peer)
        delivery_pull_count_peer(entry, peer);
    zcl_mutex_unlock(&g_delivery_lock);
}

bool board_delivery_send_pull(struct mesh_stream *st, const uint8_t *answer,
                              size_t len, bool roster)
{
    if (!mesh_stream_send(st, answer, len))
        return false;
    size_t offset = FLEET_BOARD_FLEET_ANSWER_HEAD;
    if (roster)
        offset += FLEET_BOARD_ROSTER_PROOF_BYTES;
    int64_t at = board_now();
    uint8_t pinned[32] = {0};
    struct board_record record;
    while (board_record_next(answer, len, &offset, &record)) {
        if (record.arrival == FLEET_BOARD_ROSTER_PINNED_ARRIVAL)
            memcpy(pinned, record.id, sizeof pinned);
        else if (memcmp(pinned, record.id, sizeof pinned) == 0)
            continue;
        board_delivery_note_pull(record.id, st->peer_static, at);
    }
    return true;
}

struct board_pull_delivery board_delivery_pull(const uint8_t id[32])
{
    delivery_lock();
    const struct pull_delivery_entry *entry = delivery_pull_slot(id);
    struct board_pull_delivery counts = {0};
    if (entry)
        counts = entry->counts;
    zcl_mutex_unlock(&g_delivery_lock);
    return counts;
}

static const char *delivery_result_name(uint8_t result)
{
    if (result >= sizeof(k_result_names) / sizeof(k_result_names[0]) ||
        !k_result_names[result])
        return "unknown";
    return k_result_names[result];
}

/* Real receipts take precedence over best-effort local observations. */
static void delivery_make_room_locked(void)
{
    if (g_ring_len < FLEET_BOARD_DELIVERY_RING) return;
    for (size_t i = 0; i < g_ring_len; i++) {
        size_t slot = (g_ring_head + i) % FLEET_BOARD_DELIVERY_RING;
        if (!fleet_board_delivery_is_local(&g_ring[slot])) continue;
        for (size_t j = i; j + 1 < g_ring_len; j++)
            g_ring[(g_ring_head + j) % FLEET_BOARD_DELIVERY_RING] =
                g_ring[(g_ring_head + j + 1) % FLEET_BOARD_DELIVERY_RING];
        g_ring_len--;
        return;
    }
    g_ring_head = (g_ring_head + 1) % FLEET_BOARD_DELIVERY_RING;
    g_ring_len--;
    atomic_fetch_add_explicit(&g_ring_dropped, 1, memory_order_relaxed);
}

/* Append a note after making room. Caller holds the lock. */
static void delivery_put_locked(const uint8_t peer[32], const uint8_t id[32],
                                uint8_t verdict, const char *reason, int64_t at)
{
    delivery_make_room_locked();
    struct db_fleet_board_delivery *d =
        &g_ring[(g_ring_head + g_ring_len) % FLEET_BOARD_DELIVERY_RING];
    memset(d, 0, sizeof(*d));
    memcpy(d->post_id, id, 32);
    memcpy(d->peer, peer, 32);
    d->verdict = verdict;
    (void)snprintf(d->reason, sizeof(d->reason), "%s", reason);
    d->at = at;
    g_ring_len++;
    atomic_store_explicit(&g_ring_count, g_ring_len, memory_order_relaxed);
}

/* What record `i` of a receipt says. A committed receipt that names no
 * verdict for the record says nothing about it (unknown, never "stored"). A
 * refusal the receiver gives about itself rather than the post (busy, store
 * full, storage, a node-wide quota) comes without a result code by design;
 * it is named as such rather than left blank. */
static void delivery_receipt_answer(const struct board_push_receipt *rc,
                                    unsigned i, uint8_t *verdict,
                                    const char **reason)
{
    *verdict = k_code_verdict[rc->code];
    *reason = board_push_code_name(rc->code);
    if (rc->code != FLEET_BOARD_PUSH_CODE_COMMITTED)
        return;
    if (i >= rc->n) {
        *verdict = FLEET_BOARD_DELIVERY_UNKNOWN;
        *reason = "no_record_verdict";
        return;
    }
    *verdict = rc->rec[i].verdict;
    if (*verdict <= FLEET_BOARD_DELIVERY_HELD)
        *reason = "";
    else if (rc->rec[i].result == FLEET_BOARD_OK)
        *reason = "receiver_state";
    else
        *reason = delivery_result_name(rc->rec[i].result);
}

void board_delivery_record(const uint8_t peer[32], const uint8_t ids[][32], uint8_t n,
                           const struct board_push_receipt *receipt, const char *reason,
                           int64_t at, const struct board_transport_stats *stats)
{
    if (!peer || !ids || (receipt && receipt->code >= FLEET_BOARD_PUSH_CODES))
        return;
    delivery_lock();
    for (unsigned i = 0; i < n && i < FLEET_BOARD_PUSH_POSTS_MAX; i++) {
        uint8_t verdict = FLEET_BOARD_DELIVERY_UNKNOWN;
        if (receipt) delivery_receipt_answer(receipt, i, &verdict, &reason);
        delivery_put_locked(peer, ids[i], verdict, reason, at);
        if (stats)
            g_ring[(g_ring_head + g_ring_len - 1) % FLEET_BOARD_DELIVERY_RING].stats = *stats;
    }
    zcl_mutex_unlock(&g_delivery_lock);
}

void board_delivery_note_receipt(const uint8_t peer[32], const uint8_t ids[][32],
                                 uint8_t n, const struct board_push_receipt *rc,
                                 int64_t at)
{
    if (rc) board_delivery_record(peer, ids, n, rc, "", at, NULL);
}

void board_delivery_note_unanswered(const uint8_t peer[32], const uint8_t ids[][32],
                                    uint8_t n, const char *reason, int64_t at)
{
    if (reason) board_delivery_record(peer, ids, n, NULL, reason, at, NULL);
}

/* A pre-open observation must never evict or block a pending peer answer. */
bool board_delivery_note_local(const uint8_t peer[32], const uint8_t id[32],
                               const char *reason, int64_t at)
{
    if (!peer || !id || !reason) return false;
    struct db_fleet_board_delivery d = { .verdict = FLEET_BOARD_DELIVERY_UNKNOWN };
    (void)snprintf(d.reason, sizeof d.reason, "%s", reason);
    if (!fleet_board_delivery_is_local(&d)) return false;
    delivery_lock();
    bool room = g_ring_len < FLEET_BOARD_DELIVERY_RING;
    for (size_t i = 0; room && i < g_ring_len; i++) {
        const struct db_fleet_board_delivery *pending =
            &g_ring[(g_ring_head + i) % FLEET_BOARD_DELIVERY_RING];
        if (!memcmp(pending->post_id, id, 32) && !memcmp(pending->peer, peer, 32))
            room = false;
    }
    if (room) delivery_put_locked(peer, id, FLEET_BOARD_DELIVERY_UNKNOWN, reason, at);
    zcl_mutex_unlock(&g_delivery_lock);
    return room;
}

/* Take the oldest note, false when the ring is empty. */
static bool delivery_take(struct db_fleet_board_delivery *out)
{
    delivery_lock();
    bool any = g_ring_len > 0;
    if (any) {
        *out = g_ring[g_ring_head];
        g_ring_head = (g_ring_head + 1) % FLEET_BOARD_DELIVERY_RING;
        g_ring_len--;
        atomic_store_explicit(&g_ring_count, g_ring_len, memory_order_relaxed);
    }
    zcl_mutex_unlock(&g_delivery_lock);
    return any;
}

static bool delivery_store_free(struct node_db *store)
{
    struct node_db_status status;
    node_db_get_status(store, &status);
    return !status.tx_open;
}

size_t board_delivery_flush(struct node_db *store)
{
    if (!store || !store->open ||
        atomic_load_explicit(&g_ring_count, memory_order_relaxed) == 0)
        return 0;
    /* Somebody else's transaction is open: the notes wait for a later tick
     * rather than join it. */
    if (!delivery_store_free(store))
        return 0;
    size_t saved = 0, taken = 0;
    struct db_fleet_board_delivery d;
    while (taken < FLEET_BOARD_DELIVERY_RING && delivery_take(&d)) {
        taken++;
        if (db_fleet_board_delivery_save(store, &d)) {
            saved++;
            continue;
        }
        atomic_fetch_add_explicit(&g_ring_dropped, 1, memory_order_relaxed);
        LOG_WARN("fleet.board", "a delivery note could not be saved and was "
                 "dropped; the push itself is unaffected");
    }
    if (saved > 0 && !db_fleet_board_delivery_prune(store, FLEET_BOARD_DELIVERY_KEEP))
        LOG_WARN("fleet.board", "Could not remove old delivery records; they "
                 "will keep using storage until a later cleanup succeeds.");
    return saved;
}

bool board_delivery_pending_for(const uint8_t id[32], const uint8_t peer[32])
{
    bool found = false;
    delivery_lock();
    for (size_t i = 0; i < g_ring_len; ++i) {
        const struct db_fleet_board_delivery *d = &g_ring[(g_ring_head + i) % FLEET_BOARD_DELIVERY_RING];
        if (!fleet_board_delivery_is_local(d) && !memcmp(d->post_id, id, 32) &&
            !memcmp(d->peer, peer, 32)) { found = true; break; }
    }
    zcl_mutex_unlock(&g_delivery_lock);
    return found;
}

uint64_t board_delivery_dropped(void)
{
    return atomic_load_explicit(&g_ring_dropped, memory_order_relaxed);
}

void board_delivery_forget(void)
{
    delivery_lock();
    memset(g_pulls, 0, sizeof g_pulls);
    g_pull_next = 0;
    g_ring_head = 0;
    g_ring_len = 0;
    atomic_store_explicit(&g_ring_count, 0, memory_order_relaxed);
    atomic_store_explicit(&g_ring_dropped, 0, memory_order_relaxed);
    zcl_mutex_unlock(&g_delivery_lock);
}
