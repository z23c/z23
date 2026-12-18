/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_swarm_node — the slice-12 swarm engine: scheduler, serving
 * decisions, and slice-11 accounting over the content.v2 swarm codec.
 * Pure: no sockets, no wall clock, no threads. See the public header for
 * the full contract (chunk binding, credit discipline, policy
 * consumption, scheduler shape, resume, threading). */

#include "vcs/package_swarm_node.h"

#include "vcs/package_manifest.h"
#include "vcs/package_public_shape.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"

#include "package_store_priv.h" /* store_atomic_write/mkdir/rm_rf */
#include "package_swarm_priv.h"
#include "package_swarm_record.h"
#include "vcs_priv.h"

#include "base/hex.h"
#include "platform/positioned_file.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <dirent.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SWARM_LOG "vcs.swarm"

static uint64_t nonce_bump(struct vcs_swarm_engine *engine);
void vcs_swarm_derive_request_id32(const uint8_t key[33], uint64_t request_id,
                                   const uint8_t root[32], uint8_t out[32]);
size_t vcs_swarm_provider_set(uint64_t *out, size_t capacity,
                              const uint64_t *peers, size_t count);
#define bitmap_get vcs_swarm_bitmap_get
#define bitmap_set vcs_swarm_bitmap_set
#define derive_request_id32 vcs_swarm_derive_request_id32
#define dl_peer_allowed(d, p) vcs_swarm_provider_allowed(                 \
    (d)->provider_restricted, (d)->provider_peers, (d)->provider_count, (p))
#define dl_set_providers(d, p, n) ((d)->provider_count =                  \
    vcs_swarm_provider_set((d)->provider_peers, VCS_SWARM_PROVIDER_MAX, p, n))

/* ── small helpers ──────────────────────────────────────────────────── */

int vcs_swarm_peer_slot(const struct vcs_swarm_engine *engine, uint64_t peer)
{
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (engine->peers[i].used && engine->peers[i].id == peer)
            return (int)i;
    return -1;
}

/* Shared with package_swarm_stalled.c (declared in package_swarm_priv.h). */
static int peer_ad_index(const struct swarm_peer *peer,
                         const uint8_t root[32])
{
    for (size_t i = 0; i < peer->ad_count; i++)
        if (memcmp(peer->ads[i], root, 32) == 0)
            return (int)i;
    return -1;
}

bool peer_advertises(const struct swarm_peer *peer,
                     const uint8_t root[32])
{
    return peer_ad_index(peer, root) >= 0;
}

static void peer_prune_expired_offers(struct swarm_peer *peer, uint64_t now)
{
    size_t write = 0;
    for (size_t read = 0; read < peer->ad_count; read++) {
        uint64_t expiry = peer->ad_expires_at[read];
        if (expiry != 0 && expiry <= now)
            continue;
        if (write != read) {
            memcpy(peer->ads[write], peer->ads[read], 32);
            peer->ad_expires_at[write] = expiry;
        }
        write++;
    }
    peer->ad_count = write;
}

/* A provider-directed fetch is already bound to explicit authenticated
 * transport handles by its caller.  Requiring those same handles to win the
 * unrelated broadcast ANNOUNCE rate limit makes the restriction unusable:
 * a newly published immutable root can sit forever behind older announces.
 * Ordinary discovery still requires an advertisement. */
bool vcs_swarm_peer_offers_download(const struct swarm_download *dl,
                                 const struct swarm_peer *peer)
{
    return peer->used && dl_peer_allowed(dl, peer->id) &&
           (dl->provider_restricted || peer_advertises(peer, dl->root));
}

static struct swarm_download *dl_find(struct vcs_swarm_engine *engine,
                                      const uint8_t root[32])
{
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++)
        if (engine->dls[i].used &&
            memcmp(engine->dls[i].root, root, 32) == 0)
            return &engine->dls[i];
    return NULL;
}

/* ── slice-11 accounting (book NULL = accounting skipped) ───────────── */

static void book_no_credit(struct vcs_swarm_engine *engine,
                           const struct swarm_peer *peer,
                           enum vcs_policy_no_credit kind, uint64_t bytes,
                           int64_t day)
{
    if (!engine->book)
        return;
    if (vcs_service_record_no_credit(engine->book, peer->key, kind, bytes,
                                     day) == VCS_SERVICE_RECORD_IO)
        LOG_WARN(SWARM_LOG, "no-credit record I/O failed (kind=%s)",
                 vcs_policy_no_credit_string(kind));
}

/* Returns the key's offence total after recording (0 without a book). */
static uint32_t book_offence(struct vcs_swarm_engine *engine,
                             const struct swarm_peer *peer,
                             enum vcs_policy_offence kind, int64_t day)
{
    if (!engine->book)
        return 0;
    if (vcs_service_record_offence(engine->book, peer->key, kind, day) ==
        VCS_SERVICE_RECORD_IO)
        LOG_WARN(SWARM_LOG, "offence record I/O failed (kind=%s)",
                 vcs_policy_offence_string(kind));
    struct vcs_service_key_totals totals;
    if (!vcs_service_key_totals(engine->book, peer->key, -1, &totals))
        return 0;
    return totals.offence_total;
}

static struct vcs_swarm_transfer *root_xfer_slot(struct swarm_peer *peer,
                                                const uint8_t root[32])
{
    for (size_t i = 0; i < peer->root_xfer_count; i++)
        if (!memcmp(peer->root_xfers[i].package_root, root, 32))
            return &peer->root_xfers[i];
    size_t slot;
    if (peer->root_xfer_count < VCS_SWARM_TRANSFER_ROOTS_PER_PEER)
        slot = peer->root_xfer_count++;
    else {
        slot = peer->root_xfer_next;
        peer->root_xfer_next = (uint8_t)((slot + 1) % VCS_SWARM_TRANSFER_ROOTS_PER_PEER);
        if (peer->root_xfer_evictions < UINT32_MAX) peer->root_xfer_evictions++;
    }
    struct vcs_swarm_transfer *entry = &peer->root_xfers[slot];
    memset(entry, 0, sizeof(*entry));
    memcpy(entry->package_root, root, 32);
    return entry;
}

static void xfer_note(struct swarm_peer *peer, const uint8_t root[32],
                      uint64_t bytes, bool upload)
{
    if (!peer || !root || bytes == 0)
        return;
    struct vcs_swarm_transfer *entry = root_xfer_slot(peer, root);
    if (upload) entry->served += bytes;
    else entry->fetched += bytes;
    if ((peer->xfer_served + peer->xfer_fetched) == 0 ||
        memcmp(peer->xfer_root, root, 32) == 0) {
        memcpy(peer->xfer_root, root, 32);
        if (upload)
            peer->xfer_served += bytes;
        else
            peer->xfer_fetched += bytes;
    }
}

static void book_credit_download(struct vcs_swarm_engine *engine,
                                 struct swarm_peer *peer, uint64_t request_id,
                                 const uint8_t root[32], uint64_t bytes,
                                 int64_t day)
{
    xfer_note(peer, root, bytes, false);
    if (!engine->book)
        return;
    uint8_t id32[32];
    derive_request_id32(peer->key, request_id, root, id32);
    enum vcs_service_credit_result r = vcs_service_credit_download(
        engine->book, peer->key, id32, bytes, day);
    if (r != VCS_SERVICE_CREDIT_OK && r != VCS_SERVICE_CREDIT_DUPLICATE)
        LOG_WARN(SWARM_LOG, "download credit refused: %s",
                 vcs_service_credit_result_string(r));
}

static void book_credit_upload(struct vcs_swarm_engine *engine,
                               struct swarm_peer *peer, uint64_t request_id,
                               const uint8_t root[32], uint64_t bytes,
                               int64_t day)
{
    xfer_note(peer, root, bytes, true);
    if (!engine->book)
        return;
    uint8_t id32[32];
    derive_request_id32(peer->key, request_id, root, id32);
    enum vcs_service_credit_result r = vcs_service_credit_upload(
        engine->book, peer->key, id32, bytes, day);
    if (r != VCS_SERVICE_CREDIT_OK && r != VCS_SERVICE_CREDIT_DUPLICATE)
        LOG_WARN(SWARM_LOG, "upload credit refused: %s",
                 vcs_service_credit_result_string(r));
}

static enum vcs_policy_tier peer_tier_locked(
    const struct vcs_swarm_engine *engine, const struct swarm_peer *peer)
{
    uint64_t earned = engine->score_fn
                          ? engine->score_fn(peer->key, engine->score_ctx)
                          : 0;
    uint64_t up = 0, down = 0;
    if (engine->book) {
        struct vcs_service_key_totals totals;
        if (vcs_service_key_totals(engine->book, peer->key, -1, &totals)) {
            up = totals.verified_bytes_uploaded;
            down = totals.verified_bytes_downloaded;
        }
    }
    return vcs_policy_tier_for(earned, up, down);
}

/* ── outbound queue ─────────────────────────────────────────────────── */

static void outq_remove(struct vcs_swarm_engine *engine, size_t offset)
{
    memmove(&engine->outq[offset], &engine->outq[offset + 1],
            (engine->outq_count - offset - 1) * sizeof(engine->outq[0]));
    engine->outq_count--;
}

static bool outq_remove_want(struct vcs_swarm_engine *engine, uint64_t id)
{
    for (size_t i = 0; i < engine->outq_count; i++) {
        if (engine->outq[i].want_id != id) continue;
        outq_remove(engine, i);
        return true;
    }
    return false;
}

bool vcs_swarm_queue_frame(struct vcs_swarm_engine *engine, uint64_t peer,
                           const struct vcs_package_swarm_message *message)
{
    uint8_t buf[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t len = 0;
    if (!vcs_package_swarm_serialize(message, buf, sizeof(buf), &len) ||
        len > VCS_SWARM_OUTBOUND_FRAME_MAX)
        LOG_FAIL(SWARM_LOG, "swarm frame does not fit the outbound queue");
    if (engine->outq_count >= VCS_SWARM_OUTBOUND_MAX) {
        /* WANTs own leases. Evict the oldest best-effort frame instead. */
        if (message->type == VCS_PACKAGE_SWARM_WANT) return false;
        size_t drop = 0;
        while (drop < engine->outq_count && engine->outq[drop].want_id != 0)
            drop++;
        if (drop == engine->outq_count) return false;
        outq_remove(engine, drop);
        LOG_WARN(SWARM_LOG, "outbound queue full: dropped oldest best-effort frame");
    }
    size_t slot = engine->outq_count;
    engine->outq[slot].peer = peer;
    engine->outq[slot].pending = NULL;
    engine->outq[slot].want_id = message->type == VCS_PACKAGE_SWARM_WANT
        ? message->body.want.request_id : 0;
    engine->outq[slot].len = (uint8_t)len;
    memcpy(engine->outq[slot].bytes, buf, len);
    engine->outq_count++;
    return true;
}

/* ── download lifecycle ─────────────────────────────────────────────── */

static bool record_persist(struct vcs_swarm_engine *engine,
                           const struct swarm_download *dl)
{
    if (!engine->persist || dl->scheduled)
        return true;
    struct vcs_swarm_record record;
    memcpy(record.root, dl->root, 32);
    record.created_day = dl->created_day;
    record.provider_restricted = dl->provider_restricted;
    record.maximum_package_bytes = dl->maximum_package_bytes;
    return vcs_swarm_record_persist(engine->zcode_dir, dl->root_hex, &record);
}

void vcs_swarm_record_delete_dl(struct vcs_swarm_engine *engine,
                                const struct swarm_download *dl)
{
    if (!engine->persist || dl->scheduled)
        return;
    vcs_swarm_record_delete(engine->zcode_dir, dl->root_hex);
}



void vcs_swarm_dl_fail(struct vcs_swarm_engine *engine,
                    struct swarm_download *dl, const char *rule)
{
    vcs_swarm_log_failure(dl, rule);
    dl->state = VCS_SWARM_DL_FAILED;
    dl->rule = rule;
    vcs_swarm_cancel_outstanding(engine, dl);
    vcs_swarm_record_delete_dl(engine, dl);
}


/* Load the tracked (staged or committed) manifest wire from the store
 * into the download. False when untracked or on parse/alloc failure. */
static bool dl_load_manifest_from_store(struct vcs_swarm_engine *engine,
                                        struct swarm_download *dl)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_store_get_manifest_wire(engine->store, dl->root, &wire,
                                            &wire_len) !=
        VCS_PACKAGE_STORE_OK)
        return false;
    bool ok = vcs_package_manifest_parse(wire, wire_len, &dl->manifest);
    free(wire);
    if (!ok)
        LOG_FAIL(SWARM_LOG, "stored manifest re-parse failed for %.16s",
                 dl->root_hex);
    dl->manifest_loaded = true;
    if (!vcs_swarm_manifest_within_bound(
            &dl->manifest, dl->maximum_package_bytes)) {
        dl_free_maps(dl);
        return false;
    }
    if (!dl_build_maps(dl)) {
        dl_free_maps(dl);
        return false;
    }
    if (!vcs_swarm_rebuild_have(engine, dl)) {
        dl_free_maps(dl);
        return false;
    }
    /* A persisted/staged manifest is a resume boundary.  Report the exact
     * verified CAS objects this engine incarnation inherited so callers can
     * distinguish resuming the graph from starting it over. */
    dl->reused_objects = dl->have_count;
    dl->reused_bytes = 0;
    for (uint32_t g = 0; g < dl->total_chunks; g++)
        if (bitmap_get(dl->have, g))
            dl->reused_bytes += vcs_swarm_chunk_len(dl, g);
    return true;
}

/* ── request issue ──────────────────────────────────────────────────── */

static uint64_t next_request_id(struct vcs_swarm_engine *engine)
{
    engine->next_request_id++;
    if ((engine->next_request_id & UINT64_C(0xffffffff)) == 0) {
        /* Low-32 wrap: re-anchor on a fresh boot nonce. */
        engine->next_request_id = nonce_bump(engine) << 32;
        engine->next_request_id++;
    }
    return engine->next_request_id;
}

static struct swarm_req *req_alloc(struct swarm_download *dl)
{
    for (size_t i = 0; i < SWARM_DL_INFLIGHT_MAX; i++)
        if (!dl->reqs[i].used)
            return &dl->reqs[i];
    return NULL;
}

/* Issue one WANT to `peer`. The request records the exact outstanding
 * object the eventual DATA must reproduce. */
bool vcs_swarm_issue_want(struct vcs_swarm_engine *engine,
    struct swarm_download *dl, struct swarm_peer *peer, uint32_t global_chunk,
    uint64_t now, uint64_t predicted_us, bool timed, bool speculative)
{
    struct swarm_req *req = req_alloc(dl);
    if (!req || engine->outq_count == VCS_SWARM_OUTBOUND_MAX)
        return false;
    uint64_t bytes = global_chunk == SWARM_MANIFEST_CHUNK
        ? VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES : vcs_swarm_chunk_len(dl, global_chunk);
    void *lease = NULL;
    peer = vcs_swarm_reserve_chunk(engine, dl, peer, global_chunk, bytes, timed, &lease);
    if (!peer) return false;
    struct vcs_package_swarm_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = VCS_PACKAGE_SWARM_WANT;
    struct vcs_package_swarm_object *want = &msg.body.want;
    memset(want, 0, sizeof(*want));
    want->request_id = next_request_id(engine);
    memcpy(want->package_root, dl->root, 32);
    if (global_chunk == SWARM_MANIFEST_CHUNK) {
        want->object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
        want->file_index = UINT32_MAX;
        want->chunk_index = UINT32_MAX;
    } else {
        want->object_kind = VCS_PACKAGE_SWARM_OBJECT_CHUNK;
        want->file_index = dl->file_of[global_chunk];
        want->chunk_index = dl->chunk_of[global_chunk];
        const struct vcs_package_file *file =
            &dl->manifest.files[want->file_index];
        memcpy(want->expected_hash,
               file->chunk_hashes + (size_t)want->chunk_index * 32u, 32);
    }
    if (!vcs_swarm_queue_frame(engine, peer->id, &msg)) {
        if (engine->budget.release) engine->budget.release(engine->budget_ctx, lease);
        return false;
    }
    dl->requested_objects++;
    if (global_chunk != SWARM_MANIFEST_CHUNK)
        dl->requested_bytes += bytes;
    bool use_monotonic = dl->scheduled;
    uint64_t start = use_monotonic ? engine->monotonic_us : now;
    uint64_t timeout = use_monotonic ? SWARM_TIMEOUT_US : VCS_SWARM_REQUEST_TIMEOUT_TICKS;
    *req = (struct swarm_req){
        .used = true, .global_chunk = global_chunk, .peer = peer->id,
        .deadline = start > UINT64_MAX - timeout ? UINT64_MAX : start + timeout,
        .issued_us = engine->monotonic_us, .predicted_us = predicted_us,
        .bytes = bytes, .lease = lease, .monotonic_timeout = use_monotonic,
        .speculative = speculative, .want = *want,
    };
    engine->outq[engine->outq_count - 1].pending = req;
    if (global_chunk != SWARM_MANIFEST_CHUNK)
        peer->last_assignment = ++engine->assignments;
    peer->inflight++;
    dl->inflight++;
    engine->inflight++;
    peer->queued_bytes += bytes;
    if (global_chunk != SWARM_MANIFEST_CHUNK) peer->queued_chunk_bytes += bytes;
    return true;
}


bool vcs_swarm_req_finish(struct vcs_swarm_engine *engine,
                       struct swarm_download *dl, struct swarm_req *req,
                       bool tombstone, bool fulfilled)
{
    bool dispatched = false;
    if (req->used) {
        int slot = vcs_swarm_peer_slot(engine, req->peer);
        dl->inflight--;
        engine->inflight--;
        if (slot >= 0) {
            struct swarm_peer *peer = &engine->peers[slot];
            peer->inflight--;
            peer->queued_bytes -= req->bytes;
            if (req->global_chunk != SWARM_MANIFEST_CHUNK)
                peer->queued_chunk_bytes -= req->bytes;
        }
        if (engine->budget.release) engine->budget.release(engine->budget_ctx, req->lease);
        req->lease = NULL;
        dispatched = !outq_remove_want(engine, req->want.request_id);
    }
    if (tombstone) {
        struct swarm_tombstone *t = vcs_swarm_find_tombstone(dl, req->want.request_id);
        if (!t) {
            t = &dl->tombs[dl->tomb_pos];
            dl->tomb_pos = (dl->tomb_pos + 1) % VCS_SWARM_TOMBSTONES_PER_DL;
            if (dl->tomb_count < VCS_SWARM_TOMBSTONES_PER_DL)
                dl->tomb_count++;
        }
        memset(t, 0, sizeof(*t));
        t->id = req->want.request_id;
        t->peer = req->peer;
        t->fulfilled = fulfilled;
    }
    req->used = false;
    return dispatched;
}

/* 0 = no tombstone, 1 = fulfilled (replay offence), 2 = cancelled. */
static int tombstone_kind(const struct vcs_swarm_engine *engine,
    const struct swarm_download *dl, const struct vcs_package_swarm_object *object,
    uint64_t peer)
{
    if (dl)
        for (size_t i = 0; i < dl->tomb_count; i++)
            if (dl->tombs[i].id == object->request_id && dl->tombs[i].peer == peer)
                return dl->tombs[i].fulfilled ? 1 : 2;
    for (size_t i = 0; i < sizeof(engine->retired) / sizeof(engine->retired[0]); i++) {
        const struct swarm_retired_request *r = &engine->retired[i];
        if (r->id == object->request_id && r->peer == peer &&
            memcmp(r->root, object->package_root, 32) == 0)
            return r->fulfilled ? 1 : 2;
    }
    return 0;
}

static void retire_download(struct vcs_swarm_engine *engine, struct swarm_download *dl)
{
    for (size_t i = 0; i < dl->tomb_count; i++) {
        const struct swarm_tombstone *t = &dl->tombs[i];
        struct swarm_retired_request *r = &engine->retired[engine->retired_pos];
        engine->retired_pos = (engine->retired_pos + 1) %
            (sizeof(engine->retired) / sizeof(engine->retired[0]));
        *r = (struct swarm_retired_request){
            .id = t->id, .peer = t->peer, .fulfilled = t->fulfilled,
        };
        memcpy(r->root, dl->root, 32);
    }
    dl_reset(dl);
}

/* ── inbound frame handlers (lock held) ─────────────────────────────── */

static void handle_announce(struct vcs_swarm_engine *engine,
                            struct swarm_peer *peer,
                            const struct vcs_package_swarm_announce *a,
                            size_t frame_len, int64_t day, uint64_t now,
                            struct vcs_swarm_frame_result *res)
{
    /* Announcements NEVER earn credit — recorded on every announce. */
    book_no_credit(engine, peer, VCS_POLICY_NO_CREDIT_ANNOUNCEMENT,
                   frame_len, day);
    if (peer->announce_count == 0 || now >= peer->announce_start +
                                      VCS_SWARM_ANNOUNCE_WINDOW_TICKS) {
        peer->announce_start = now;
        peer->announce_count = 0;
    }
    /* Keep-alive of a root already in peer->ads[] is accepted and does
     * not consume the unique-root inventory quota or raise ANNOUNCE_FLOOD. */
    int existing = peer_ad_index(peer, a->package_root);
    if (existing >= 0) {
        /* A live authenticated ANNOUNCE supersedes finite DHT evidence for
         * this transport session. Disconnect still clears the whole table. */
        peer->ad_expires_at[existing] = 0;
        return;
    }
    struct vcs_policy_decision d =
        vcs_policy_check_announce(peer->tier, peer->announce_count);
    if (!d.allow) {
        uint32_t total = book_offence(engine, peer,
                                      VCS_POLICY_OFFENCE_ANNOUNCE_FLOOD,
                                      day);
        res->penalty = VCS_SWARM_PENALTY_ANNOUNCE_FLOOD;
        res->rule = d.rule;
        res->disconnect_peer =
            total >= VCS_POLICY_OFFENCE_DISCONNECT_THRESHOLD;
        return;
    }
    peer->announce_count++;
    if (peer->ad_count < VCS_SWARM_MAX_PEER_ADS) {
        memcpy(peer->ads[peer->ad_count], a->package_root, 32);
        peer->ad_expires_at[peer->ad_count++] = 0;
    }
}

/* Load the serve-cache manifest for a root. False when untracked. */
bool vcs_swarm_serve_cache_load(struct vcs_swarm_engine *engine,
                                const uint8_t root[32])
{
    if (engine->serve_loaded &&
        memcmp(engine->serve_root, root, 32) == 0)
        return true;
    if (engine->serve_loaded) {
        vcs_package_manifest_free(&engine->serve_manifest);
        engine->serve_loaded = false;
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_store_get_manifest_wire(engine->store, root, &wire,
                                            &wire_len) !=
        VCS_PACKAGE_STORE_OK) {
        free(wire);
        return false;
    }
    bool ok =
        vcs_package_manifest_parse(wire, wire_len, &engine->serve_manifest);
    free(wire);
    if (!ok)
        LOG_FAIL(SWARM_LOG, "serve manifest parse failed");
    memcpy(engine->serve_root, root, 32);
    engine->serve_loaded = true;
    return true;
}

static void serve_manifest_want(struct vcs_swarm_engine *engine,
                                struct swarm_peer *peer,
                                const struct vcs_package_swarm_object *want,
                                int64_t day, uint64_t now, struct vcs_swarm_frame_result *res)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (vcs_package_store_get_manifest_wire(engine->store,
                                            want->package_root, &wire,
                                            &wire_len) !=
        VCS_PACKAGE_STORE_OK) {
        free(wire);
        SWARM_DROP(VCS_SWARM_DROP_MANIFEST_UNTRACKED, "manifest want: not tracked here");
        return; /* no offence */
    }
    struct vcs_package_swarm_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = VCS_PACKAGE_SWARM_DATA;
    msg.body.data.object = *want;
    msg.body.data.bytes = wire;
    msg.body.data.bytes_len = (uint32_t)wire_len;
    size_t need = vcs_package_swarm_wire_size(&msg);
    uint8_t *reply = zcl_malloc(need, "vcs_swarm_manifest_reply");
    if (!reply) {
        free(wire);
        LOG_WARN(SWARM_LOG, "manifest reply allocation failed");
        return;
    }
    size_t reply_len = 0; bool ok = vcs_package_swarm_serialize(&msg, reply, need, &reply_len);
    free(wire);
    if (!ok) {
        free(reply);
        LOG_WARN(SWARM_LOG, "manifest reply serialization failed");
        return;
    }
    book_credit_upload(engine, peer, want->request_id, want->package_root,
                       wire_len, day);
    peer->verified_served += wire_len;
    vcs_swarm_serve_note_object(engine, peer, want, true, now);
    res->reply = reply;
    res->reply_len = reply_len;
}

static void serve_chunk_want(struct vcs_swarm_engine *engine,
                             struct swarm_peer *peer,
                             const struct vcs_package_swarm_object *want,
                             int64_t day, uint64_t now, struct vcs_swarm_frame_result *res)
{
    if (!vcs_swarm_serve_cache_load(engine, want->package_root)) {
        SWARM_DROP(VCS_SWARM_DROP_CHUNK_UNTRACKED, "chunk want: not tracked here");
        return;
    }
    const struct vcs_package_manifest *m = &engine->serve_manifest;
    if (want->file_index >= m->count ||
        want->chunk_index >= m->files[want->file_index].chunk_count) {
        SWARM_DROP(VCS_SWARM_DROP_CHUNK_COORDINATE, "chunk want: index outside the manifest");
        return;
    }
    const struct vcs_package_file *file = &m->files[want->file_index];
    /* The WANT's expected hash must equal the manifest's commitment at
     * those coordinates — otherwise the requester is fishing for bytes
     * under a root it does not actually hold. Silent no-serve. */
    if (memcmp(file->chunk_hashes + (size_t)want->chunk_index * 32u,
               want->expected_hash, 32) != 0) {
        SWARM_DROP(VCS_SWARM_DROP_CHUNK_HASH, "chunk want: expected hash is not the manifest's");
        return;
    }
    uint8_t *chunk = NULL;
    size_t chunk_len = 0;
    if (vcs_package_store_get_chunk_at(engine->store, want->package_root,
                                       want->file_index, want->chunk_index,
                                       &chunk, &chunk_len) !=
        VCS_PACKAGE_STORE_OK) {
        SWARM_DROP(VCS_SWARM_DROP_CHUNK_MISSING, "chunk want: tracked but the chunk is not held");
        return;
    }
    struct vcs_package_swarm_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.type = VCS_PACKAGE_SWARM_DATA;
    msg.body.data.object = *want;
    msg.body.data.bytes = chunk;
    msg.body.data.bytes_len = (uint32_t)chunk_len;
    size_t need = vcs_package_swarm_wire_size(&msg);
    uint8_t *reply = zcl_malloc(need, "vcs_swarm_chunk_reply");
    if (!reply) {
        free(chunk);
        LOG_WARN(SWARM_LOG, "chunk reply allocation failed");
        return;
    }
    size_t reply_len = 0; bool ok = vcs_package_swarm_serialize(&msg, reply, need, &reply_len);
    free(chunk);
    if (!ok) {
        free(reply);
        LOG_WARN(SWARM_LOG, "chunk reply serialization failed");
        return;
    }
    book_credit_upload(engine, peer, want->request_id, want->package_root,
                       chunk_len, day);
    peer->verified_served += chunk_len;
    vcs_swarm_serve_note_object(engine, peer, want, false, now);
    res->reply = reply;
    res->reply_len = reply_len;
}

static void handle_want(struct vcs_swarm_engine *engine,
                        struct swarm_peer *peer,
                        const struct vcs_package_swarm_object *want,
                        size_t frame_len, int64_t day, uint64_t now,
                        struct vcs_swarm_frame_result *res)
{
    /* Replay window: a repeated request id is always a replay (retries
     * use fresh ids). No service, no credit, named offence. */
    for (size_t i = 0; i < peer->seen_count; i++) {
        if (peer->seen[i] == want->request_id) {
            LOG_WARN(SWARM_LOG, "duplicate want %llu refused",
                     (unsigned long long)want->request_id);
            book_offence(engine, peer,
                         VCS_POLICY_OFFENCE_DUPLICATE_REQUEST, day);
            book_no_credit(engine, peer,
                           VCS_POLICY_NO_CREDIT_DUPLICATE_REQUEST,
                           frame_len, day);
            res->penalty = VCS_SWARM_PENALTY_REPLAYED_REQUEST;
            res->rule = "duplicate-request";
            return;
        }
    }
    if (peer->burst_count == 0 ||
        now >= peer->burst_start + VCS_SWARM_BURST_WINDOW_TICKS) {
        peer->burst_start = now;
        peer->burst_count = 0;
    }
    struct vcs_policy_decision d =
        vcs_policy_check_request_burst(peer->tier, peer->burst_count);
    if (!d.allow) {
        LOG_WARN(SWARM_LOG, "want refused: %s (burst window hot)",
                 d.rule);
        uint32_t total = book_offence(engine, peer,
                                      VCS_POLICY_OFFENCE_REQUEST_FLOOD,
                                      day);
        res->penalty = VCS_SWARM_PENALTY_REQUEST_FLOOD;
        res->rule = d.rule;
        res->disconnect_peer =
            total >= VCS_POLICY_OFFENCE_DISCONNECT_THRESHOLD;
        return;
    }
    peer->burst_count++;
    peer->seen[peer->seen_pos] = want->request_id;
    peer->seen_pos = (peer->seen_pos + 1) % VCS_SWARM_SEEN_IDS_PER_PEER;
    if (peer->seen_count < VCS_SWARM_SEEN_IDS_PER_PEER)
        peer->seen_count++;
    if (!engine->store) {
        SWARM_DROP(VCS_SWARM_DROP_NO_STORE, "want dropped: the swarm engine has no package store");
        return;
    }
    /* Public-hosting admission. Refusing is not an offence: the requester
     * has no way to know what this node will host, so it costs them
     * nothing but gets a named rule instead of silence. The rule is also
     * the operator's only clue when a fetch stalls against this node, so
     * it reaches the log too — the wire stays silent, the log does not. */
    const char *rule = NULL;
    if (!vcs_swarm_public_serveable(engine, want->package_root, &rule)) {
        char root_hex[65];
        zcl_hex_encode(want->package_root, 32, root_hex);
        LOG_WARN(SWARM_LOG, "refused want for %.16s: %s", root_hex, rule);
        res->rule = rule;
        return;
    }
    if (want->object_kind == VCS_PACKAGE_SWARM_OBJECT_MANIFEST)
        serve_manifest_want(engine, peer, want, day, now, res);
    else
        serve_chunk_want(engine, peer, want, day, now, res);
}


/* Cancel every outstanding request of a download (completion/cancel
 * path): queue CANCEL frames and tombstone the ids as cancelled. */
void vcs_swarm_cancel_request(struct vcs_swarm_engine *engine,
    struct swarm_download *dl, struct swarm_req *req)
{
    struct vcs_package_swarm_message msg = {.type = VCS_PACKAGE_SWARM_CANCEL};
    msg.body.cancel.request_id = req->want.request_id;
    memcpy(msg.body.cancel.package_root, dl->root, 32);
    uint64_t peer = req->peer;
    if (vcs_swarm_req_finish(engine, dl, req, true, false) || !dl->scheduled)
        vcs_swarm_queue_frame(engine, peer, &msg);
}

void vcs_swarm_cancel_outstanding(struct vcs_swarm_engine *engine,
                                  struct swarm_download *dl)
{
    vcs_swarm_timeout_grace_clear(dl, 0);
    for (size_t i = 0; i < SWARM_DL_INFLIGHT_MAX; i++) {
        struct swarm_req *req = &dl->reqs[i];
        if (req->used) vcs_swarm_cancel_request(engine, dl, req);
    }
}

static void handle_data_manifest(struct vcs_swarm_engine *engine,
                                 struct swarm_peer *peer,
                                 struct swarm_download *dl,
                                 struct swarm_req *req,
                                 const struct vcs_package_swarm_data *data,
                                 int64_t day, struct vcs_swarm_frame_result *res)
{
    if (!vcs_package_swarm_verify_data(NULL, &req->want, data)) {
        book_offence(engine, peer, VCS_POLICY_OFFENCE_INVALID_CHUNK, day);
        book_no_credit(engine, peer, VCS_POLICY_NO_CREDIT_UNVERIFIED,
                       data->bytes_len, day);
        dl->manifest_failed_mask |=
            UINT64_C(1) << (size_t)vcs_swarm_peer_slot(engine, peer->id);
        dl->manifest_attempts++;
        vcs_swarm_req_finish(engine, dl, req, false, false);
        res->penalty = VCS_SWARM_PENALTY_INVALID_DATA;
        res->rule = "invalid-chunk";
        return;
    }
    /* Verified against the announced root and parsed against the persistent
     * caller byte ceiling BEFORE the store sees it or any chunk is wanted. */
    struct vcs_package_manifest parsed;
    if (!vcs_package_manifest_parse(data->bytes, data->bytes_len, &parsed)) {
        vcs_swarm_req_finish(engine, dl, req, true, false);
        vcs_swarm_dl_fail(engine, dl, "manifest-reparse-failed");
        res->rule = dl->rule;
        return;
    }
    dl->manifest = parsed;
    dl->manifest_loaded = true;
    if (!vcs_swarm_manifest_within_bound(
            &dl->manifest, dl->maximum_package_bytes)) {
        vcs_swarm_req_finish(engine, dl, req, true, false);
        vcs_swarm_dl_fail(engine, dl, "maximum-package-bytes-exceeded");
        res->rule = dl->rule;
        return;
    }
    enum vcs_package_store_result sr = vcs_package_store_put_manifest_resync(
        engine->store, data->bytes, data->bytes_len, NULL);
    if (sr != VCS_PACKAGE_STORE_OK) {
        vcs_swarm_req_finish(engine, dl, req, true, false);
        vcs_swarm_dl_fail(engine, dl, vcs_package_store_result_string(sr));
        res->rule = dl->rule;
        return;
    }
    if (!dl_build_maps(dl)) {
        vcs_swarm_req_finish(engine, dl, req, true, false);
        vcs_swarm_dl_fail(engine, dl, "allocation-failed");
        res->rule = dl->rule;
        return;
    }
    if (!vcs_swarm_rebuild_have(engine, dl)) {
        vcs_swarm_req_finish(engine, dl, req, true, false);
        vcs_swarm_dl_fail(engine, dl, "local-chunk-verification-failed");
        res->rule = dl->rule;
        return;
    }
    dl->reused_objects = dl->have_count;
    for (uint32_t g = 0; g < dl->total_chunks; g++)
        if (bitmap_get(dl->have, g))
            dl->reused_bytes += vcs_swarm_chunk_len(dl, g);
    book_credit_download(engine, peer, req->want.request_id, dl->root,
                         data->bytes_len, day);
    peer->verified_from += data->bytes_len;
    /* A manifest's exact byte length is learned only from the verified DATA;
     * chunk lengths are committed by the manifest and counted at WANT time. */
    dl->requested_bytes += data->bytes_len;
    dl->transferred_bytes += data->bytes_len;
    dl->transferred_objects++;
    dl->fetched_bytes += data->bytes_len;
    vcs_swarm_note_verified(engine, peer, req, data->bytes_len);
    vcs_swarm_req_finish(engine, dl, req, true, true);
    if (dl->total_chunks == 0 || dl->have_count == dl->total_chunks) {
        vcs_swarm_complete_download(engine, dl);
        return;
    }
    dl->state = VCS_SWARM_DL_CHUNKS;
    record_persist(engine, dl);
}

/* A verified chunk supersedes any retry for those same coordinates. */
static void cancel_chunk_retries(struct vcs_swarm_engine *engine,
                                  struct swarm_download *dl,
                                  const struct swarm_req *accepted)
{
    for (size_t i = 0; i < SWARM_DL_INFLIGHT_MAX; i++) {
        struct swarm_req *r = &dl->reqs[i];
        if (!r->used || r->global_chunk != accepted->global_chunk ||
            r->want.request_id == accepted->want.request_id) continue;
        vcs_swarm_cancel_request(engine, dl, r);
    }
}

static void handle_data_chunk(struct vcs_swarm_engine *engine,
                              struct swarm_peer *peer,
                              struct swarm_download *dl,
                              struct swarm_req *req,
                              const struct vcs_package_swarm_data *data,
                              int64_t day, uint64_t now, struct vcs_swarm_frame_result *res)
{
    uint32_t g = req->global_chunk;
    if (!vcs_package_swarm_verify_data(&dl->manifest, &req->want, data)) {
        book_offence(engine, peer, VCS_POLICY_OFFENCE_INVALID_CHUNK, day);
        book_no_credit(engine, peer, VCS_POLICY_NO_CREDIT_INVALID_CHUNK,
                       data->bytes_len, day);
        int slot = vcs_swarm_peer_slot(engine, peer->id);
        if (slot >= 0)
            dl->peer_failed[g] |= UINT64_C(1) << (size_t)slot;
        bool active = req->used;
        vcs_swarm_req_finish(engine, dl, req, false, false);
        if (active && !vcs_swarm_has_request(dl, g)) dl->chunk_attempts[g]++;
        vcs_swarm_invalid_chunk(dl, g);
        if (!vcs_swarm_has_request(dl, g) &&
            dl->chunk_attempts[g] >= VCS_SWARM_MAX_CHUNK_ATTEMPTS)
            vcs_swarm_dl_fail(engine, dl, "chunk-attempts-exhausted");
        res->penalty = VCS_SWARM_PENALTY_INVALID_DATA;
        peer->error_us = SWARM_TIMEOUT_US;
        vcs_swarm_note_timeout(engine, req);
        res->rule = "invalid-chunk";
        return;
    }
    const char *path = dl->manifest.files[dl->file_of[g]].path;
    enum vcs_package_store_result sr = vcs_package_store_put_chunk(
        engine->store, dl->root, path, dl->chunk_of[g], data->bytes,
        data->bytes_len);
    if (sr != VCS_PACKAGE_STORE_OK) {
        vcs_swarm_req_finish(engine, dl, req, true, false);
        vcs_swarm_dl_fail(engine, dl, vcs_package_store_result_string(sr));
        res->rule = dl->rule;
        return;
    }
    if (!bitmap_get(dl->have, g)) {
        bitmap_set(dl->have, g);
        dl->have_count++;
    }
    cancel_chunk_retries(engine, dl, req);
    book_credit_download(engine, peer, req->want.request_id, dl->root,
                         data->bytes_len, day);
    peer->verified_from += data->bytes_len;
    dl->transferred_bytes += data->bytes_len;
    dl->transferred_objects++;
    dl->fetched_bytes += data->bytes_len;
    vcs_swarm_tick_verified(peer, req, now);
    vcs_swarm_note_verified(engine, peer, req, data->bytes_len);
    vcs_swarm_req_finish(engine, dl, req, true, true);
    if (dl->have_count == dl->total_chunks)
        vcs_swarm_complete_download(engine, dl);
}

/* Fulfilled ids are replays. A cancelled id can still arrive in flight. */
static void handle_unmatched_data(struct vcs_swarm_engine *engine,
    struct swarm_peer *peer, const struct swarm_download *dl,
    const struct vcs_package_swarm_data *data, int64_t day,
    struct vcs_swarm_frame_result *res)
{
    int kind = tombstone_kind(engine, dl, &data->object, peer->id);
    if (kind == 1) {
        book_offence(engine, peer, VCS_POLICY_OFFENCE_DUPLICATE_REQUEST, day);
        book_no_credit(engine, peer, VCS_POLICY_NO_CREDIT_DUPLICATE_REQUEST,
                       data->bytes_len, day);
        res->penalty = VCS_SWARM_PENALTY_REPLAYED_DATA;
        res->rule = "duplicate-request";
        return;
    }
    if (kind != 2) {
        uint32_t total = book_offence(engine, peer, VCS_POLICY_OFFENCE_UNREQUESTED_BYTES, day);
        res->penalty = VCS_SWARM_PENALTY_UNREQUESTED_DATA;
        res->rule = "unrequested-bytes";
        res->disconnect_peer = total >= VCS_POLICY_OFFENCE_DISCONNECT_THRESHOLD;
    }
    book_no_credit(engine, peer, VCS_POLICY_NO_CREDIT_UNREQUESTED, data->bytes_len, day);
}

static void handle_wrong_data_kind(struct vcs_swarm_engine *engine,
    struct swarm_peer *peer, struct swarm_download *dl, struct swarm_req *req,
    const struct vcs_package_swarm_data *data, int64_t day,
    struct vcs_swarm_frame_result *res)
{
    book_offence(engine, peer, VCS_POLICY_OFFENCE_INVALID_CHUNK, day);
    book_no_credit(engine, peer, VCS_POLICY_NO_CREDIT_INVALID_CHUNK,
                   data->bytes_len, day);
    uint32_t g = req->global_chunk;
    uint64_t bit = UINT64_C(1) << (size_t)(peer - engine->peers);
    if (g == SWARM_MANIFEST_CHUNK)
        dl->manifest_failed_mask |= bit;
    else
        dl->peer_failed[g] |= bit;
    bool active = req->used;
    vcs_swarm_req_finish(engine, dl, req, false, false);
    if (g != SWARM_MANIFEST_CHUNK) {
        bool pending = vcs_swarm_has_request(dl, g);
        if (active && !pending) dl->chunk_attempts[g]++;
        vcs_swarm_invalid_chunk(dl, g);
        if (!pending && dl->chunk_attempts[g] >= VCS_SWARM_MAX_CHUNK_ATTEMPTS)
            vcs_swarm_dl_fail(engine, dl, "chunk-attempts-exhausted");
    } else if (active) dl->manifest_attempts++;
    res->penalty = VCS_SWARM_PENALTY_INVALID_DATA;
    if (g != SWARM_MANIFEST_CHUNK) peer->error_us = SWARM_TIMEOUT_US;
    vcs_swarm_note_timeout(engine, req);
    res->rule = "invalid-chunk";
}

static void handle_data(struct vcs_swarm_engine *engine, struct swarm_peer *peer,
    const struct vcs_package_swarm_data *data, int64_t day, uint64_t now,
    struct vcs_swarm_frame_result *res)
{
    struct swarm_download *dl = dl_find(engine, data->object.package_root);
    struct swarm_req late;
    struct swarm_req *req = vcs_swarm_data_request(dl, peer->id,
        data->object.request_id, now, engine->monotonic_us, &late);
    if (!req) {
        handle_unmatched_data(engine, peer, dl, data, day, res);
    } else if (dl->state == VCS_SWARM_DL_WANT_MANIFEST &&
               data->object.object_kind == VCS_PACKAGE_SWARM_OBJECT_MANIFEST) {
        handle_data_manifest(engine, peer, dl, req, data, day, res);
    } else if (dl->state == VCS_SWARM_DL_CHUNKS && dl->manifest_loaded &&
               data->object.object_kind == VCS_PACKAGE_SWARM_OBJECT_CHUNK) {
        handle_data_chunk(engine, peer, dl, req, data, day, now, res);
    } else {
        handle_wrong_data_kind(engine, peer, dl, req, data, day, res);
    }
}

/* ── public API ─────────────────────────────────────────────────────── */

static void resume_downloads(struct vcs_swarm_engine *engine)
{
    char dir[STORE_PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/downloads", engine->zcode_dir);
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!store_name_is_hex64(ent->d_name))
            continue;
        char path[STORE_PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        struct vcs_swarm_record record;
        if (!vcs_swarm_record_load(path, &record)) {
            LOG_WARN(SWARM_LOG, "discarding corrupt download record %s",
                     ent->d_name);
            unlink(path);
            continue;
        }
        struct swarm_download *dl = NULL;
        for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++)
            if (!engine->dls[i].used) {
                dl = &engine->dls[i];
                break;
            }
        if (!dl) {
            LOG_WARN(SWARM_LOG, "download table full at resume: %s",
                     ent->d_name);
            continue;
        }
        dl_reset(dl);
        dl->used = true;
        memcpy(dl->root, record.root, 32);
        zcl_hex_encode(dl->root, 32, dl->root_hex);
        dl->created_day = record.created_day;
        dl->provider_restricted = record.provider_restricted;
        dl->maximum_package_bytes = record.maximum_package_bytes;
        dl->state = VCS_SWARM_DL_WANT_MANIFEST;
        if (engine->store) {
            struct vcs_package_store_status st;
            memset(&st, 0, sizeof(st));
            bool tracked = vcs_package_store_package_status(
                engine->store, dl->root, &st) && st.tracked;
            if (vcs_swarm_local_complete_result(
                    engine, dl->root, dl->maximum_package_bytes) ==
                        VCS_SWARM_FETCH_ALREADY_COMPLETE) {
                /* Verified done while we were down: drop the record. */
                dl_reset(dl);
                unlink(path);
                continue;
            }
            if (tracked && dl_load_manifest_from_store(engine, dl))
                dl->state = dl->have_count == dl->total_chunks
                                ? VCS_SWARM_DL_COMPLETE
                                : VCS_SWARM_DL_CHUNKS;
        }
    }
    closedir(d);
}

/* Boot nonce keeps request IDs distinct across restarts for replay credit.
 * Without persistence use 1. Read one extra byte to reject long records. */
static uint64_t nonce_bump(struct vcs_swarm_engine *engine)
{
    if (!engine->persist)
        return 1;
    char path[STORE_PATH_MAX];
    snprintf(path, sizeof(path), "%s/swarm_nonce", engine->zcode_dir);
    uint64_t nonce = 0;
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (platform_positioned_file_open(&file, path)) {
        uint8_t buf[9];
        if (platform_positioned_file_read(&file, buf, sizeof(buf), 0) == 8)
            nonce = vcs_rd_u64le(buf);
        platform_positioned_file_close(&file);
    }
    nonce++;
    if (nonce >= (UINT64_C(1) << 32))
        nonce = 1;
    uint8_t buf[8];
    vcs_wr_u64le(buf, nonce);
    if (!store_atomic_write(path, buf, sizeof(buf)))
        LOG_WARN(SWARM_LOG, "swarm nonce persist failed (ids may repeat "
                            "across restarts on this datadir)");
    return nonce;
}

struct vcs_swarm_engine *vcs_swarm_engine_create(
    struct vcs_package_store *store, struct vcs_service_book *book,
    const char *zcode_dir, vcs_swarm_score_fn score_fn, void *score_ctx)
{
    if (store && !vcs_package_store_network_allowed(store))
        LOG_NULL(SWARM_LOG, "local-only package store cannot join a swarm");
    struct vcs_swarm_engine *engine = zcl_calloc(1, sizeof(*engine), "vcs_swarm_engine");
    if (!engine)
        LOG_NULL(SWARM_LOG, "swarm engine allocation failed");
    pthread_mutex_init(&engine->lock, NULL);
    engine->store = store;
    engine->book = book;
    engine->persist = false;
    if (zcode_dir && strlen(zcode_dir) < STORE_PATH_MAX - 80u) {
        snprintf(engine->zcode_dir, sizeof(engine->zcode_dir), "%s",
                 zcode_dir);
        engine->persist = true;
    }
    engine->score_fn = score_fn;
    engine->score_ctx = score_ctx;
    uint64_t nonce = nonce_bump(engine);
    engine->next_request_id = nonce << 32;
    pthread_mutex_lock(&engine->lock);
    if (engine->persist)
        resume_downloads(engine);
    pthread_mutex_unlock(&engine->lock);
    return engine;
}

enum vcs_package_transport_result vcs_swarm_engine_import_transport(
    struct vcs_swarm_engine *engine, const uint8_t transport_root[32],
    struct vcs_package_transport_import *receipt)
{
    if (!engine || !transport_root || !receipt)
        return VCS_PACKAGE_TRANSPORT_ERR_NULL;
    pthread_mutex_lock(&engine->lock);
    enum vcs_package_transport_result result = engine->store
        ? vcs_package_transport_import(engine->store, transport_root, receipt)
        : VCS_PACKAGE_TRANSPORT_ERR_STORE;
    pthread_mutex_unlock(&engine->lock);
    return result;
}

void vcs_swarm_engine_free(struct vcs_swarm_engine *engine)
{
    if (!engine)
        return;
    pthread_mutex_lock(&engine->lock);
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        struct swarm_download *dl = &engine->dls[i];
        if (!dl->used) continue;
        for (size_t r = 0; r < SWARM_DL_INFLIGHT_MAX; r++)
            if (dl->reqs[r].used)
                vcs_swarm_req_finish(engine, dl, &dl->reqs[r], false, false);
        dl_free_maps(dl);
    }
    if (engine->serve_loaded)
        vcs_package_manifest_free(&engine->serve_manifest);
    pthread_mutex_unlock(&engine->lock);
    pthread_mutex_destroy(&engine->lock);
    free(engine);
}

bool vcs_swarm_engine_set_budget(struct vcs_swarm_engine *engine,
    const struct package_swarm_budget_ops *ops, void *ctx)
{
    if (!engine || (ops && (!ops->reserve || !ops->release))) return false;
    pthread_mutex_lock(&engine->lock);
    bool idle = vcs_swarm_global_inflight(engine) == 0;
    if (idle) {
        engine->budget = ops ? *ops : (struct package_swarm_budget_ops){0};
        engine->budget_ctx = ctx;
    }
    pthread_mutex_unlock(&engine->lock);
    return idle;
}

bool vcs_swarm_engine_peer_add(struct vcs_swarm_engine *engine,
                               uint64_t peer, const uint8_t key[33])
{
    if (!engine || !key || peer == 0)
        LOG_FAIL(SWARM_LOG, "null engine/key or zero peer id");
    pthread_mutex_lock(&engine->lock);
    if (vcs_swarm_peer_slot(engine, peer) >= 0) {
        pthread_mutex_unlock(&engine->lock);
        return true;
    }
    int slot = -1;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (!engine->peers[i].used) {
            slot = (int)i;
            break;
        }
    if (slot < 0) {
        pthread_mutex_unlock(&engine->lock);
        LOG_FAIL(SWARM_LOG, "swarm peer table full");
    }
    struct swarm_peer *p = &engine->peers[slot];
    memset(p, 0, sizeof(*p));
    p->used = true;
    p->id = peer;
    memcpy(p->key, key, 33);
    p->allowance_week = -1;
    p->tier = peer_tier_locked(engine, p);
    /* A fresh session in a recycled slot inherits no chunk failures. */
    uint64_t bit = UINT64_C(1) << (size_t)slot;
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        struct swarm_download *dl = &engine->dls[i];
        if (!dl->used)
            continue;
        dl->manifest_failed_mask &= ~bit;
        if (dl->peer_failed)
            for (uint32_t g = 0; g < dl->total_chunks; g++)
                dl->peer_failed[g] &= ~bit;
    }
    pthread_mutex_unlock(&engine->lock);
    return true;
}

void vcs_swarm_engine_peer_drop(struct vcs_swarm_engine *engine,
                                uint64_t peer)
{
    if (!engine)
        return;
    pthread_mutex_lock(&engine->lock);
    int slot = vcs_swarm_peer_slot(engine, peer);
    if (slot < 0) {
        pthread_mutex_unlock(&engine->lock);
        return;
    }
    /* Disconnect requeue: this peer's outstanding work returns to the
     * scheduler, which reassigns it with fresh request ids. Tombstone
     * the freed wants as cancelled, exactly like vcs_swarm_dl_fail: frames already
     * past the wire when we dropped the peer are an honest race when the
     * node reconnects, not unrequested bytes. No CANCEL frame is queued
     * — the route to this peer is going away. Bound manifest churn
     * independently of the timeout and invalid DATA budget. */
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        struct swarm_download *dl = &engine->dls[i];
        if (!dl->used)
            continue;
        vcs_swarm_timeout_grace_clear(dl, peer);
        for (size_t r = 0; r < SWARM_DL_INFLIGHT_MAX; r++) {
            struct swarm_req *req = &dl->reqs[r];
            if (!req->used || req->peer != peer) continue;
            if (req->global_chunk == SWARM_MANIFEST_CHUNK) dl->manifest_disconnects++;
            vcs_swarm_req_finish(engine, dl, req, true, false);
        }
    }
    /* Finishing requests removed WANTs. Discard queued ANNOUNCEs and
     * CANCELs too, preserving other peers' order and freeing queue space
     * even when the transport never drains this handle again. */
    size_t kept = 0;
    for (size_t i = 0; i < engine->outq_count; i++) {
        if (engine->outq[i].peer == peer) continue;
        if (kept != i) engine->outq[kept] = engine->outq[i];
        kept++;
    }
    engine->outq_count = kept;
    engine->peers[slot].used = false;
    pthread_mutex_unlock(&engine->lock);
}

bool vcs_swarm_engine_peer_offer(struct vcs_swarm_engine *engine,
                                 uint64_t peer, const uint8_t root[32],
                                 uint64_t expires_at, uint64_t now)
{
    if (!engine || !root || peer == 0)
        LOG_FAIL(SWARM_LOG, "peer_offer: null engine/root or zero id");
    if (expires_at <= now)
        return false;
    pthread_mutex_lock(&engine->lock);
    int slot = vcs_swarm_peer_slot(engine, peer);
    if (slot < 0) {
        pthread_mutex_unlock(&engine->lock);
        return false;
    }
    struct swarm_peer *p = &engine->peers[slot];
    peer_prune_expired_offers(p, now);
    /* Locally authenticated evidence, not a wire frame: announce quota
     * and flood scoring stay out of this path entirely. */
    int existing = peer_ad_index(p, root);
    if (existing >= 0) {
        /* A session ANNOUNCE (expiry zero) is stronger and stays scoped to
         * the connection. Otherwise retain the latest verified window. */
        if (p->ad_expires_at[existing] != 0 &&
            expires_at > p->ad_expires_at[existing])
            p->ad_expires_at[existing] = expires_at;
        pthread_mutex_unlock(&engine->lock);
        return true;
    }
    if (p->ad_count >= VCS_SWARM_MAX_PEER_ADS) {
        pthread_mutex_unlock(&engine->lock);
        LOG_WARN(SWARM_LOG, "peer %llu ad table full; offer unapplied",
                 (unsigned long long)peer);
        return false;
    }
    memcpy(p->ads[p->ad_count], root, 32);
    p->ad_expires_at[p->ad_count++] = expires_at;
    pthread_mutex_unlock(&engine->lock);
    return true;
}

bool vcs_swarm_engine_peer_known(const struct vcs_swarm_engine *engine,
                                 uint64_t peer)
{
    if (!engine)
        return false;
    /* Read-only probe; the caller holds no lock, so take it briefly. */
    struct vcs_swarm_engine *mut = (struct vcs_swarm_engine *)engine;
    pthread_mutex_lock(&mut->lock);
    bool known = vcs_swarm_peer_slot(engine, peer) >= 0;
    pthread_mutex_unlock(&mut->lock);
    return known;
}

size_t vcs_swarm_engine_peer_ids(struct vcs_swarm_engine *engine,
                                 uint64_t *out, size_t max)
{
    if (!engine || (!out && max > 0))
        return 0;
    size_t n = 0;
    pthread_mutex_lock(&engine->lock);
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS && n < max; i++)
        if (engine->peers[i].used)
            out[n++] = engine->peers[i].id;
    pthread_mutex_unlock(&engine->lock);
    return n;
}

bool vcs_swarm_engine_transfer_snapshot(
    struct vcs_swarm_engine *engine, uint64_t peer,
    struct vcs_swarm_transfer *out)
{
    if (!engine || !out || peer == 0)
        return false;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&engine->lock);
    int slot = vcs_swarm_peer_slot(engine, peer);
    if (slot < 0) {
        pthread_mutex_unlock(&engine->lock);
        return false;
    }
    const struct swarm_peer *p = &engine->peers[slot];
    if (p->xfer_served == 0 && p->xfer_fetched == 0) {
        pthread_mutex_unlock(&engine->lock);
        return false;
    }
    memcpy(out->package_root, p->xfer_root, 32);
    out->served = p->xfer_served;
    out->fetched = p->xfer_fetched;
    pthread_mutex_unlock(&engine->lock);
    return true;
}

size_t vcs_swarm_engine_root_transfers(
    struct vcs_swarm_engine *engine, const uint8_t root[32],
    struct vcs_swarm_root_transfer *out, size_t cap,
    struct vcs_swarm_transfer_coverage *coverage)
{
    if (coverage) memset(coverage, 0, sizeof(*coverage));
    if (!engine || !root || (!out && cap) || !coverage) return 0;
    size_t count = 0;
    pthread_mutex_lock(&engine->lock);
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++) {
        const struct swarm_peer *peer = &engine->peers[i];
        if (!peer->used) continue;
        coverage->live_peers++;
        coverage->evicted_roots += peer->root_xfer_evictions;
        for (size_t j = 0; j < peer->root_xfer_count; j++) {
            const struct vcs_swarm_transfer *entry = &peer->root_xfers[j];
            if (memcmp(entry->package_root, root, 32)) continue;
            coverage->matching_peers++;
            if (count < cap) out[count++] = (struct vcs_swarm_root_transfer){
                .peer = peer->id, .serialized_bytes_served = entry->served,
                .verified_bytes_fetched = entry->fetched};
            else coverage->truncated = true;
            break;
        }
    }
    pthread_mutex_unlock(&engine->lock);
    return count;
}

static void observe_monotonic(struct vcs_swarm_engine *engine, uint64_t now_us)
{
    if (now_us > engine->monotonic_us) engine->monotonic_us = now_us;
}

struct vcs_swarm_frame_result vcs_swarm_engine_handle_frame_at(
    struct vcs_swarm_engine *engine, uint64_t peer, const uint8_t *frame,
    size_t frame_len, int64_t day, uint64_t now, uint64_t monotonic_us)
{
    struct vcs_swarm_frame_result res;
    memset(&res, 0, sizeof(res));
    if (!engine || !frame || peer == 0) {
        res.penalty = VCS_SWARM_PENALTY_MALFORMED;
        res.rule = "bad-input";
        return res;
    }
    pthread_mutex_lock(&engine->lock);
    int slot = vcs_swarm_peer_slot(engine, peer);
    if (slot < 0) {
        pthread_mutex_unlock(&engine->lock);
        LOG_WARN(SWARM_LOG, "dropped frame from unregistered peer %llu",
                 (unsigned long long)peer);
        res.rule = "unknown-peer";
        return res;
    }
    struct swarm_peer *p = &engine->peers[slot];
    struct vcs_package_swarm_message msg;
    if (!vcs_package_swarm_parse(frame, frame_len, &msg)) {
        pthread_mutex_unlock(&engine->lock);
        res.penalty = VCS_SWARM_PENALTY_MALFORMED;
        res.rule = "malformed-frame";
        return res;
    }
    switch (msg.type) {
    case VCS_PACKAGE_SWARM_ANNOUNCE:
        handle_announce(engine, p, &msg.body.announce, frame_len, day, now,
                        &res);
        break;
    case VCS_PACKAGE_SWARM_WANT:
        handle_want(engine, p, &msg.body.want, frame_len, day, now, &res);
        break;
    case VCS_PACKAGE_SWARM_DATA:
        engine->dispatch_clock = now;
        observe_monotonic(engine, monotonic_us);
        vcs_swarm_expire_locked(engine);
        handle_data(engine, p, &msg.body.data, day, now, &res);
        vcs_swarm_expire_locked(engine);
        break;
    case VCS_PACKAGE_SWARM_CANCEL:
        /* A peer cancelling its own WANT: serving is synchronous, so
         * there is nothing to undo and nothing to credit. */
        break;
    default:
        res.penalty = VCS_SWARM_PENALTY_MALFORMED;
        res.rule = "malformed-frame";
        break;
    }
    pthread_mutex_unlock(&engine->lock);
    return res;
}

struct vcs_swarm_frame_result vcs_swarm_engine_handle_frame(
    struct vcs_swarm_engine *engine, uint64_t peer, const uint8_t *frame,
    size_t frame_len, int64_t day, uint64_t now)
{
    return vcs_swarm_engine_handle_frame_at(engine, peer, frame, frame_len,
                                            day, now, 0);
}

static enum vcs_swarm_fetch_result swarm_fetch_rebind_locked(
    struct vcs_swarm_engine *engine, struct swarm_download *dl,
    const uint64_t *provider_peers, size_t provider_count, bool restricted,
    uint64_t maximum_package_bytes)
{
        /* Never tighten shared work; ordinary demand lifts a scout bound.
         * Restricted demand never lifts: fetch_from carries no bound of
         * its own, so an unguarded pass here would let a restricted
         * rebind silently un-bound — and persist — a scout ceiling,
         * exactly the widening the restricted posture exists to prevent
         * ("a restart cannot silently widen it"). */
    if (maximum_package_bytes > 0 &&
        (dl->maximum_package_bytes == 0 ||
         maximum_package_bytes < dl->maximum_package_bytes)) {
        return VCS_SWARM_FETCH_BOUND_NOT_OWNED;
    }
    if (!restricted && maximum_package_bytes == 0 &&
        dl->maximum_package_bytes > 0) {
        uint64_t durable_bound = dl->maximum_package_bytes;
        dl->maximum_package_bytes = 0;
        if (!record_persist(engine, dl)) {
            /* Keep memory equal to the durable record. */
            dl->maximum_package_bytes = durable_bound;
            LOG_WARN(SWARM_LOG, "fetch %s: bound lift record I/O failed",
                     dl->root_hex);
            return VCS_SWARM_FETCH_RECORD_IO;
        }
    }
    if (restricted) {
        uint64_t old_peers[VCS_SWARM_PROVIDER_MAX];
        size_t old_count = dl->provider_count;
        bool old_restricted = dl->provider_restricted;
        memcpy(old_peers, dl->provider_peers, sizeof(old_peers));
        dl->provider_restricted = true;
        dl_set_providers(dl, provider_peers, provider_count);
        if (!record_persist(engine, dl)) {
            /* A failed rebind changes nothing: memory stays equal to the
             * durable record, and the caller learns the restriction did
             * not take. */
            dl->provider_restricted = old_restricted;
            dl->provider_count = old_count;
            memcpy(dl->provider_peers, old_peers, sizeof(old_peers));
            LOG_WARN(SWARM_LOG, "fetch %s: restricted rebind record I/O "
                     "failed", dl->root_hex);
            return VCS_SWARM_FETCH_RECORD_IO;
        }
        for (size_t i = 0; i < SWARM_DL_INFLIGHT_MAX; i++) {
            struct swarm_req *req = &dl->reqs[i];
            if (req->used && !vcs_swarm_provider_allowed(true, dl->provider_peers,
                    dl->provider_count, req->peer))
                vcs_swarm_cancel_request(engine, dl, req);
        }
    }
    return VCS_SWARM_FETCH_OK;
}

static int swarm_fetch_slot_locked(const struct vcs_swarm_engine *engine)
{
    /* Prefer a free, then durable-complete, then failed slot. */
    int slot = -1, complete_slot = -1, failed_slot = -1;
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++) {
        if (!engine->dls[i].used) {
            slot = (int)i;
            break;
        }
        if (engine->dls[i].state == VCS_SWARM_DL_COMPLETE &&
            complete_slot < 0)
            complete_slot = (int)i;
        if (engine->dls[i].state == VCS_SWARM_DL_FAILED && failed_slot < 0)
            failed_slot = (int)i;
    }
    if (slot < 0)
        slot = complete_slot >= 0 ? complete_slot : failed_slot;
    return slot;
}

static enum vcs_swarm_fetch_result swarm_fetch_register_locked(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32],
    int64_t day, const uint64_t *provider_peers, size_t provider_count,
    bool restricted, uint64_t maximum_package_bytes, bool already_tracked,
    const struct vcs_swarm_playback_plan *plan)
{
    int slot = swarm_fetch_slot_locked(engine);
    if (slot < 0) {
        return VCS_SWARM_FETCH_FULL;
    }
    struct swarm_download *dl = &engine->dls[slot];
    retire_download(engine, dl);
    dl->used = true;
    memcpy(dl->root, package_root, 32);
    zcl_hex_encode(dl->root, 32, dl->root_hex);
    dl->state = VCS_SWARM_DL_WANT_MANIFEST;
    dl->created_day = day;
    dl->provider_restricted = restricted;
    dl->maximum_package_bytes = maximum_package_bytes;
    dl_set_providers(dl, provider_peers, provider_count);
    if (plan) {
        dl->scheduled = true;
        dl->schedule = plan->download;
        dl->override_count = plan->chunk_count;
        if (plan->chunk_count)
            memcpy(dl->overrides, plan->chunks, plan->chunk_count * sizeof(*plan->chunks));
    }
    /* The resumable record lands FIRST — a crash after this point
     * resumes the fetch. */
    if (engine->persist && !record_persist(engine, dl)) {
        dl_reset(dl);
        return VCS_SWARM_FETCH_RECORD_IO;
    }
    /* A tracked-but-incomplete package (staged manifest from an earlier
     * publish/fetch) resumes directly in CHUNKS. */
    if (already_tracked && dl_load_manifest_from_store(engine, dl)) {
        dl->state = dl->have_count == dl->total_chunks
                        ? VCS_SWARM_DL_COMPLETE
                        : VCS_SWARM_DL_CHUNKS;
        if (dl->state == VCS_SWARM_DL_COMPLETE)
            vcs_swarm_record_delete_dl(engine, dl);
    }
    /* No scheduling here: the tick owns assignment order (deterministic
     * rarest-first across downloads). */
    return VCS_SWARM_FETCH_OK;
}

static enum vcs_swarm_fetch_result swarm_continue_locked(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32],
    const uint64_t *provider_peers, size_t provider_count, bool restricted,
    uint64_t maximum_package_bytes, const char **rule)
{
    if (!engine->store) return VCS_SWARM_FETCH_NO_STORE;
    struct swarm_download *dl = dl_find(engine, package_root);
    if (!dl || dl->state == VCS_SWARM_DL_COMPLETE) return VCS_SWARM_FETCH_NOT_FOUND;
    if (dl->scheduled) return VCS_SWARM_FETCH_BOUND_NOT_OWNED;
    if (dl->state == VCS_SWARM_DL_FAILED) {
        if (rule) *rule = dl->rule;
        return VCS_SWARM_FETCH_TERMINAL;
    }
    return swarm_fetch_rebind_locked(engine, dl, provider_peers, provider_count,
                                     restricted, maximum_package_bytes);
}

static enum vcs_swarm_fetch_result promote_playback(
    struct vcs_swarm_engine *engine, struct swarm_download *dl, int64_t day,
    const uint64_t *providers, size_t count, bool restricted, uint64_t maximum_bytes)
{
    if (maximum_bytes) return VCS_SWARM_FETCH_BOUND_NOT_OWNED;
    struct vcs_swarm_record durable = {
        .created_day = day,
        .provider_restricted = dl->provider_restricted || restricted,
    };
    memcpy(durable.root, dl->root, 32);
    if (engine->persist && !vcs_swarm_record_persist(
            engine->zcode_dir, dl->root_hex, &durable))
        return VCS_SWARM_FETCH_RECORD_IO;
    vcs_swarm_cancel_outstanding(engine, dl);
    dl->created_day = day;
    dl->scheduled = false;
    dl->schedule = (struct vcs_swarm_object_schedule){0};
    dl->override_count = 0;
    dl->provider_restricted = durable.provider_restricted;
    if (restricted) dl_set_providers(dl, providers, count);
    return VCS_SWARM_FETCH_OK;
}

static enum vcs_swarm_fetch_result swarm_fetch_locked(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32],
    int64_t day, const uint64_t *provider_peers, size_t provider_count,
    bool restricted, uint64_t maximum_package_bytes,
    const struct vcs_swarm_playback_plan *plan)
{
    if (!engine->store) {
        return VCS_SWARM_FETCH_NO_STORE;
    }
    struct swarm_download *dl = dl_find(engine, package_root);
    if (dl && dl->state == VCS_SWARM_DL_COMPLETE) {
        enum vcs_swarm_fetch_result cached = vcs_swarm_local_complete_result(
            engine, package_root, maximum_package_bytes);
        if (cached != VCS_SWARM_FETCH_NO_PROVIDER) {
            return cached;
        }
        /* COMPLETE is a possession cache, never authority. A verified read
         * may have quarantined a corrupt CAS object since this slot last ran;
         * discard the stale scheduler state so the tracked manifest can
         * rebuild its have-bitmap and fetch the missing coordinate. */
        retire_download(engine, dl);
        dl = NULL;
    }
    if (dl && dl->state == VCS_SWARM_DL_FAILED) {
        /* Operator retry after a named failure: start clean. */
        retire_download(engine, dl);
        dl = NULL;
    }
    if (dl) {
        if (plan) return VCS_SWARM_FETCH_BOUND_NOT_OWNED;
        if (dl->scheduled)
            return promote_playback(engine, dl, day, provider_peers, provider_count,
                                    restricted, maximum_package_bytes);
        return swarm_fetch_rebind_locked(engine, dl, provider_peers,
            provider_count, restricted, maximum_package_bytes);
    }
    struct vcs_package_store_status st;
    memset(&st, 0, sizeof(st));
    bool already_tracked =
        vcs_package_store_package_status(engine->store, package_root,
                                         &st) && st.tracked;
    if (already_tracked && st.complete) {
        enum vcs_swarm_fetch_result cached = vcs_swarm_local_complete_result(
            engine, package_root, maximum_package_bytes);
        if (cached != VCS_SWARM_FETCH_NO_PROVIDER) {
            return cached;
        }
    }
    return swarm_fetch_register_locked(engine, package_root, day,
        provider_peers, provider_count, restricted, maximum_package_bytes,
        already_tracked, plan);
}

enum vcs_swarm_fetch_result vcs_swarm_fetch_internal(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32],
    int64_t day, uint64_t now, const uint64_t *provider_peers,
    size_t provider_count, bool restricted, uint64_t maximum_package_bytes,
    bool continuation, const char **rule)
{
    (void)now; /* the tick owns scheduling; fetch only registers intent */
    if (rule) *rule = NULL;
    if (!engine || !package_root)
        return VCS_SWARM_FETCH_BAD_INPUT;
    static const uint8_t zero[32] = {0};
    if (memcmp(package_root, zero, 32) == 0)
        return VCS_SWARM_FETCH_BAD_INPUT;
    if (restricted) {
        enum vcs_swarm_fetch_result input = vcs_swarm_restricted_precheck(
            engine, package_root, provider_peers, provider_count,
            maximum_package_bytes);
        if (input != VCS_SWARM_FETCH_OK)
            return input;
    }
    pthread_mutex_lock(&engine->lock);
    enum vcs_swarm_fetch_result result = continuation ?
        swarm_continue_locked(engine, package_root, provider_peers, provider_count,
                              restricted, maximum_package_bytes, rule) :
        swarm_fetch_locked(engine, package_root, day, provider_peers, provider_count,
                           restricted, maximum_package_bytes, NULL);
    pthread_mutex_unlock(&engine->lock);
    return result;
}

static bool playback_plan_valid(const uint8_t root[32],
                                const struct vcs_swarm_playback_plan *plan)
{
    static const uint8_t zero[32] = {0};
    if (!root || !memcmp(root, zero, sizeof(zero)) ||
        !plan || plan->chunk_count > VCS_SWARM_MAX_SCHEDULED_CHUNKS ||
        (plan->chunk_count && !plan->chunks))
        return false;
    for (size_t i = 0; i < plan->chunk_count; i++) {
        if (plan->chunks[i].chunk >= VCS_PACKAGE_MAX_TOTAL_CHUNKS)
            return false;
        for (size_t j = 0; j < i; j++)
            if (plan->chunks[i].chunk == plan->chunks[j].chunk)
                return false;
    }
    return true;
}

enum vcs_swarm_fetch_result vcs_swarm_engine_fetch_scheduled(
    struct vcs_swarm_engine *engine, const uint8_t package_root[32], int64_t day,
    uint64_t monotonic_us, const struct vcs_swarm_playback_plan *plan)
{
    if (!engine || !monotonic_us || !playback_plan_valid(package_root, plan))
        return VCS_SWARM_FETCH_BAD_INPUT;
    pthread_mutex_lock(&engine->lock);
    observe_monotonic(engine, monotonic_us);
    vcs_swarm_expire_locked(engine);
    bool expired = vcs_swarm_schedule_expired(&plan->download, engine->monotonic_us);
    pthread_mutex_unlock(&engine->lock);
    if (expired) return VCS_SWARM_FETCH_TERMINAL;

    bool restricted = plan->provider_count != 0;
    if (restricted) {
        enum vcs_swarm_fetch_result input = vcs_swarm_restricted_precheck(
            engine, package_root, plan->provider_peers, plan->provider_count, 0);
        if (input != VCS_SWARM_FETCH_OK) return input;
    }
    pthread_mutex_lock(&engine->lock);
    enum vcs_swarm_fetch_result result =
        vcs_swarm_schedule_expired(&plan->download, engine->monotonic_us)
        ? VCS_SWARM_FETCH_TERMINAL
        : swarm_fetch_locked(engine, package_root, day, plan->provider_peers,
                             plan->provider_count, restricted, 0, plan);
    if (result == VCS_SWARM_FETCH_OK) vcs_swarm_expire_locked(engine);
    pthread_mutex_unlock(&engine->lock);
    return result;
}

/* Cancel an active download: queues CANCEL per outstanding request,
 * tombstones the ids, deletes the record. The slot is kept as a named
 * FAILED("operator-cancelled") record so late DATA for a tombstoned id
 * stays the honest race (no credit, no offence); a fresh fetch reuses
 * the slot. False when not active. */
bool vcs_swarm_engine_cancel(struct vcs_swarm_engine *engine,
                             const uint8_t package_root[32], uint64_t now)
{
    if (!engine || !package_root)
        return false;
    pthread_mutex_lock(&engine->lock);
    struct swarm_download *dl = dl_find(engine, package_root);
    if (!dl || dl->state == VCS_SWARM_DL_COMPLETE ||
        dl->state == VCS_SWARM_DL_FAILED) {
        pthread_mutex_unlock(&engine->lock);
        return false;
    }
    (void)now;
    vcs_swarm_cancel_outstanding(engine, dl);
    vcs_swarm_record_delete_dl(engine, dl);
    dl->state = VCS_SWARM_DL_FAILED;
    dl->rule = "operator-cancelled";
    pthread_mutex_unlock(&engine->lock);
    return true;
}

void vcs_swarm_engine_tick(struct vcs_swarm_engine *engine, int64_t day,
                           uint64_t now)
{
    vcs_swarm_engine_tick_at(engine, day, now, 0);
}

void vcs_swarm_engine_tick_at(struct vcs_swarm_engine *engine, int64_t day,
                             uint64_t now, uint64_t monotonic_us)
{
    if (!engine)
        return;
    vcs_swarm_refresh_moved_store(engine, now);
    pthread_mutex_lock(&engine->lock);
    engine->dispatch_clock = now;
    observe_monotonic(engine, monotonic_us);
    if (engine->ticked && engine->last_tick == now &&
        engine->last_tick_us == engine->monotonic_us) {
        pthread_mutex_unlock(&engine->lock);
        return;
    }
    engine->ticked = true;
    engine->last_tick = now;
    engine->last_tick_us = engine->monotonic_us;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (engine->peers[i].used) {
            peer_prune_expired_offers(&engine->peers[i], now);
            engine->peers[i].tier = peer_tier_locked(engine,
                                                     &engine->peers[i]);
        }
    vcs_swarm_expire_locked(engine);
    vcs_swarm_timeouts_locked(engine, now);
    vcs_swarm_schedule_ready_locked(engine, day, now);
    pthread_mutex_unlock(&engine->lock);
}

void vcs_swarm_engine_schedule_ready(struct vcs_swarm_engine *engine,
                                     int64_t day, uint64_t now)
{
    vcs_swarm_engine_schedule_ready_at(engine, day, now, 0);
}

void vcs_swarm_engine_schedule_ready_at(struct vcs_swarm_engine *engine,
    int64_t day, uint64_t now, uint64_t monotonic_us)
{
    if (!engine)
        return;
    pthread_mutex_lock(&engine->lock);
    engine->dispatch_clock = now;
    observe_monotonic(engine, monotonic_us);
    vcs_swarm_expire_locked(engine);
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (engine->peers[i].used)
            peer_prune_expired_offers(&engine->peers[i], now);
    vcs_swarm_schedule_ready_locked(engine, day, now);
    pthread_mutex_unlock(&engine->lock);
}

static bool next_outbound(struct vcs_swarm_engine *engine,
    uint64_t peer_filter, uint64_t *peer_out, uint8_t *out, size_t *out_len,
    const uint64_t *now)
{
    if (!engine || !peer_out || !out || !out_len)
        return false;
    pthread_mutex_lock(&engine->lock);
    for (size_t scanned = 0; scanned < engine->outq_count; scanned++) {
        size_t slot = scanned;
        if (peer_filter != 0 && engine->outq[slot].peer != peer_filter)
            continue;
        struct swarm_req *req = engine->outq[slot].pending;
        if (req) {
            req->dispatched = true;
            req->dispatch_timed = now != NULL;
            req->dispatch_tick = now ? *now : engine->dispatch_clock;
            req->issued_us = engine->monotonic_us;
        }
        *peer_out = engine->outq[slot].peer;
        *out_len = engine->outq[slot].len;
        memcpy(out, engine->outq[slot].bytes, *out_len);
        outq_remove(engine, scanned);
        pthread_mutex_unlock(&engine->lock);
        return true;
    }
    pthread_mutex_unlock(&engine->lock);
    return false;
}

bool vcs_swarm_engine_next_outbound(struct vcs_swarm_engine *engine,
    uint64_t peer_filter, uint64_t *peer_out, uint8_t *out, size_t *out_len)
{
    return next_outbound(engine, peer_filter, peer_out, out, out_len, NULL);
}

bool vcs_swarm_engine_next_outbound_at(struct vcs_swarm_engine *engine,
    uint64_t peer_filter, uint64_t *peer_out, uint8_t *out, size_t *out_len, uint64_t now)
{
    return next_outbound(engine, peer_filter, peer_out, out, out_len, &now);
}

size_t vcs_swarm_engine_active_downloads(struct vcs_swarm_engine *engine)
{
    if (!engine)
        return 0;
    pthread_mutex_lock(&engine->lock);
    size_t n = 0;
    for (size_t i = 0; i < VCS_SWARM_MAX_DOWNLOADS; i++)
        if (engine->dls[i].state == VCS_SWARM_DL_WANT_MANIFEST ||
            engine->dls[i].state == VCS_SWARM_DL_CHUNKS)
            n++;
    pthread_mutex_unlock(&engine->lock);
    return n;
}

bool vcs_swarm_engine_download_status(struct vcs_swarm_engine *engine,
                                      const uint8_t package_root[32],
                                      struct vcs_swarm_download_status *out)
{
    if (!engine || !package_root || !out)
        return false;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&engine->lock);
    struct swarm_download *dl = dl_find(engine, package_root);
    if (dl) {
        out->state = dl->state;
        out->rule = dl->rule;
        out->advertisers = advertisers_of(engine, dl);
        out->inflight = vcs_swarm_dl_inflight(dl);
        out->fetched_bytes = dl->fetched_bytes;
        out->requested_bytes = dl->requested_bytes;
        out->transferred_bytes = dl->transferred_bytes;
        out->reused_bytes = dl->reused_bytes;
        out->requested_objects = dl->requested_objects;
        out->transferred_objects = dl->transferred_objects;
        out->reused_objects = dl->reused_objects;
        out->maximum_package_bytes = dl->maximum_package_bytes;
        vcs_swarm_exhaustion_status(dl, out);
        if (dl->manifest_loaded) {
            out->total_chunks = dl->total_chunks;
            out->present_chunks = dl->have_count;
            uint64_t present = 0, total = 0;
            for (uint32_t g = 0; g < dl->total_chunks; g++) {
                uint64_t len = vcs_swarm_chunk_len(dl, g);
                total += len;
                if (bitmap_get(dl->have, g))
                    present += len;
            }
            out->present_bytes = present;
            out->total_bytes = total;
        }
        pthread_mutex_unlock(&engine->lock);
        return true;
    }
    pthread_mutex_unlock(&engine->lock);
    /* No engine record: fall back to store state so a package the node
     * already hosts reports honestly. */
    out->state = VCS_SWARM_DL_INACTIVE;
    if (engine->store) {
        struct vcs_package_store_status st;
        if (vcs_package_store_package_status(engine->store, package_root,
                                             &st) &&
            st.tracked) {
            out->state = st.complete ? VCS_SWARM_DL_COMPLETE
                                     : VCS_SWARM_DL_INACTIVE;
            out->present_chunks = st.present_chunks;
            out->total_chunks = st.total_chunks;
            out->present_bytes = st.present_bytes;
            out->total_bytes = st.total_bytes;
        }
    }
    return true;
}

size_t vcs_swarm_engine_peers_for(struct vcs_swarm_engine *engine,
                                  const uint8_t package_root[32],
                                  struct vcs_swarm_peer_info *out,
                                  size_t out_max)
{
    if (!engine || !package_root || (!out && out_max > 0))
        return 0;
    size_t n = 0;
    pthread_mutex_lock(&engine->lock);
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS && n < out_max; i++) {
        struct swarm_peer *peer = &engine->peers[i];
        int ad = peer->used ? peer_ad_index(peer, package_root) : -1;
        if (ad < 0)
            continue;
        struct vcs_swarm_peer_info *info = &out[n++];
        memset(info, 0, sizeof(*info));
        info->peer = peer->id;
        memcpy(info->key, peer->key, 33);
        info->tier = peer->tier;
        info->inflight = peer->inflight;
        info->verified_served = peer->verified_served;
        info->verified_from = peer->verified_from;
        info->offer_expires_at = peer->ad_expires_at[ad];
        info->allowance_exhausted = peer->allowance_exhausted;
        if (engine->book) {
            struct vcs_service_key_totals totals;
            if (vcs_service_key_totals(engine->book, peer->key, -1,
                                       &totals))
                info->offence_total = totals.offence_total;
        }
    }
    pthread_mutex_unlock(&engine->lock);
    return n;
}
