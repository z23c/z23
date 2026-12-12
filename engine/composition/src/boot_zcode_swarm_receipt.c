/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Put dual-signed receipts on zpkgswm beside the frozen types. */

#include "config/boot_zcode_swarm_receipt.h"
#include "config/boot_zcode_swarm_membership.h"

#include "base/hex.h"
#include "json/json.h"
#include "net/net.h"
#include "net/msgprocessor.h"
#include "util/log_macros.h"
#include "vcs/package_service.h"
#include "vcs/package_swarm_node.h"
#include "vcs/service_receipt.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct vcs_swarm_receipt_session *s_session;
static bool s_open_attempted;
static int64_t s_latest_day;

/* ZSR1 credits the full counter and growth changes its nonce. Settle each
 * direction once until peer removal, even across midnight. */
struct settlement {
    bool done, have_reply;
    uint64_t offered_bytes;
    uint8_t offered_root[32];
    uint8_t id[32], reply[VCS_SERVICE_RECEIPT_WIRE_BYTES];
};
struct receipt_guard {
    uint64_t peer;
    uint8_t pending_ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES];
    size_t pending_ident_len;
    struct settlement served, fetched;
    bool conflicted, retry_offer;
    uint8_t expected[32], received[32];
};
static struct receipt_guard s_guards[VCS_SWARM_MAX_PEERS];

static struct receipt_guard *receipt_guard_for(uint64_t peer)
{
    for (size_t i = 0; i < VCS_SWARM_MAX_PEERS; i++)
        if (s_guards[i].peer == peer)
            return &s_guards[i];
    return NULL;
}

static struct receipt_guard *receipt_guard_acquire(uint64_t peer)
{
    struct receipt_guard *guard = receipt_guard_for(peer);
    if (!guard)
        guard = receipt_guard_for(0);
    if (guard)
        guard->peer = peer;
    return guard;
}

static struct vcs_swarm_receipt_session *receipt_session(
    const char *zcode_dir)
{
    if (s_session)
        return s_session;
    if (s_open_attempted || !zcode_dir || !zcode_dir[0])
        return NULL;
    s_open_attempted = true;
    s_session = vcs_swarm_receipt_session_open(zcode_dir);
    if (!s_session)
        LOG_ERROR("net.zcode_swarm",
                  "Package delivery receipts are disabled because the signing identity could not be opened. Check the package directory and its permissions before restarting.");
    return s_session;
}

void boot_zcode_swarm_receipt_close(void)
{
    vcs_swarm_receipt_session_free(s_session);
    s_session = NULL;
    s_open_attempted = false;
    s_latest_day = 0;
    memset(s_guards, 0, sizeof(s_guards));
}

void boot_zcode_swarm_receipt_peer_drop(uint64_t peer)
{
    vcs_swarm_receipt_session_peer_drop(s_session, peer);
    struct receipt_guard *guard = receipt_guard_for(peer);
    if (guard)
        memset(guard, 0, sizeof(*guard));
}

static bool receipt_ready(struct vcs_swarm_engine *engine, uint64_t peer,
                          const char *dir, int64_t day)
{
    if (!engine || !vcs_swarm_engine_peer_known(engine, peer)) {
        boot_zcode_swarm_receipt_peer_drop(peer);
        return false;
    }
    struct receipt_guard *guard = receipt_guard_for(peer);
    if (day < s_latest_day || day > INT64_MAX / 86400 ||
        (guard && guard->conflicted) || !receipt_session(dir))
        return false;
    s_latest_day = day;
    return true;
}

static bool receipt_identity(uint64_t peer, const uint8_t *payload, size_t len)
{
    uint8_t pinned[33];
    if (vcs_swarm_receipt_session_remote_pub(s_session, peer, pinned))
        return memcmp(pinned, payload + 4, sizeof(pinned)) == 0;
    return vcs_swarm_receipt_identity_note(s_session, peer, payload, len);
}

static void receipt_note_conflict(struct receipt_guard *slot, bool upload,
                                  const struct vcs_service_receipt *expected,
                                  const struct vcs_service_receipt *got)
{
    enum vcs_service_receipt_role signer = upload ?
        VCS_SERVICE_RECEIPT_DOWNLOADER : VCS_SERVICE_RECEIPT_UPLOADER;
    if (vcs_service_receipt_verify_role(got, signer) == VCS_SERVICE_RECEIPT_OK) {
        slot->conflicted = true;
        vcs_service_receipt_id(expected, slot->expected);
        vcs_service_receipt_id(got, slot->received);
    }
}

/* Rebuild the exact directional fact. A bidirectional transfer can have
 * a smaller counter in the direction the other end is acknowledging. */
static struct settlement *receipt_settlement(
    struct receipt_guard *guard, const struct vcs_swarm_transfer *xfer,
    struct vcs_service_receipt got, int64_t day, const uint8_t id[32],
    const uint8_t local[33], bool upload)
{
    struct vcs_service_receipt expected;
    uint8_t remote[33];
    if (!vcs_swarm_receipt_session_remote_pub(s_session, guard->peer, remote))
        return NULL;
    struct settlement *slot = upload ? &guard->served : &guard->fetched;
    /* A retry can arrive after the counter or the civil day advanced. */
    if (slot->done && !memcmp(slot->id, id, 32))
        return slot;
    struct vcs_swarm_transfer direction = *xfer;
    if (upload)
        direction.fetched = 0;
    else
        direction.served = 0;
    enum vcs_service_receipt_role role;
    if (!vcs_swarm_receipt_draft(&direction, local, remote, day, day,
                                 &expected, &role) ||
        memcmp(expected.uploader_pubkey, got.uploader_pubkey, 33) ||
        memcmp(expected.downloader_pubkey, got.downloader_pubkey, 33) ||
        memcmp(expected.package_root, got.package_root, 32) ||
        expected.verified_bytes != got.verified_bytes ||
        got.day_start != day || got.day_end != day)
        return NULL;
    if (memcmp(expected.session_nonce, got.session_nonce, 32)) {
        receipt_note_conflict(guard, upload, &expected, &got);
        return NULL;
    }
    return slot->done ? NULL : slot;
}

static bool receipt_fresh_offer(const char *dir, uint64_t peer, const uint8_t remote[33],
                                const struct vcs_swarm_transfer *fact, int64_t day,
                                uint8_t *wire)
{
    uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES] = VCS_SWARM_RECEIPT_IDENTITY_MAGIC;
    memcpy(ident + 4, remote, 33);
    struct vcs_swarm_receipt_session *signer = vcs_swarm_receipt_session_open(dir);
    bool ok = signer && vcs_swarm_receipt_identity_note(signer, peer, ident, sizeof(ident)) &&
              vcs_swarm_receipt_session_offer(signer, fact, peer, day, wire);
    vcs_swarm_receipt_session_free(signer);
    return ok;
}

/* DUPLICATE produces no reply. If allocation failed after credit, recreate
 * just the local signature with a fresh offer state, without touching the book. */
static bool receipt_rebuild_reply(const char *dir, uint64_t peer, bool upload,
                                  struct vcs_service_receipt got, uint8_t *reply)
{
    struct vcs_swarm_transfer fact = {0};
    memcpy(fact.package_root, got.package_root, 32);
    if (upload)
        fact.served = got.verified_bytes;
    else
        fact.fetched = got.verified_bytes;
    const uint8_t *remote = upload ? got.downloader_pubkey : got.uploader_pubkey;
    struct vcs_service_receipt half;
    if (!receipt_fresh_offer(dir, peer, remote, &fact, got.day_start, reply) ||
        vcs_service_receipt_parse(reply, VCS_SERVICE_RECEIPT_WIRE_BYTES, &half)
            != VCS_SERVICE_RECEIPT_OK)
        return false;
    if (upload)
        memcpy(got.uploader_signature, half.uploader_signature, VCS_SERVICE_RECEIPT_SIG_BYTES);
    else
        memcpy(got.downloader_signature, half.downloader_signature, VCS_SERVICE_RECEIPT_SIG_BYTES);
    return vcs_service_receipt_serialize(&got, reply, VCS_SERVICE_RECEIPT_WIRE_BYTES)
               == VCS_SERVICE_RECEIPT_OK &&
           vcs_service_receipt_verify(reply, VCS_SERVICE_RECEIPT_WIRE_BYTES, &half)
               == VCS_SERVICE_RECEIPT_OK;
}

static bool receipt_status_warrants_warning(enum vcs_swarm_receipt_status st)
{
    return st != VCS_SWARM_RECEIPT_OK && st != VCS_SWARM_RECEIPT_DUPLICATE &&
           st != VCS_SWARM_RECEIPT_STALE;
}

static void receipt_send_reply(struct msg_processor *mp, struct p2p_node *node,
                               const struct settlement *slot)
{
    if (slot->have_reply && mp && mp->params && boot_zcode_swarm_eligible(node))
        boot_zcode_swarm_send(mp, node, slot->reply, sizeof(slot->reply));
}

static bool receipt_retry(struct msg_processor *mp, struct p2p_node *node,
                          struct settlement *slot, struct vcs_service_receipt got,
                          const char *dir, bool upload)
{
    /* IDs exclude signatures. Only answer a verified half-signed offer,
     * never another completed reply. */
    const uint8_t zero[VCS_SERVICE_RECEIPT_SIG_BYTES] = {0};
    const uint8_t *sig = upload ? got.uploader_signature : got.downloader_signature;
    enum vcs_service_receipt_role remote = upload ?
        VCS_SERVICE_RECEIPT_DOWNLOADER : VCS_SERVICE_RECEIPT_UPLOADER;
    if (!mp || !mp->params || memcmp(sig, zero, sizeof(zero)) ||
        vcs_service_receipt_verify_role(&got, remote) != VCS_SERVICE_RECEIPT_OK)
        return true;
    if (!slot->have_reply)
        slot->have_reply = receipt_rebuild_reply(dir, boot_zcode_swarm_peer_id(node),
                                                  upload, got, slot->reply);
    receipt_send_reply(mp, node, slot);
    return true;
}

static bool receipt_receive(struct msg_processor *mp, struct p2p_node *node,
                            struct vcs_swarm_engine *engine, struct vcs_service_book *book,
                            const uint8_t *payload, size_t payload_len, int64_t day,
                            const char *dir)
{
    uint64_t peer = boot_zcode_swarm_peer_id(node);
    struct vcs_swarm_transfer xfer;
    struct vcs_service_receipt got;
    uint8_t local[33], id[32];
    if (!vcs_swarm_engine_transfer_snapshot(engine, peer, &xfer) ||
        !vcs_swarm_receipt_session_local_pub(s_session, local) ||
        vcs_service_receipt_parse(payload, payload_len, &got) != VCS_SERVICE_RECEIPT_OK)
        return true;
    bool upload = !memcmp(local, got.uploader_pubkey, 33);
    vcs_service_receipt_id(&got, id);
    struct receipt_guard *guard = receipt_guard_acquire(peer);
    if (!guard)
        return true;
    struct settlement *slot = receipt_settlement(guard, &xfer, got, day, id, local, upload);
    if (!slot)
        return true;
    if (slot->done)
        return receipt_retry(mp, node, slot, got, dir, upload);
    uint8_t *reply = NULL;
    size_t reply_len = 0;
    size_t events = vcs_service_book_event_count(book);
    enum vcs_swarm_receipt_status st = vcs_swarm_receipt_session_handle(
        s_session, book, &xfer, peer, day, payload, payload_len, &reply,
        &reply_len);
    /* The book can commit before allocation of the signed reply fails. */
    if (st == VCS_SWARM_RECEIPT_OK || st == VCS_SWARM_RECEIPT_DUPLICATE ||
        vcs_service_book_event_count(book) > events) {
        slot->done = true;
        memcpy(slot->id, id, sizeof(id));
        if (reply && reply_len == sizeof(slot->reply)) {
            memcpy(slot->reply, reply, reply_len);
            slot->have_reply = true;
        }
    }
    if (receipt_status_warrants_warning(st))
        LOG_WARN("net.zcode_swarm", "peer %llu receipt %s",
                 (unsigned long long)peer,
                 vcs_swarm_receipt_status_string(st));
    receipt_send_reply(mp, node, slot);
    free(reply);
    return true;
}

bool boot_zcode_swarm_receipt_frame(
    struct msg_processor *mp, struct p2p_node *node,
    struct vcs_swarm_engine *engine, struct vcs_service_book *book,
    const char *zcode_dir, const uint8_t *payload, size_t payload_len,
    int64_t day)
{
    if (node && !boot_zcode_swarm_eligible(node)) {
        boot_zcode_swarm_receipt_peer_drop(boot_zcode_swarm_peer_id(node));
        return true;
    }
    if (!payload || payload_len < 4)
        return false;
    bool identity = !memcmp(payload, VCS_SWARM_RECEIPT_IDENTITY_MAGIC, 4);
    if (!identity && memcmp(payload, VCS_SERVICE_RECEIPT_MAGIC, 4))
        return false;
    size_t required = identity ? VCS_SWARM_RECEIPT_IDENTITY_BYTES :
                                 VCS_SERVICE_RECEIPT_WIRE_BYTES;
    uint64_t peer = boot_zcode_swarm_peer_id(node);
    if (payload_len != required || !book || !peer ||
        !receipt_ready(engine, peer, zcode_dir, day))
        return true;
    if (identity) {
        if (!receipt_identity(peer, payload, payload_len))
            LOG_WARN("net.zcode_swarm",
                     "peer %llu receipt identity refused",
                     (unsigned long long)peer);
        return true;
    }
    return receipt_receive(mp, node, engine, book, payload, payload_len, day, zcode_dir);
}

static bool receipt_offered(const struct settlement *slot, uint64_t bytes,
                            const uint8_t root[32])
{
    return slot->offered_bytes == bytes && !memcmp(slot->offered_root, root, 32);
}

static bool receipt_offer(struct receipt_guard *guard, struct vcs_swarm_transfer xfer,
                          const char *dir, int64_t day, struct msg_processor *mp,
                          struct p2p_node *node)
{
    uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    if (guard->served.done)
        xfer.served = 0;
    if (guard->fetched.done)
        xfer.fetched = 0;
    bool upload = xfer.served >= xfer.fetched;
    uint64_t bytes = upload ? xfer.served : xfer.fetched;
    struct settlement *slot = upload ? &guard->served : &guard->fetched;
    const struct settlement *other = upload ? &guard->fetched : &guard->served;
    if (!bytes || receipt_offered(slot, bytes, xfer.package_root))
        return false;
    /* The session caches root and count before enqueue and omits the role.
     * Re-sign on retry or when the other direction used the same pair. */
    if (!vcs_swarm_receipt_session_offer(s_session, &xfer, guard->peer, day, wire)) {
        uint8_t remote[33];
        bool same = other->done && receipt_offered(other, bytes, xfer.package_root);
        if ((!guard->retry_offer && !same) ||
            !vcs_swarm_receipt_session_remote_pub(s_session, guard->peer, remote) ||
            !receipt_fresh_offer(dir, guard->peer, remote, &xfer, day, wire))
            return false;
    }
    guard->retry_offer = !boot_zcode_swarm_send_checked(mp, node, wire, sizeof(wire));
    if (guard->retry_offer)
        return false;
    slot->offered_bytes = bytes;
    memcpy(slot->offered_root, xfer.package_root, 32);
    return true;
}

size_t boot_zcode_swarm_receipt_drain(
    struct msg_processor *mp, struct p2p_node *node,
    struct vcs_swarm_engine *engine, const char *zcode_dir, int64_t day)
{
    uint64_t peer = boot_zcode_swarm_peer_id(node);
    if (!boot_zcode_swarm_eligible(node)) {
        boot_zcode_swarm_receipt_peer_drop(peer);
        return 0;
    }
    if (!mp || !mp->params || !receipt_ready(engine, peer, zcode_dir, day))
        return 0;
    struct receipt_guard *guard = receipt_guard_acquire(peer);
    if (!guard)
        return 0;
    size_t sent = 0;
    /* Taking the identity consumes it, so retain it until enqueue succeeds. */
    if (guard->pending_ident_len ||
        vcs_swarm_receipt_identity_take(s_session, peer, guard->pending_ident,
                                        sizeof(guard->pending_ident), &guard->pending_ident_len)) {
        if (!boot_zcode_swarm_send_checked(mp, node, guard->pending_ident, guard->pending_ident_len))
            return 0;
        guard->pending_ident_len = 0;
        sent++;
    }
    struct vcs_swarm_transfer xfer;
    if (!vcs_swarm_engine_transfer_snapshot(engine, peer, &xfer))
        return sent;
    if (receipt_offer(guard, xfer, zcode_dir, day, mp, node))
        sent++;
    return sent;
}

static bool receipt_dump_conflict(struct json_value *row, uint64_t peer)
{
    const struct receipt_guard *conflict = receipt_guard_for(peer);
    if (!conflict || !conflict->conflicted)
        return false;
    char expected[65], received[65];
    zcl_hex_encode(conflict->expected, 32, expected);
    zcl_hex_encode(conflict->received, 32, received);
    json_push_kv_bool(row, "conflict", true);
    json_push_kv_str(row, "expected_id", expected);
    json_push_kv_str(row, "conflicting_id", received);
    return true;
}

static bool receipt_dump(
    struct json_value *out,
    const struct vcs_swarm_receipt_session *session, bool live)
{
    if (!out)
        LOG_FAIL("zcode_swarm_receipts", "dump_session_json: out is NULL");
    json_set_object(out);

    if (!session) {
        json_push_kv_bool(out, "enabled", false);
        json_push_kv_bool(out, "present", false);
        json_push_kv_int(out, "settled_peers", 0);
        struct json_value peers = {0};
        json_set_array(&peers);
        json_push_kv(out, "peers", &peers);
        json_free(&peers);
        return true;
    }

    json_push_kv_bool(out, "enabled", true);
    json_push_kv_bool(out, "present", true);

    uint8_t pub[33];
    if (vcs_swarm_receipt_session_local_pub(session, pub)) {
        char prefix[9];
        zcl_hex_encode(pub, 4, prefix);
        json_push_kv_str(out, "local_pub_prefix", prefix);
    }

    uint64_t ids[VCS_SWARM_MAX_PEERS];
    size_t n = vcs_swarm_receipt_session_peer_ids(session, ids,
                                                  VCS_SWARM_MAX_PEERS);
    int64_t settled_peers = 0;
    struct json_value peers = {0};
    json_set_array(&peers);
    for (size_t i = 0; i < n; i++) {
        bool settled = vcs_swarm_receipt_session_settled(session, ids[i]);
        uint8_t remote[33];
        bool have_remote = vcs_swarm_receipt_session_remote_pub(
            session, ids[i], remote);
        struct json_value row = {0};
        json_set_object(&row);
        if (live && receipt_dump_conflict(&row, ids[i]))
            settled = false;
        if (settled)
            settled_peers++;
        json_push_kv_int(&row, "peer_id", (int64_t)ids[i]);
        json_push_kv_bool(&row, "settled", settled);
        json_push_kv_bool(&row, "have_remote", have_remote);
        uint8_t root[32];
        uint64_t bytes;
        if (vcs_swarm_receipt_session_last_accepted(session, ids[i], root,
                                                    &bytes)) {
            char hex[65], decimal[21];
            zcl_hex_encode(root, 32, hex);
            (void)snprintf(decimal, sizeof(decimal), "%" PRIu64, bytes);
            if (!json_push_kv_str(&row, "last_accepted_root", hex) ||
                !json_push_kv_str(&row, "last_accepted_bytes", decimal)) {
                json_free(&row);
                json_free(&peers);
                return false;
            }
        }
        json_push_back(&peers, &row);
        json_free(&row);
    }
    json_push_kv_int(out, "settled_peers", settled_peers);
    json_push_kv(out, "peers", &peers);
    json_free(&peers);
    return true;
}

bool boot_zcode_swarm_receipt_dump_session_json(
    struct json_value *out, const struct vcs_swarm_receipt_session *session)
{
    return receipt_dump(out, session, false);
}

bool boot_zcode_swarm_receipt_dump_state_json(struct json_value *out,
                                              const char *key)
{
    (void)key;
    boot_zcode_swarm_lock();
    bool ok = receipt_dump(out, s_session, true);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return ok;
}
