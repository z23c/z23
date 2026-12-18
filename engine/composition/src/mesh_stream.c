/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: The multiplexed stream primitive on zpkgswm ("ZSTRM"): frame
 * codec, the one stream table both sides share, credit accounting, the
 * service registry, and the single supervised drain (see the header). */

// one-result-type-ok:closed-security-verdict — every entry point returns a
// bounded named verdict the caller must branch on; no diagnostic text
// crosses the wire. Drop/refusal logging happens at the frame edge.

#include "config/mesh_stream.h"
#include "mesh_stream_drr.h"
#include "mesh_stream_internal.h"
#include "boot_mesh_status_internal.h"

#include "config/boot_internal.h"
#include "config/runtime.h"
#include "base/serialize_le.h"
#include "base/safe_alloc.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "services/p2p_node_noise.h"
#include "platform/time_compat.h"
#include "supervisors/domains.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static_assert(MESH_STREAM_TABLE_MAX >= 4u * MESH_STREAM_PAIRED_PER_PEER_MAX);

static zcl_mutex_t g_stream_lock;
static _Atomic int g_stream_lock_state;
static zcl_cond_t g_stream_io_done;
static size_t g_stream_io_count;
#if defined(ZCL_TESTING) || defined(ZCL_FUZZ_SEAMS)
static thread_local void (*g_before_data_enqueue)(void *);
static thread_local void *g_before_data_enqueue_ctx;
#endif
static struct boot_svc_ctx *g_stream_svc; /* borrowed; set by wire() */
static _Atomic supervisor_child_id g_stream_child = SUPERVISOR_INVALID_ID;
static struct liveness_contract g_stream_contract;

static struct mesh_stream_service g_services[MESH_STREAM_SERVICES_MAX];
static char g_service_names[MESH_STREAM_SERVICES_MAX]
                           [MESH_STREAM_SERVICE_NAME_MAX + 1];
static bool g_service_used[MESH_STREAM_SERVICES_MAX];

static struct mesh_stream g_streams[MESH_STREAM_TABLE_MAX];

#define MESH_STREAM_STEP_INTERACTIVE_BUDGET 16u
#define MESH_STREAM_STEP_BULK_BUDGET 8u

struct stream_tick_schedule {
    size_t next, remaining; /* cursor and slots left in the current traversal */
};

static struct stream_tick_schedule g_interactive_cursor, g_bulk_cursor;
static uint64_t g_stream_schedule_generation;
/* One edge per slot under the lane lock. Rotate first choice across turns. */
static bool g_interactive_refill[MESH_STREAM_TABLE_MAX];
static size_t g_refill_cursor;
static bool g_pump_active;

/* Quiet-drop counters are local policy events. */
static _Atomic uint64_t g_dropped_unauthenticated;
static _Atomic uint64_t g_dropped_malformed;
static _Atomic uint64_t g_dropped_unknown_kind;
static _Atomic uint64_t g_opens_refused;
static _Atomic uint64_t g_streams_opened;
static _Atomic uint64_t g_streams_ended;
static _Atomic uint64_t g_credit_violations;

static void stream_lock(void)
{
    if (atomic_load_explicit(&g_stream_lock_state, memory_order_acquire) !=
        2) {
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_stream_lock_state, &expected, 1, memory_order_acq_rel,
                memory_order_acquire)) {
            zcl_mutex_init(&g_stream_lock);
            zcl_cond_init(&g_stream_io_done);
            atomic_store_explicit(&g_stream_lock_state, 2,
                                  memory_order_release);
        } else {
            while (atomic_load_explicit(&g_stream_lock_state,
                                        memory_order_acquire) != 2)
                ;
        }
    }
    zcl_mutex_lock(&g_stream_lock);
}

static int stream_service_index_locked(const char *name, size_t name_len)
{
    if (!name || name_len == 0 || name_len > MESH_STREAM_SERVICE_NAME_MAX)
        return -1;
    for (size_t i = 0; i < MESH_STREAM_SERVICES_MAX; i++) {
        if (!g_service_used[i])
            continue;
        if (strlen(g_service_names[i]) == name_len &&
            memcmp(g_service_names[i], name, name_len) == 0)
            return (int)i;
    }
    return -1;
}

bool mesh_stream_service_register(const struct mesh_stream_service *service)
{
    if (!service || !service->name)
        LOG_FAIL("net.mesh_stream", "register: no service");
    size_t name_len = strlen(service->name);
    if (name_len == 0 || name_len > MESH_STREAM_SERVICE_NAME_MAX)
        LOG_FAIL("net.mesh_stream", "register: name length %zu out of bounds",
                 name_len);
    if (!stream_service_name_chars_ok(service->name, name_len))
        LOG_FAIL("net.mesh_stream",
                 "register: service name must be lowercase, digits, "
                 "'_' or '.'");
    stream_lock();
    if (stream_service_index_locked(service->name, name_len) >= 0) {
        zcl_mutex_unlock(&g_stream_lock);
        LOG_FAIL("net.mesh_stream", "register: service already registered");
    }
    size_t slot = MESH_STREAM_SERVICES_MAX;
    for (size_t i = 0; i < MESH_STREAM_SERVICES_MAX && slot == MESH_STREAM_SERVICES_MAX;
         i++)
        if (!g_service_used[i])
            slot = i;
    if (slot == MESH_STREAM_SERVICES_MAX) {
        zcl_mutex_unlock(&g_stream_lock);
        LOG_FAIL("net.mesh_stream", "register: service registry full");
    }
    g_services[slot] = *service;
    memcpy(g_service_names[slot], service->name, name_len);
    g_service_names[slot][name_len] = '\0';
    g_services[slot].name = g_service_names[slot];
    g_service_used[slot] = true;
    zcl_mutex_unlock(&g_stream_lock);
    return true;
}

void mesh_stream_service_unregister(const char *name)
{
    if (!name)
        return;
    stream_lock();
    while (g_stream_io_count)
        zcl_cond_wait(&g_stream_io_done, &g_stream_lock);
    int index = stream_service_index_locked(name, strlen(name));
    if (index >= 0) {
        for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++) {
            if (!g_streams[i].used || g_streams[i].service != (uint16_t)index)
                continue;
            mesh_stream_close(&g_streams[i], MESH_STREAM_ENDED_SHUTDOWN, NULL, 0);
            /* No service remains to read the verdict. */
            mesh_stream_release(&g_streams[i]);
        }
        memset(&g_services[index], 0, sizeof(g_services[index]));
        memset(g_service_names[index], 0, sizeof(g_service_names[index]));
        g_service_used[index] = false;
    }
    zcl_mutex_unlock(&g_stream_lock);
}

/* Live streams only: a half-closed slot still holds its id so a verdict
 * can be read, but it is no longer a channel any frame reaches. */
static struct mesh_stream *stream_find_locked(
    uint64_t id, const struct noise_transport_snapshot *snap)
{
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++) {
        if (g_streams[i].used && !g_streams[i].ended &&
            g_streams[i].id == id &&
            stream_binds_session(&g_streams[i], snap))
            return &g_streams[i];
    }
    return NULL;
}

/* Prefer a free slot, otherwise the oldest unpinned verdict. Release it
 * only when OPEN commits. */
static struct mesh_stream *stream_pick_slot_locked(void)
{
    struct mesh_stream *best = NULL;
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++) {
        struct mesh_stream *st = &g_streams[i];
        if (!st->used)
            return st;
        if (st->ended && !st->io_inflight &&
            (!best || st->last_activity_unix < best->last_activity_unix))
            best = st;
    }
    return best;
}

/* Count only streams that still carry frames. */
static size_t stream_live_count_locked(const uint8_t peer_static[32], int service)
{
    size_t n = 0;
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++)
        if (g_streams[i].used && !g_streams[i].ended &&
            (service < 0 || g_streams[i].service == service) &&
            (!peer_static || memcmp(g_streams[i].peer_static, peer_static, 32) == 0))
            n++;
    return n;
}

/* The dialer mints even ids and the acceptor odd ids to avoid collisions. */
static uint64_t stream_local_parity(const struct p2p_node *node)
{
    return node->inbound ? 1u : 0u;
}

static bool stream_feature_pairing_current(struct mesh_stream *st,
                                           int64_t now)
{
    return mesh_stream_feature_pairing_current(st, &g_services[st->service], now);
}

struct stream_open_body {
    uint32_t initial_window;
    const char *name;
    size_t name_len;
    const uint8_t *payload;
    size_t payload_len;
};

/* Decode an OPEN body: window, service name and payload, each bounded by
 * the frame it arrived in. Every field of `out` is set on every path. */
static bool stream_open_body_decode(const uint8_t *body, size_t body_len,
                                    struct stream_open_body *out)
{
    memset(out, 0, sizeof(*out));
    if (body_len < 4u + 1u)
        return false;
    size_t name_len = body[4];
    if (name_len == 0 || name_len > MESH_STREAM_SERVICE_NAME_MAX ||
        body_len < 4u + 1u + name_len + 2u)
        return false;
    size_t payload_len = zcl_read_u16_le(body + 5 + name_len);
    if (body_len != 4u + 1u + name_len + 2u + payload_len ||
        payload_len > MESH_STREAM_PAYLOAD_MAX)
        return false;
    out->initial_window = zcl_read_u32_le(body);
    out->name = (const char *)(body + 5);
    out->name_len = name_len;
    out->payload = body + 5 + name_len + 2;
    out->payload_len = payload_len;
    return true;
}

/* Inbound OPEN admission, lane lock held. Each refusal returns before the
 * next check runs, so the cadence window is only spent by an OPEN that
 * passed the checks before it. */
static enum mesh_stream_refusal stream_open_gate_locked(
    const struct p2p_node *node, uint64_t id,
    const struct noise_transport_snapshot *snap, int64_t now,
    uint32_t initial_window, bool *overflow, struct mesh_stream **slot)
{
    /* An inbound OPEN must carry the PEER's parity, never ours. */
    uint64_t peer_parity = 1u - stream_local_parity(node);
    if ((id & 1u) != peer_parity)
        return MESH_STREAM_REFUSED_ID_PARITY;
    if (stream_find_locked(id, snap) != NULL)
        return MESH_STREAM_REFUSED_ID_IN_USE;
    if (!mesh_stream_open_admit_locked(snap->remote_static, now, overflow))
        return MESH_STREAM_REFUSED_RATE;
    *slot = stream_pick_slot_locked();
    if (!*slot)
        return MESH_STREAM_REFUSED_CAP;
    if (initial_window == 0 || initial_window > MESH_STREAM_INITIAL_WINDOW)
        return MESH_STREAM_REFUSED_CREDIT_EXCEEDED;
    return MESH_STREAM_OK;
}

/* The inbound OPEN's service: a registered name whose pairing requirement
 * the peer meets. `*index_out` stays -1 unless the service is admitted. */
static enum mesh_stream_refusal stream_open_service_locked(
    const struct stream_open_body *open_body,
    const struct noise_transport_snapshot *snap, int64_t now, bool overflow,
    int *index_out)
{
    *index_out = -1;
    int index = stream_service_index_locked(open_body->name,
                                            open_body->name_len);
    if (index < 0)
        return MESH_STREAM_REFUSED_SERVICE_UNKNOWN;
    const struct mesh_stream_service *service = &g_services[index];
    const bool pairing_gated = service->required_pairing_capability != 0;
    const size_t cap = pairing_gated ? MESH_STREAM_PAIRED_PER_PEER_MAX
                                    : MESH_STREAM_PER_PEER_MAX;
    if (stream_live_count_locked(snap->remote_static, -1) >= cap)
        return MESH_STREAM_REFUSED_CAP;
    /* A peer with no cadence slot may only prove a pairing, and only while
     * the shared budget lasts; a service with no pairing gate has nothing
     * to prove, so such a peer waits for a slot as before. */
    if (overflow &&
        (!pairing_gated || !mesh_stream_open_overflow_charge_locked(now)))
        return MESH_STREAM_REFUSED_RATE;
    if (!mesh_stream_peer_pairing_allows(service, now, snap->remote_static)) {
        mesh_stream_open_demote_locked(snap->remote_static, now);
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    }
    if (pairing_gated)
        mesh_stream_open_promote_locked(snap->remote_static, now);
    *index_out = index;
    return MESH_STREAM_OK;
}

/* The live bound peer for a stream, under the lane lock. Returns a
 * referenced node or NULL; the caller releases. */
static struct p2p_node *stream_bound_peer_locked(
    const struct mesh_stream *st, struct noise_transport_snapshot *snap_out)
{
    struct boot_svc_ctx *svc = g_stream_svc;
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return NULL;
    struct noise_transport_snapshot snap;
    memset(&snap, 0, sizeof(snap));
    /* The session the stream was opened on, not the first ready one to
     * this peer: a peer holds several sessions to one static and the node
     * table's order is not stable. A gone session finds nothing and the
     * stream ends; it never migrates to a session with another transcript. */
    struct p2p_node *peer = mesh_stream_find_peer(svc->msg_processor->net_mgr, st, &snap);
    if (!peer)
        return NULL;
    if (!stream_binds_session(st, &snap)) {
        mesh_stream_drop_peer(svc->msg_processor->net_mgr, peer);
        return NULL;
    }
    if (snap_out)
        *snap_out = snap;
    return peer;
}

bool mesh_stream_bulk_send_congested_locked(const struct mesh_stream *st)
{
    struct p2p_node *peer = stream_bound_peer_locked(st, NULL);
    if (!peer)
        return false;
    bool congested = p2p_node_bulk_send_congested(peer);
    mesh_stream_drop_peer(g_stream_svc->msg_processor->net_mgr, peer);
    return congested;
}

static bool stream_data_allowed(struct mesh_stream *st, const uint8_t *payload,
                                size_t payload_len, int64_t now)
{
    if (!st || !st->used || st->ended || st->tx_inflight || !payload)
        return false;
    if (payload_len == 0 || payload_len > MESH_STREAM_PAYLOAD_MAX)
        LOG_FAIL("net.mesh_stream", "send: payload %zu out of bounds", payload_len);
    if (!mesh_stream_drr_send_allowed(st, payload_len))
        return false;
    if (!stream_feature_pairing_current(st, now)) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
        return false;
    }
    if (payload_len > st->send_credit) {
        atomic_fetch_add(&g_credit_violations, 1);
        LOG_FAIL("net.mesh_stream", "send: %s (%zu bytes, %u credit)",
                 mesh_stream_refusal_string(MESH_STREAM_REFUSED_CREDIT_EXCEEDED),
                 payload_len, st->send_credit);
    }
    return true;
}

static void stream_data_sent(struct mesh_stream *st, uint32_t n, int64_t now)
{
    st->bytes_sent += n;
    st->last_activity_unix = now;
    if (!st->ended) {
        mesh_stream_drr_sent(st, &g_services[st->service], n);
        mesh_stream_note_credit_send_locked(st);
    }
}

bool mesh_stream_send_to_peer_locked(struct mesh_stream *st,
                                     struct p2p_node *candidate,
                                     const struct noise_transport_snapshot *session,
                                     const uint8_t *payload, size_t payload_len)
{
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!stream_data_allowed(st, payload, payload_len, now) ||
        !stream_binds_session(st, session))
        return false;
    struct msg_processor *mp = g_stream_svc->msg_processor;
    uint64_t id = st->id;
    bool bulk = g_services[st->service].priority == MESH_STREAM_PRIO_BULK;
    struct stream_data_authority authority;
    mesh_stream_build_data_authority(st, &g_services[st->service], &authority);
    st->send_credit -= (uint32_t)payload_len;
    st->tx_inflight = true;
    mesh_stream_io_unlock();
#if defined(ZCL_TESTING) || defined(ZCL_FUZZ_SEAMS)
    if (g_before_data_enqueue)
        g_before_data_enqueue(g_before_data_enqueue_ctx);
#endif
    bool ok = mesh_stream_send_data(mp, candidate, id, payload, payload_len,
                                    bulk, session, &authority);
    mesh_stream_io_relock();
    st->tx_inflight = false;
    if (ok) {
        stream_data_sent(st, (uint32_t)payload_len, now);
    }
    if (authority.refused)
        mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
    /* On failure the producer closes the tunnel. A concurrent WINDOW
     * may already have used the space left by this reservation. */
    return ok;
}

bool mesh_stream_send(struct mesh_stream *st, const uint8_t *payload,
                      size_t payload_len)
{
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!stream_data_allowed(st, payload, payload_len, now))
        return false;
    struct p2p_node *peer = stream_bound_peer_locked(st, NULL);
    if (!peer)
        return false;
    bool bulk = g_services[st->service].priority == MESH_STREAM_PRIO_BULK;
    struct stream_data_authority authority;
    mesh_stream_build_data_authority(st, &g_services[st->service], &authority);
    bool ok = mesh_stream_send_data(g_stream_svc->msg_processor, peer, st->id,
                                    payload, payload_len, bulk, NULL, &authority);
    mesh_stream_drop_peer(g_stream_svc->msg_processor->net_mgr, peer);
    if (ok) {
        st->send_credit -= (uint32_t)payload_len;
        stream_data_sent(st, (uint32_t)payload_len, now);
    }
    if (authority.refused)
        mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
    return ok;
}

void mesh_stream_mark_send_ready(struct mesh_stream *st)
{
    if (st->used && !st->ended)
        mesh_stream_drr_ready(st, &g_services[st->service]);
}

bool mesh_stream_dispatch_send(void)
{
    stream_lock();
    bool pending = mesh_stream_drr_turn();
    zcl_mutex_unlock(&g_stream_lock);
    return pending;
}

static bool stream_grant(struct mesh_stream *st, uint32_t credit, bool retryable)
{
    if (!st || !st->used || st->ended || credit == 0)
        return false;
    uint32_t ceiling = mesh_stream_window_limit(st);
    if (credit > ceiling || st->recv_credit > ceiling - credit)
        LOG_FAIL("net.mesh_stream", "grant: %s (%u + %u over the ceiling)",
                 mesh_stream_refusal_string(MESH_STREAM_REFUSED_CREDIT_EXCEEDED),
                 st->recv_credit, credit);
    if (!stream_feature_pairing_current(st, (int64_t)platform_time_wall_time_t()))
        return false;
    struct boot_svc_ctx *svc = g_stream_svc;
    struct noise_transport_snapshot snap;
    struct p2p_node *peer = stream_bound_peer_locked(st, &snap);
    bool ok = peer && mesh_stream_send_u32(svc->msg_processor, peer, &snap,
                                      MESH_STREAM_KIND_WINDOW, st->id, credit);
    if (peer)
        mesh_stream_drop_peer(svc->msg_processor->net_mgr, peer);
    if (ok || !retryable)
        st->recv_credit += credit;
    return ok;
}

bool mesh_stream_grant(struct mesh_stream *st, uint32_t credit)
{
    return stream_grant(st, credit, false);
}

bool mesh_stream_grant_retryable(struct mesh_stream *st, uint32_t credit)
{
    return stream_grant(st, credit, true);
}

static void stream_finish_close(struct mesh_stream *st,
                                enum mesh_stream_refusal reason,
                                const uint8_t *payload, size_t payload_len)
{
    struct boot_svc_ctx *svc = g_stream_svc;
    if (!st->remote_closed && svc && svc->msg_processor) {
        struct p2p_node *peer = stream_bound_peer_locked(st, NULL);
        if (peer) {
            (void)mesh_stream_send_close(svc->msg_processor, peer, st->id, reason,
                                    payload, payload_len);
            mesh_stream_drop_peer(svc->msg_processor->net_mgr, peer);
        }
    }
    const struct mesh_stream_service *service =
        g_service_used[st->service] ? &g_services[st->service] : NULL;
    /* A clean close callback can snapshot the negotiated pairing for a drain. */
    if (service && service->on_close)
        service->on_close(st, reason, payload, payload_len, service->ctx);
    mesh_stream_clear_features(st);
}

/* Standalone streams have no refill slot. Avoid unrelated pointer subtraction. */
static bool *stream_refill_slot_locked(const struct mesh_stream *st)
{
    uintptr_t slot = ((uintptr_t)st - (uintptr_t)g_streams) / sizeof(*st);
    return slot < MESH_STREAM_TABLE_MAX && st == &g_streams[slot]
        ? &g_interactive_refill[slot] : NULL;
}

static void stream_clear_refill_locked(const struct mesh_stream *st)
{
    bool *pending = stream_refill_slot_locked(st);
    if (pending)
        *pending = false;
}

void mesh_stream_close(struct mesh_stream *st, enum mesh_stream_refusal reason,
                       const uint8_t *payload, size_t payload_len)
{
    if (!st || !st->used || st->ended)
        return;
    stream_clear_refill_locked(st);
    st->ended = true;
    mesh_stream_drr_detach(st);
    st->end_reason = reason;
    st->send_credit = 0;
    st->recv_credit = 0;
    mesh_stream_clear_credit_wake_locked(st);
    st->last_activity_unix = (int64_t)platform_time_wall_time_t();
    atomic_fetch_add(&g_streams_ended, 1);
    if (!st->io_inflight) {
        stream_finish_close(st, reason, payload, payload_len);
        return;
    }
    st->close_pending = true;
    if (payload && payload_len && payload_len <= MESH_STREAM_PAYLOAD_MAX) {
        st->close_payload = zcl_malloc(payload_len, "mesh_stream_close_payload");
        if (st->close_payload) {
            memcpy(st->close_payload, payload, payload_len);
            st->close_payload_len = payload_len;
        } else {
            LOG_ERROR("net.mesh_stream", "cannot retain pending CLOSE payload");
        }
    }
}

void mesh_stream_io_pin(struct mesh_stream *st)
{
    st->io_inflight++;
    g_stream_io_count++;
}

void mesh_stream_io_unlock(void) { zcl_mutex_unlock(&g_stream_lock); }
void mesh_stream_io_relock(void) { stream_lock(); }

#if defined(ZCL_TESTING)
bool mesh_stream_test_lane_available(void)
{
    if (!zcl_mutex_trylock(&g_stream_lock))
        return false;
    zcl_mutex_unlock(&g_stream_lock);
    return true;
}
#endif

void mesh_stream_io_unpin(struct mesh_stream *st)
{
    if (--st->io_inflight == 0) {
        /* The supervisor drops both registry and wake locks before callbacks. */
        if (st->used && !st->ended && st->send_credit && !g_pump_active) {
            bool *pending = stream_refill_slot_locked(st);
            if (pending && *pending)
                mesh_stream_request_tick();
        }
        bool release = st->release_pending;
        if (st->close_pending) {
            uint8_t *payload = st->close_payload;
            st->close_pending = false;
            st->close_payload = NULL;
            stream_finish_close(st, st->end_reason, payload, st->close_payload_len);
            free(payload);
        }
        if (release)
            mesh_stream_release(st);
    }
    if (--g_stream_io_count == 0)
        zcl_cond_broadcast(&g_stream_io_done);
}

void mesh_stream_request_tick(void)
{
    supervisor_child_id child = atomic_load(&g_stream_child);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_request_tick(child);
}

void mesh_stream_release(struct mesh_stream *st)
{
    if (!st || !st->used)
        return;
    stream_clear_refill_locked(st);
    if (st->io_inflight) {
        st->release_pending = true;
        st->ended = true;
        mesh_stream_drr_detach(st);
        return;
    }
    st->used = false; /* re-entry guard: on_release can never recurse here */
    mesh_stream_drr_detach(st);
    const struct mesh_stream_service *service =
        g_service_used[st->service] ? &g_services[st->service] : NULL;
    if (service && service->on_release)
        service->on_release(st, service->ctx);
    memset(st, 0, sizeof(*st));
}

static void stream_init_slot(struct mesh_stream *slot, int index, uint64_t id,
                             bool local, uint32_t window, int64_t now,
                             const uint8_t peer[32], const uint8_t hash[32], uint64_t generation)
{
    mesh_stream_release(slot);
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->local_initiator = local;
    slot->id = id;
    slot->service = (uint16_t)index;
    memcpy(slot->peer_static, peer, 32);
    memcpy(slot->transcript_hash, hash, 32);
    slot->connection_generation = generation;
    slot->send_credit = slot->recv_credit = window;
    slot->opened_unix = slot->last_activity_unix = now;
}

/* Initiator arguments refused before any lock is taken: a missing name or
 * peer, an oversized payload, a window above the ceiling. Zero is never a
 * refusal here, because zero asks for the default window. */
static enum mesh_stream_refusal stream_open_args_refusal(
    const char *service_name, const uint8_t peer_noise_static[32],
    uint32_t initial_window, const uint8_t *payload, size_t payload_len)
{
    if (!service_name || !peer_noise_static || (!payload && payload_len))
        return MESH_STREAM_REFUSED_MALFORMED;
    if (payload_len > MESH_STREAM_PAYLOAD_MAX)
        return MESH_STREAM_REFUSED_MALFORMED;
    if (initial_window > MESH_STREAM_INITIAL_WINDOW)
        return MESH_STREAM_REFUSED_CREDIT_EXCEEDED;
    return MESH_STREAM_OK;
}

/* The lowest id of our own parity and traffic class that is free on this
 * session. An id names a stream on ONE session — a frame is routed by
 * session and id together — so a verdict lingering on another session to
 * the same peer holds nothing here. A live stream keeps its id toward
 * that peer on every session: a peer that puts a stream's frames on
 * another of its sessions here must find no other stream under that id
 * to hand them to. On this session a live stream and an ended verdict
 * both hold their id: the verdict so a late frame can never reach a new
 * stream under an old name.
 *
 * The search runs to one candidate per slot the table holds. Every held
 * id occupies a slot, so it can come up empty only when the whole table
 * is ids of this parity, each held on this session or live toward this
 * peer. Returns false then, so the caller refuses by name rather than
 * take the id of a verdict it would have to evict to make room. Lane
 * lock held. */
static bool stream_pick_local_id_locked(
    uint64_t first_id, const struct noise_transport_snapshot *snap,
    uint64_t *id_out)
{
    *id_out = 0;
    for (size_t step = 0; step < MESH_STREAM_TABLE_MAX; step++) {
        uint64_t candidate = first_id + 2u * (uint64_t)step;
        bool taken = false;
        for (size_t i = 0; i < MESH_STREAM_TABLE_MAX && !taken; i++) {
            const struct mesh_stream *st = &g_streams[i];
            taken = st->used && st->id == candidate &&
                    (stream_binds_session(st, snap) ||
                     (!st->ended && snap &&
                      memcmp(st->peer_static, snap->remote_static, 32) == 0));
        }
        if (!taken) {
            *id_out = candidate;
            return true;
        }
    }
    return false;
}

static struct p2p_node *stream_find_open_peer(
    struct net_manager *nm, const uint8_t peer[32],
    const struct noise_transport_snapshot *expected,
    struct noise_transport_snapshot *snap)
{
    return expected
        ? boot_mesh_find_session_bound(nm, peer, expected->transcript_hash,
                                       expected->connection_generation, snap)
        : boot_mesh_find_session_peer(nm, peer, snap);
}

static bool stream_local_peer_has_room_locked(
    const struct mesh_stream_service *service, int64_t now,
    const uint8_t peer_static[32])
{
    size_t count = stream_live_count_locked(peer_static, -1);
    if (count < MESH_STREAM_PER_PEER_MAX)
        return true;
    if (count >= MESH_STREAM_PAIRED_PER_PEER_MAX)
        return false;
    if (service->outbound_pairing_capability != 0)
        return db_mesh_pairing_noise_allows(app_runtime_node_db(), peer_static,
                                           now, service->outbound_pairing_capability);
    return service->required_pairing_capability != 0 &&
           mesh_stream_peer_pairing_allows(service, now, peer_static);
}

static enum mesh_stream_refusal stream_local_slot(
    struct p2p_node *peer, const struct noise_transport_snapshot *snap,
    const struct mesh_stream_service *service, int64_t now,
    struct mesh_stream **slot, uint64_t *id)
{
    if (!snap->established) return MESH_STREAM_REFUSED_LINK_NOT_NOISE;
    if (!stream_local_peer_has_room_locked(service, now, snap->remote_static))
        return MESH_STREAM_REFUSED_CAP;
    *slot = stream_pick_slot_locked();
    if (!*slot) return MESH_STREAM_REFUSED_CAP;
    if (!stream_pick_local_id_locked(stream_first_local_id(stream_local_parity(peer), service), snap, id))
        return MESH_STREAM_REFUSED_ID_IN_USE;
    return MESH_STREAM_OK;
}

static inline bool stream_network_ready(const struct boot_svc_ctx *svc)
{
    return svc && svc->msg_processor && svc->msg_processor->net_mgr;
}

static enum mesh_stream_refusal stream_open_impl(
    const char *service_name, const uint8_t peer_noise_static[32],
    const struct noise_transport_snapshot *expected, uint32_t initial_window,
    const uint8_t *payload, size_t payload_len, void *service_state,
    uint64_t *stream_id_out)
{
    enum mesh_stream_refusal args = stream_open_args_refusal(
        service_name, peer_noise_static, initial_window, payload, payload_len);
    if (args != MESH_STREAM_OK)
        return args;
    if (initial_window == 0)
        initial_window = MESH_STREAM_INITIAL_WINDOW;
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (now <= 0)
        return MESH_STREAM_REFUSED_UNAVAILABLE;

    stream_lock();
    struct boot_svc_ctx *svc = g_stream_svc;
    if (!stream_network_ready(svc)) {
        zcl_mutex_unlock(&g_stream_lock);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    int index = stream_service_index_locked(service_name,
                                            strlen(service_name));
    if (index < 0) {
        zcl_mutex_unlock(&g_stream_lock);
        return MESH_STREAM_REFUSED_SERVICE_UNKNOWN;
    }
    struct noise_transport_snapshot snap;
    memset(&snap, 0, sizeof(snap));
    struct p2p_node *peer = stream_find_open_peer(
        svc->msg_processor->net_mgr, peer_noise_static, expected, &snap);
    if (!peer) {
        zcl_mutex_unlock(&g_stream_lock);
        return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;
    }
    struct mesh_stream *slot = NULL;
    uint64_t id = 0;
    enum mesh_stream_refusal space =
        stream_local_slot(peer, &snap, &g_services[index], now, &slot, &id);
    if (space != MESH_STREAM_OK) {
        mesh_stream_drop_peer(svc->msg_processor->net_mgr, peer);
        zcl_mutex_unlock(&g_stream_lock);
        return space;
    }

    /* Keep the old slot until OPEN is queued. The lock serializes replies. */
    bool sent = mesh_stream_send_open(svc->msg_processor, peer, id,
                                 g_service_names[index], initial_window,
                                 payload, payload_len, expected ? expected : &snap);
    if (!sent) {
        mesh_stream_drop_peer(svc->msg_processor->net_mgr, peer);
        zcl_mutex_unlock(&g_stream_lock);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    stream_init_slot(slot, index, id, true, initial_window, now, snap.remote_static,
                     snap.transcript_hash, snap.connection_generation);
    slot->service_state = service_state;
    struct db_mesh_pairing pairing;
    if (mesh_stream_feature_pairing(slot, &g_services[index], now, &pairing) &&
        mesh_stream_send_u32(svc->msg_processor, peer, &snap,
                         MESH_STREAM_KIND_FEATURE_OFFER, id,
                         MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M))
        mesh_stream_record_feature(slot, &pairing, true);
    mesh_stream_drop_peer(svc->msg_processor->net_mgr, peer);
    if (g_services[index].on_local_open) g_services[index].on_local_open(slot);
    atomic_fetch_add(&g_streams_opened, 1);
    if (stream_id_out)
        *stream_id_out = id;
    zcl_mutex_unlock(&g_stream_lock);
    return MESH_STREAM_OK;
}

enum mesh_stream_refusal mesh_stream_open(
    const char *service_name, const uint8_t peer_noise_static[32],
    uint32_t initial_window, const uint8_t *payload, size_t payload_len,
    void *service_state, uint64_t *stream_id_out)
{
    return stream_open_impl(service_name, peer_noise_static, NULL, initial_window,
                            payload, payload_len, service_state, stream_id_out);
}

enum mesh_stream_refusal mesh_stream_open_bound(
    const char *service_name, const uint8_t peer_noise_static[32],
    const struct noise_transport_snapshot *session, uint32_t initial_window,
    const uint8_t *payload, size_t payload_len, void *service_state,
    uint64_t *stream_id_out)
{
    if (!session || !session->established || !peer_noise_static ||
        memcmp(session->remote_static, peer_noise_static, 32) != 0)
        return MESH_STREAM_REFUSED_MALFORMED;
    return stream_open_impl(service_name, peer_noise_static, session, initial_window,
                            payload, payload_len, service_state, stream_id_out);
}

void mesh_stream_visit(const char *service_name, mesh_stream_visitor visit,
                       void *ctx)
{
    if (!service_name || !visit)
        return;
    stream_lock();
    int index = stream_service_index_locked(service_name,
                                            strlen(service_name));
    if (index >= 0) {
        for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++) {
            if (!g_streams[i].used ||
                g_streams[i].service != (uint16_t)index)
                continue;
            if (!visit(&g_streams[i], ctx))
                break;
        }
    }
    zcl_mutex_unlock(&g_stream_lock);
}

/* An inbound OPEN: parity, cadence, cap, service, pairing, then the
 * service's own decision. Every refusal is answered by name with a CLOSE
 * carrying whatever evidence the service composed — a refused stream is
 * never reserved. */
static void stream_receive_open(struct msg_processor *mp,
                                struct p2p_node *node,
                                const struct noise_transport_snapshot *snap,
                                uint64_t id, const uint8_t *body,
                                size_t body_len)
{
    struct stream_open_body open_body;
    /* No composition context means no honest answer exists; a refusal
     * we cannot send is not a refusal. */
    if (!mp || !stream_open_body_decode(body, body_len, &open_body)) {
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (now <= 0)
        return;

    stream_lock();
    int index = -1;
    bool overflow = false;
    struct mesh_stream *slot = NULL;
    enum mesh_stream_refusal refusal = stream_open_gate_locked(
        node, id, snap, now, open_body.initial_window, &overflow, &slot);
    if (refusal == MESH_STREAM_OK)
        refusal = stream_open_service_locked(&open_body, snap, now,
                                             overflow, &index);
    if (refusal != MESH_STREAM_OK || index < 0) {
        zcl_mutex_unlock(&g_stream_lock);
        atomic_fetch_add(&g_opens_refused, 1);
        (void)mesh_stream_send_close(mp, node, id, refusal, NULL, 0);
        return;
    }

    /* Reserve the slot before the service decides, so the service may
     * send on its own stream from inside on_open. */
    stream_init_slot(slot, index, id, false, open_body.initial_window, now,
                     snap->remote_static, snap->transcript_hash, snap->connection_generation);
    slot->peer_answered = true;

    uint8_t reply[MESH_STREAM_SERVICE_REPLY_MAX];
    size_t reply_len = 0;
    const struct mesh_stream_service *service = &g_services[index];
    enum mesh_stream_refusal verdict =
        service->on_open
            ? service->on_open(slot, open_body.payload,
                               open_body.payload_len, reply, sizeof(reply),
                               &reply_len, service->ctx)
            : MESH_STREAM_OK;
    if (reply_len > sizeof(reply))
        reply_len = 0; /* a service can never widen its own reply bound */
    if (verdict != MESH_STREAM_OK) {
        /* The refusal evidence rides the CLOSE. */
        mesh_stream_drr_detach(slot);
        memset(slot, 0, sizeof(*slot));
        zcl_mutex_unlock(&g_stream_lock);
        atomic_fetch_add(&g_opens_refused, 1);
        (void)mesh_stream_send_close(mp, node, id, verdict,
                                reply_len ? reply : NULL, reply_len);
        return;
    }
    atomic_fetch_add(&g_streams_opened, 1);
    if (reply_len)
        (void)mesh_stream_send(slot, reply, reply_len);
    zcl_mutex_unlock(&g_stream_lock);
}

static void stream_receive_data(const struct noise_transport_snapshot *snap,
                                uint64_t id, const uint8_t *body,
                                size_t body_len)
{
    if (body_len < 2u) {
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    size_t payload_len = zcl_read_u16_le(body);
    if (body_len != 2u + payload_len ||
        payload_len > MESH_STREAM_PAYLOAD_MAX) {
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    stream_lock();
    struct mesh_stream *st = stream_find_locked(id, snap);
    if (!st) {
        zcl_mutex_unlock(&g_stream_lock);
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!stream_feature_pairing_current(st, now)) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
        zcl_mutex_unlock(&g_stream_lock);
        return;
    }
    if (payload_len > (size_t)st->recv_credit) {
        /* The peer spent credit it was never granted: end the stream by
         * name rather than absorb the overrun. */
        atomic_fetch_add(&g_credit_violations, 1);
        mesh_stream_close(st, MESH_STREAM_REFUSED_CREDIT_EXCEEDED, NULL, 0);
        zcl_mutex_unlock(&g_stream_lock);
        return;
    }
    st->recv_credit -= (uint32_t)payload_len;
    st->bytes_received += payload_len;
    st->peer_answered = true;
    st->last_activity_unix = now;
    const struct mesh_stream_service *service =
        g_service_used[st->service] ? &g_services[st->service] : NULL;
    if (service && service->on_data)
        service->on_data(st, body + 2, payload_len, service->ctx);
    zcl_mutex_unlock(&g_stream_lock);
}

static void stream_receive_window(const struct noise_transport_snapshot *snap,
                                  uint64_t id, const uint8_t *body,
                                  size_t body_len)
{
    if (body_len != 4u) {
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    uint32_t credit = zcl_read_u32_le(body);
    stream_lock();
    struct mesh_stream *st = stream_find_locked(id, snap);
    if (!st) {
        zcl_mutex_unlock(&g_stream_lock);
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (!stream_feature_pairing_current(st, now)) {
        mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
        zcl_mutex_unlock(&g_stream_lock);
        return;
    }
    uint32_t ceiling = mesh_stream_window_limit(st);
    if (credit == 0 || credit > ceiling ||
        st->send_credit > ceiling - credit) {
        /* A grant above the ceiling is a protocol violation, not a
         * generous peer: end the stream by name. */
        atomic_fetch_add(&g_credit_violations, 1);
        mesh_stream_close(st, MESH_STREAM_REFUSED_CREDIT_EXCEEDED, NULL, 0);
        zcl_mutex_unlock(&g_stream_lock);
        return;
    }
    bool interactive_refill = !st->send_credit &&
        g_services[st->service].priority == MESH_STREAM_PRIO_INTERACTIVE &&
        g_services[st->service].on_tick;
    if (interactive_refill)
        g_interactive_refill[st - g_streams] = true;
    st->send_credit += credit;
    st->peer_answered = true;
    st->last_activity_unix = now;
    bool credit_wake = mesh_stream_wake_on_credit_locked(st);
    bool wake_pump = interactive_refill ? !g_pump_active && !st->io_inflight : credit_wake;
    zcl_mutex_unlock(&g_stream_lock);
    if (wake_pump)
        mesh_stream_request_tick();
}

static void stream_receive_feature(
    struct msg_processor *mp, struct p2p_node *node,
    const struct noise_transport_snapshot *snap, uint8_t kind, uint64_t id,
    const uint8_t *body, size_t body_len)
{
    if (body_len != 4u ||
        zcl_read_u32_le(body) != MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M)
        return;
    stream_lock();
    struct mesh_stream *st = stream_find_locked(id, snap);
    bool is_ack = kind == MESH_STREAM_KIND_FEATURE_ACK;
    struct db_mesh_pairing pairing;
    if (st && !st->negotiated_features && st->local_initiator == is_ack &&
        (!is_ack || st->feature_offer_pending) &&
        mesh_stream_feature_pairing(st, &g_services[st->service],
                                    (int64_t)platform_time_wall_time_t(), &pairing)) {
        struct noise_transport_snapshot current;
        bool accepted = is_ack
            ? p2p_node_noise_snapshot(node, &current) &&
                  mesh_stream_same_session(&current, snap) && !atomic_load(&node->disconnect)
            : mesh_stream_send_u32(mp, node, snap, MESH_STREAM_KIND_FEATURE_ACK, id,
                              MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M);
        if (accepted) {
            mesh_stream_record_feature(st, &pairing, false);
            const struct mesh_stream_service *service = &g_services[st->service];
            if (service->on_paired_window)
                service->on_paired_window(st);
        }
    }
    zcl_mutex_unlock(&g_stream_lock);
}

static void stream_receive_close(const struct noise_transport_snapshot *snap,
                                 uint64_t id, const uint8_t *body,
                                 size_t body_len)
{
    if (body_len < 3u) {
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    enum mesh_stream_refusal reason = (enum mesh_stream_refusal)body[0];
    size_t payload_len = zcl_read_u16_le(body + 1);
    if (body_len != 3u + payload_len ||
        payload_len > MESH_STREAM_PAYLOAD_MAX) {
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    if (reason > MESH_STREAM_CLOSED_BY_SERVICE)
        reason = MESH_STREAM_REFUSED_MALFORMED;
    stream_lock();
    struct mesh_stream *st = stream_find_locked(id, snap);
    if (!st) {
        zcl_mutex_unlock(&g_stream_lock);
        atomic_fetch_add(&g_dropped_malformed, 1);
        return;
    }
    st->remote_closed = true;
    mesh_stream_close(st, reason, body + 3, payload_len);
    zcl_mutex_unlock(&g_stream_lock);
}

/* One checked frame, already known to be ours and to arrive over an
 * established session described by `snap`. */
static bool stream_frame_dispatch(struct msg_processor *mp,
                                  struct p2p_node *node,
                                  const struct noise_transport_snapshot *snap,
                                  const uint8_t *payload, size_t payload_len)
{
    size_t head = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u;
    uint8_t kind = payload[MESH_STREAM_FRAME_PREFIX_LEN];
    uint64_t id = zcl_read_u64_le(payload + MESH_STREAM_FRAME_PREFIX_LEN + 1u);
    const uint8_t *body = payload + head;
    size_t body_len = payload_len - head;
    switch (kind) {
    case MESH_STREAM_KIND_OPEN:
        stream_receive_open(mp, node, snap, id, body, body_len);
        return true;
    case MESH_STREAM_KIND_DATA:
        stream_receive_data(snap, id, body, body_len);
        return true;
    case MESH_STREAM_KIND_WINDOW:
        stream_receive_window(snap, id, body, body_len);
        return true;
    case MESH_STREAM_KIND_CLOSE:
        stream_receive_close(snap, id, body, body_len);
        return true;
    case MESH_STREAM_KIND_FEATURE_OFFER:
    case MESH_STREAM_KIND_FEATURE_ACK:
        stream_receive_feature(mp, node, snap, kind, id, body, body_len);
        return true;
    default:
        atomic_fetch_add(&g_dropped_unknown_kind, 1);
        return true;
    }
}

bool mesh_stream_frame(struct msg_processor *mp, struct p2p_node *node,
                       const uint8_t *payload, size_t payload_len,
                       struct boot_svc_ctx *svc)
{
    (void)svc;
    size_t head = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u;
    if (!payload || payload_len < MESH_STREAM_FRAME_PREFIX_LEN + 1u ||
        memcmp(payload, MESH_STREAM_FRAME_PREFIX,
               MESH_STREAM_FRAME_PREFIX_LEN) != 0)
        return false;
    if (!node)
        return true; /* our namespace, unusable context: drop quietly */
    if (payload_len < head || payload_len > MESH_STREAM_FRAME_MAX) {
        atomic_fetch_add(&g_dropped_malformed, 1);
        return true;
    }
    struct noise_transport_snapshot snap;
    memset(&snap, 0, sizeof(snap));
    if (!p2p_node_noise_snapshot(node, &snap) || !snap.established) {
        /* Plaintext v1 or mid-handshake: a stream is never carried over a
         * link that is not an established Noise session. */
        atomic_fetch_add(&g_dropped_unauthenticated, 1);
        return true;
    }
    return stream_frame_dispatch(mp, node, &snap, payload, payload_len);
}

/* Whether a slot has been quiet for at least `seconds`. A clock that did
 * not move forward is never quiet. */
static bool stream_quiet_for(const struct mesh_stream *st, int64_t now,
                             int64_t seconds)
{
    return now > st->last_activity_unix &&
           now - st->last_activity_unix >= seconds;
}

static enum mesh_stream_refusal stream_check_liveness_locked(
    struct mesh_stream *st, int64_t now, void (*write)(void *), void *ctx)
{
    struct p2p_node *peer = stream_bound_peer_locked(st, NULL);
    if (!peer)
        return MESH_STREAM_ENDED_SESSION_LOST;
    mesh_stream_drop_peer(g_stream_svc->msg_processor->net_mgr, peer);
    if (write && stream_quiet_for(st, now, MESH_STREAM_IDLE_SECONDS))
        return MESH_STREAM_ENDED_IDLE;
    if (!mesh_stream_with_pairing_locked(st, &g_services[st->service], now, write, ctx))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    if (!write && stream_quiet_for(st, now, MESH_STREAM_IDLE_SECONDS))
        return MESH_STREAM_ENDED_IDLE;
    return MESH_STREAM_OK;
}

bool mesh_stream_with_sink_authority_locked(struct mesh_stream *st,
                                            void (*write)(void *), void *ctx)
{
    enum mesh_stream_refusal reason = stream_check_liveness_locked(
        st, (int64_t)platform_time_wall_time_t(), write, ctx);
    if (reason == MESH_STREAM_OK)
        return true;
    mesh_stream_close(st, reason, NULL, 0);
    return false;
}

/* One slot on the pump tick, lane lock held. Count only an invoked tick
 * callback against the budget. */
static bool stream_tick_slot_locked(struct mesh_stream *st, int64_t now,
                                    const struct mesh_stream_service *service)
{
    /* A half-closed slot is a verdict waiting to be read: reap it at the
     * linger mark, never tick it. */
    if (st->ended) {
        if (stream_quiet_for(st, now, MESH_STREAM_LINGER_SECONDS))
            mesh_stream_release(st);
        return false;
    }
    enum mesh_stream_refusal reason = stream_check_liveness_locked(st, now, NULL, NULL);
    if (reason != MESH_STREAM_OK) {
        mesh_stream_close(st, reason, NULL, 0);
        return false;
    }
    if (!service->on_tick)
        return false;
    if (service->priority == MESH_STREAM_PRIO_INTERACTIVE) {
        g_interactive_refill[st - g_streams] = false;
        /* Negotiated window checks cover bulk only. Recheck the interactive
         * service grant even when this is a deferred, ordinary tick. */
        bool allowed = st->local_initiator && service->outbound_pairing_capability
            ? db_mesh_pairing_noise_allows(app_runtime_node_db(), st->peer_static,
                                           now, service->outbound_pairing_capability)
            : mesh_stream_peer_pairing_allows(service, now, st->peer_static);
        if (!allowed) {
            mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
            return false;
        }
    }
    service->on_tick(st, now, service->ctx);
    return true;
}

static const struct mesh_stream_service *stream_tick_service_locked(
    const struct mesh_stream *st, const struct stream_tick_schedule *cursor)
{
    if (!st->used || st->io_inflight || !g_service_used[st->service])
        return NULL;
    const struct mesh_stream_service *service = &g_services[st->service];
    bool interactive = service->priority == MESH_STREAM_PRIO_INTERACTIVE;
    return interactive == (cursor == &g_interactive_cursor) ? service : NULL;
}

/* Spend only spare interactive turns without advancing either cursor. */
static void stream_retry_refill_locked(size_t *left)
{
    size_t start = g_refill_cursor;
    uint64_t generation = g_stream_schedule_generation;
    size_t initial = *left;
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX && *left; i++) {
        size_t slot = (start + i) % MESH_STREAM_TABLE_MAX;
        struct mesh_stream *st = &g_streams[slot];
        if (!g_interactive_refill[slot] || st->io_inflight)
            continue;
        int64_t now = (int64_t)platform_time_wall_time_t();
        if (now <= 0)
            return;
        g_interactive_refill[slot] = false;
        if (!st->send_credit)
            continue;
        if (*left == initial)
            g_refill_cursor = (slot + 1u) % MESH_STREAM_TABLE_MAX;
        if (stream_tick_slot_locked(st, now, &g_services[st->service]))
            (*left)--;
        zcl_mutex_unlock(&g_stream_lock);
        stream_lock();
        if (generation != g_stream_schedule_generation)
            return;
    }
}

static bool stream_tick_pass_locked(struct stream_tick_schedule *cursor,
                                    size_t *interactive_left, int64_t now)
{
    uint64_t generation = g_stream_schedule_generation;
    size_t limit = cursor->remaining ? cursor->remaining : MESH_STREAM_TABLE_MAX;
    size_t visited = 0, bulk_left = MESH_STREAM_STEP_BULK_BUDGET;
    bool bulk = cursor == &g_bulk_cursor;
    size_t *left = bulk ? &bulk_left : interactive_left;
    for (; visited < limit && *left; visited++) {
        struct mesh_stream *st = &g_streams[cursor->next];
        cursor->next = (cursor->next + 1u) % MESH_STREAM_TABLE_MAX;
        const struct mesh_stream_service *service = stream_tick_service_locked(st, cursor);
        if (!service)
            continue;
        if (stream_tick_slot_locked(st, now, service))
            (*left)--;
        zcl_mutex_unlock(&g_stream_lock);
        stream_lock();
        if (bulk && generation == g_stream_schedule_generation)
            stream_retry_refill_locked(interactive_left);
        if (generation != g_stream_schedule_generation)
            return false;
    }
    if (cursor->remaining)
        cursor->remaining = limit - visited;
    return true;
}

static bool stream_tick_remaining_locked(struct stream_tick_schedule *cursor, int64_t now)
{
    /* Bulk callbacks can refill interactive slots already visited this tick. */
    size_t limit = cursor == &g_bulk_cursor ? cursor->remaining : MESH_STREAM_TABLE_MAX;
    for (size_t i = 0; i < limit; i++) {
        size_t slot = (cursor->next + i) % MESH_STREAM_TABLE_MAX;
        struct mesh_stream *st = &g_streams[slot];
        /* End the ordinary traversal before looking for deferred refills. */
        if (i == cursor->remaining)
            cursor->remaining = 0;
        if (!cursor->remaining && (!g_interactive_refill[slot] || !st->send_credit))
            continue;
        const struct mesh_stream_service *service = stream_tick_service_locked(st, cursor);
        if (service && !st->ended && service->on_tick &&
            stream_check_liveness_locked(st, now, NULL, NULL) == MESH_STREAM_OK)
            return true;
    }
    cursor->remaining = 0;
    return false;
}

static bool mesh_stream_step(void)
{
    int64_t now = (int64_t)platform_time_wall_time_t();
    stream_lock();
    if (now <= 0 || !stream_network_ready(g_stream_svc)) {
        zcl_mutex_unlock(&g_stream_lock);
        return false;
    }
    if (!g_interactive_cursor.remaining && !g_bulk_cursor.remaining)
        g_interactive_cursor.remaining = g_bulk_cursor.remaining = MESH_STREAM_TABLE_MAX;
    size_t interactive_left = MESH_STREAM_STEP_INTERACTIVE_BUDGET;
    g_pump_active = true;
    if (!stream_tick_pass_locked(&g_interactive_cursor, &interactive_left, now) ||
        !stream_tick_pass_locked(&g_bulk_cursor, &interactive_left, now)) {
        zcl_mutex_unlock(&g_stream_lock);
        return false;
    }
    /* Hand wakeups back to WINDOW and unpin under the same lock as the pending scan. */
    g_pump_active = false;
    bool pending = stream_tick_remaining_locked(&g_interactive_cursor, now);
    pending |= stream_tick_remaining_locked(&g_bulk_cursor, now);
    supervisor_child_id child = atomic_load(&g_stream_child);
    if (!pending && child != SUPERVISOR_INVALID_ID && !stream_live_count_locked(NULL, -1))
        supervisor_progress_idle(child);
    zcl_mutex_unlock(&g_stream_lock);
    if (pending)
        mesh_stream_request_tick();
    return pending;
}

static void stream_pump_tick(struct liveness_contract *contract)
{
    (void)contract;
    (void)mesh_stream_step();
}

static void stream_schedule_reset_locked(void)
{
    g_interactive_cursor = g_bulk_cursor = (struct stream_tick_schedule){0};
    memset(g_interactive_refill, 0, sizeof(g_interactive_refill));
    g_refill_cursor = 0;
    g_pump_active = false;
    g_stream_schedule_generation++;
}

void mesh_stream_wire(struct boot_svc_ctx *svc)
{
    stream_lock();
    if (atomic_load(&g_stream_child) != SUPERVISOR_INVALID_ID || g_stream_svc) {
        zcl_mutex_unlock(&g_stream_lock);
        LOG_ERROR("net.mesh_stream", "wire: already wired");
        return;
    }
    g_stream_svc = svc;
    stream_schedule_reset_locked();
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++)
        mesh_stream_release(&g_streams[i]);
    mesh_stream_open_rate_clear_locked();
    zcl_mutex_unlock(&g_stream_lock);

    liveness_contract_init(&g_stream_contract, "net.mesh_stream_pump");
    g_stream_contract.on_tick = stream_pump_tick;
    supervisor_domains_init();
    supervisor_child_id child = supervisor_register_in_domain(
        g_net_sup, &g_stream_contract);
    if (child == SUPERVISOR_INVALID_ID) {
        LOG_ERROR("net.mesh_stream", "pump supervisor register failed");
        return;
    }
    atomic_store(&g_stream_child, child);
    supervisor_set_period(child, 1);
    /* 100 ms cadence: keyboard/screen latency a human tolerates, still
     * far under any stall deadline. */
    g_stream_contract.period_us = 100000;
    supervisor_request_min_tick_ms(100);
    supervisor_set_deadline(child, 30);
    supervisor_set_progress_exempt(child,
                                   "paired peers may never open a stream");
}

void mesh_stream_shutdown(void)
{
    stream_lock();
    while (g_stream_io_count)
        zcl_cond_wait(&g_stream_io_done, &g_stream_lock);
    supervisor_child_id child =
        atomic_exchange(&g_stream_child, SUPERVISOR_INVALID_ID);
    stream_schedule_reset_locked();
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++)
        if (g_streams[i].used)
            mesh_stream_close(&g_streams[i], MESH_STREAM_ENDED_SHUTDOWN, NULL, 0);
    g_stream_svc = NULL;
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++)
        mesh_stream_release(&g_streams[i]);
    mesh_stream_open_rate_clear_locked();
    zcl_mutex_unlock(&g_stream_lock);
    if (child != SUPERVISOR_INVALID_ID)
        supervisor_unregister(child);
    /* Barrier with a callback already snapshotted by the supervisor. */
    stream_lock();
    zcl_mutex_unlock(&g_stream_lock);
}

#if defined(ZCL_TESTING) || defined(ZCL_FUZZ_SEAMS)
void mesh_stream_test_before_data_enqueue(void (*callback)(void *), void *ctx)
{
    g_before_data_enqueue = callback;
    g_before_data_enqueue_ctx = ctx;
}

void mesh_stream_test_reset(void)
{
    stream_lock();
    while (g_stream_io_count)
        zcl_cond_wait(&g_stream_io_done, &g_stream_lock);
    stream_schedule_reset_locked();
    for (size_t i = 0; i < MESH_STREAM_TABLE_MAX; i++)
        mesh_stream_release(&g_streams[i]);
    mesh_stream_open_rate_clear_locked();
    mesh_stream_wake_test_reset();
    zcl_mutex_unlock(&g_stream_lock);
}

struct boot_svc_ctx *mesh_stream_test_context(void)
{
    return g_stream_svc;
}

void mesh_stream_test_bind(struct boot_svc_ctx *svc)
{
    stream_lock();
    g_stream_svc = svc;
    stream_schedule_reset_locked();
    zcl_mutex_unlock(&g_stream_lock);
}

bool mesh_stream_test_pump_tick(void)
{
    return mesh_stream_step();
}

bool mesh_stream_test_frame_as(struct msg_processor *mp, struct p2p_node *node,
                               const uint8_t peer_static[32],
                               const uint8_t *payload, size_t payload_len)
{
    size_t head = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u;
    if (!peer_static || !payload || payload_len < head ||
        payload_len > MESH_STREAM_FRAME_MAX)
        return false;
    struct noise_transport_snapshot snap;
    memset(&snap, 0, sizeof(snap));
    snap.established = true;
    memcpy(snap.remote_static, peer_static, 32);
    snap.connection_generation = 1;
    return stream_frame_dispatch(mp, node, &snap, payload, payload_len);
}

size_t mesh_stream_test_live_count(const char *service_name)
{
    if (!service_name)
        return 0;
    stream_lock();
    int index = stream_service_index_locked(service_name, strlen(service_name));
    size_t n = index < 0 ? 0 : stream_live_count_locked(NULL, index);
    zcl_mutex_unlock(&g_stream_lock);
    return n;
}

bool mesh_stream_test_inject(const char *service_name,
                             const uint8_t peer_static[32],
                             const uint8_t transcript_hash[32],
                             uint64_t connection_generation,
                             bool local_initiator, uint64_t id,
                             uint32_t initial_window, void *service_state)
{
    if (!service_name || !peer_static || !transcript_hash)
        return false;
    if (initial_window == 0 || initial_window > MESH_STREAM_INITIAL_WINDOW)
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    stream_lock();
    int index = stream_service_index_locked(service_name,
                                            strlen(service_name));
    struct mesh_stream *slot = index >= 0 ? stream_pick_slot_locked() : NULL;
    if (!slot) {
        zcl_mutex_unlock(&g_stream_lock);
        return false;
    }
    stream_init_slot(slot, index, id, local_initiator, initial_window, now,
                     peer_static, transcript_hash, connection_generation);
    slot->service_state = service_state;
    zcl_mutex_unlock(&g_stream_lock);
    return true;
}
#endif
