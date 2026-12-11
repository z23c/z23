/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Authenticated 1-hop "rel" Mesh VPN NAT-traversal relay service
 * (splice core, dial step, lifecycle, and telemetry).
 *
 * LOCK ORDER: g_relay_lock is strictly INNER to mesh_stream's lane lock
 * and vpn_lock. Never call mesh_stream_open*, mesh_stream_visit,
 * mesh_stream_request_tick, or node_db helpers while holding g_relay_lock.
 */

#include "config/mesh_relay.h"
#include "boot_mesh_status_internal.h"
#include "config/boot_internal.h"
#include "config/runtime.h"
#include "mesh_relay_internal.h"
#include "mesh_receive_ring.h"

#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/netbase.h"
#include "net/noise_transport.h"
#include "platform/time_compat.h"
#include "services/mesh_overlay_addr.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <string.h>

#define RELAY_SPLICE_DRAIN_MS 5000

enum relay_splice_state {
    SPLICE_FREE = 0,
    SPLICE_DIALING_B = 1,
    SPLICE_ACTIVE = 2,
};

struct relay_splice_slot {
    enum relay_splice_state state;
    bool dial_in_progress;
    bool a_live;
    bool b_live;
    bool b_closed;
    bool closing;
    enum mesh_stream_refusal close_reason;
    int64_t drain_deadline_ms;
    uint32_t gen;
    uint8_t a_pub[32];
    uint8_t b_pub[32];
    struct mesh_receive_ring a_to_b, b_to_a;
    struct mesh_receive_ring a_drain, b_drain;
    struct mesh_receive_credit credit_a, credit_b;
    int64_t credit_a_due_ms, credit_b_due_ms;
};

struct relay_dial_job {
    size_t idx;
    uint32_t gen;
    uint8_t a_pub[32];
    uint8_t b_pub[32];
};

struct relay_tick_plan {
    uint8_t chunk[MESH_RELAY_DATA_MAX];
    size_t send_n;
    bool should_close;
    bool graceful;
    enum mesh_stream_refusal close_reason;
};

static zcl_mutex_t g_relay_lock;
static zcl_once_t g_relay_once = ZCL_ONCE_INIT;
static struct boot_svc_ctx *g_relay_svc;
static bool g_relay_registered;
static struct relay_splice_slot g_splices[MESH_RELAY_MAX_SESSIONS];
static struct mesh_relay_stats g_stats;
static uint32_t g_next_gen = 1u;
static bool g_need_tick;

#ifdef ZCL_TESTING
static bool g_test_local_pub_set;
static uint8_t g_test_local_pub[32];
static mesh_relay_test_forward_fn g_test_forward;
static void *g_test_forward_ctx;

void mesh_relay_test_forward_hook(mesh_relay_test_forward_fn fn, void *ctx)
{
    g_test_forward = fn;
    g_test_forward_ctx = ctx;
}
#endif

static void relay_lock_init(void) { zcl_mutex_init(&g_relay_lock); }

void relay_lock(void)
{
    (void)zcl_once_call(&g_relay_once, relay_lock_init);
    zcl_mutex_lock(&g_relay_lock);
}

void relay_unlock(void) { zcl_mutex_unlock(&g_relay_lock); }

void relay_mark_need_tick_locked(void)
{
    if (!g_need_tick) {
        g_need_tick = true;
        mesh_tcp_poll_signal_relay_tick();
    }
}

void relay_record_refused_locked(void) { g_stats.sessions_refused++; }

static void relay_record_refused(void)
{
    relay_lock();
    g_stats.sessions_refused++;
    relay_unlock();
}

void *relay_make_tag(enum relay_role role, size_t idx, uint32_t gen)
{
    uint32_t tag = ((gen & 0xfffffu) << 12) | (((uint32_t)idx & 0xffu) << 4) |
                   ((uint32_t)role & 0xfu);
    return (void *)(uintptr_t)tag;
}

enum relay_role relay_parse_tag(void *ptr, size_t *idx_out, uint32_t *gen_out)
{
    uint32_t tag = (uint32_t)(uintptr_t)ptr;
    if (idx_out)
        *idx_out = (size_t)((tag >> 4) & 0xffu);
    if (gen_out)
        *gen_out = (tag >> 12) & 0xfffffu;
    return (enum relay_role)(tag & 0xfu);
}

static uint32_t relay_alloc_gen_locked(void)
{
    uint32_t g = g_next_gen++ & 0xfffffu;
    if (g == 0) {
        g = 1u;
        g_next_gen = 2u;
    }
    return g;
}

bool relay_local_pubkey(uint8_t out[32])
{
#ifdef ZCL_TESTING
    relay_lock();
    bool has_override = g_test_local_pub_set;
    if (has_override)
        memcpy(out, g_test_local_pub, 32);
    relay_unlock();
    if (has_override)
        return true;
#endif
    relay_lock();
    struct boot_svc_ctx *svc = g_relay_svc;
    relay_unlock();
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return false;
    memcpy(out, svc->msg_processor->net_mgr->identity_pub, 32);
    return true;
}

bool relay_peer_has_tunnel_cap(const uint8_t peer_pub[32])
{
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open)
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    return db_mesh_pairing_noise_allows(ndb, peer_pub, now,
                                        MESH_PAIRING_CAP_TUNNEL);
}

bool relay_peer_is_paired(const uint8_t peer_pub[32])
{
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open)
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    return db_mesh_pairing_noise_allows(ndb, peer_pub, now,
                                        MESH_PAIRING_CAP_STATUS_READ);
}

bool relay_pick_relay_peer(const uint8_t target_pub[32], uint8_t relay_out[32])
{
    if (!target_pub || !relay_out)
        return false;
    memset(relay_out, 0, 32);
    /* Under -onlynet=onion, never bridge an unreachable peer via a 3rd-party
     * relay hop automatically. */
    if (netbase_onlynet_onion())
        return false;
    relay_lock();
    struct boot_svc_ctx *svc = g_relay_svc;
    relay_unlock();
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return false;
    uint8_t local_pub[32];
    if (!relay_local_pubkey(local_pub))
        return false;
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open)
        return false;
    struct db_mesh_pairing rows[MESH_OVERLAY_TABLE_MAX];
    int count = db_mesh_pairing_list(ndb, rows, MESH_OVERLAY_TABLE_MAX);
    int64_t now = (int64_t)platform_time_wall_time_t();
    for (int i = 0; i < count; i++) {
        /* Asymmetric pair join stores STATUS_READ locally for the inviter;
         * the relay enforces MESH_PAIRING_CAP_TUNNEL inbound on "rel". */
        if (!mesh_pairing_allows(&rows[i], MESH_PAIRING_CAP_STATUS_READ, now))
            continue;
        if (memcmp(rows[i].peer_noise_pubkey, target_pub, 32) == 0 ||
            memcmp(rows[i].peer_noise_pubkey, local_pub, 32) == 0)
            continue;
        struct noise_transport_snapshot snap;
        bool direct = false;
        if (!boot_mesh_select_preferred_session(
                svc->msg_processor->net_mgr, rows[i].peer_noise_pubkey,
                &snap, &direct))
            continue;
        memcpy(relay_out, rows[i].peer_noise_pubkey, 32);
        return true;
    }
    return false;
}

bool mesh_relay_has_relay_peer(const uint8_t target_pubkey[32])
{
    uint8_t relay_pub[32];
    return relay_pick_relay_peer(target_pubkey, relay_pub);
}

static void relay_splice_clear_locked(struct relay_splice_slot *s)
{
    mesh_receive_ring_clear(&s->a_to_b);
    mesh_receive_ring_clear(&s->b_to_a);
    mesh_receive_ring_clear(&s->a_drain);
    mesh_receive_ring_clear(&s->b_drain);
    memset(s, 0, sizeof(*s));
}

static void relay_splice_try_reclaim_locked(struct relay_splice_slot *s)
{
    if (s->state == SPLICE_FREE || s->dial_in_progress || s->a_live || s->b_live)
        return;
    relay_splice_clear_locked(s);
    if (g_stats.active_sessions > 0)
        g_stats.active_sessions--;
}

static struct relay_splice_slot *relay_find_splice_locked(size_t idx,
                                                          uint32_t gen)
{
    if (idx >= MESH_RELAY_MAX_SESSIONS)
        return NULL;
    struct relay_splice_slot *s = &g_splices[idx];
    if (s->state == SPLICE_FREE || s->gen != gen)
        return NULL;
    return s;
}

static size_t relay_find_free_splice_locked(void)
{
    for (size_t i = 0; i < MESH_RELAY_MAX_SESSIONS; i++) {
        if (g_splices[i].state == SPLICE_FREE)
            return i;
    }
    return MESH_RELAY_MAX_SESSIONS;
}

enum mesh_stream_refusal relay_open_stream(
    const uint8_t peer_static[32], const uint8_t open_wire[MESH_RELAY_OPEN_LEN],
    void *service_state, uint64_t *stream_id_out)
{
    relay_lock();
    struct boot_svc_ctx *svc = g_relay_svc;
    relay_unlock();
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    struct noise_transport_snapshot snap;
    bool direct = false;
    if (!boot_mesh_select_preferred_session(svc->msg_processor->net_mgr,
                                            peer_static, &snap, &direct))
        return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;
    enum mesh_stream_refusal r = mesh_stream_open_bound(
        MESH_RELAY_SERVICE_NAME, peer_static, &snap, MESH_RELAY_WINDOW,
        open_wire, MESH_RELAY_OPEN_LEN, service_state, stream_id_out);
    if (direct && !netbase_onlynet_onion() &&
        (r == MESH_STREAM_REFUSED_PEER_NOT_CONNECTED ||
         r == MESH_STREAM_REFUSED_UNAVAILABLE) &&
        boot_mesh_select_tor_session(svc->msg_processor->net_mgr, peer_static,
                                     &snap)) {
        r = mesh_stream_open_bound(MESH_RELAY_SERVICE_NAME, peer_static, &snap,
                                   MESH_RELAY_WINDOW, open_wire,
                                   MESH_RELAY_OPEN_LEN, service_state,
                                   stream_id_out);
    }
    return r;
}

static enum mesh_stream_refusal relay_validate_splice_open(
    const struct mesh_stream *st, const uint8_t *payload, size_t len,
    uint8_t target_pub[32])
{
    if (mesh_relay_decode_open(payload, len, target_pub) != MESH_RELAY_OK ||
        mesh_relay_check_pair(st->peer_static, target_pub) != MESH_RELAY_OK ||
        st->recv_credit > MESH_RELAY_BUF_CAP)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint8_t local_pub[32];
    if (!relay_local_pubkey(local_pub))
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    if (memcmp(local_pub, target_pub, sizeof(local_pub)) == 0)
        return MESH_STREAM_REFUSED_MALFORMED;
    /* Outbound target B must be actively paired with this relay (STATUS_READ
     * covers asymmetric pair-join rows); B enforces MESH_PAIRING_CAP_TUNNEL
     * inbound on both this relay and origin A. */
    if (!relay_peer_is_paired(target_pub))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    return MESH_STREAM_OK;
}

static enum mesh_stream_refusal relay_accept_splice(struct mesh_stream *st,
                                                    const uint8_t *payload,
                                                    size_t len)
{
    uint8_t target_pub[32];
    enum mesh_stream_refusal vr =
        relay_validate_splice_open(st, payload, len, target_pub);
    if (vr != MESH_STREAM_OK) {
        relay_record_refused();
        return vr;
    }
    relay_lock();
    size_t idx = relay_find_free_splice_locked();
    if (idx == MESH_RELAY_MAX_SESSIONS) {
        g_stats.sessions_refused++;
        relay_unlock();
        return MESH_STREAM_REFUSED_CAP;
    }
    struct relay_splice_slot *s = &g_splices[idx];
    memset(s, 0, sizeof(*s));
    /* Both directions start with OPEN credit. Back B before its OPEN can
     * be queued, and keep lease addresses stable in the claimed slot. */
    if (!mesh_receive_ring_reserve(&s->a_to_b, st->peer_static,
                                   MESH_BUFFER_TIER_PAIRED, st->recv_credit,
                                   st->recv_credit) ||
        !mesh_receive_ring_reserve(&s->b_to_a, target_pub,
                                   MESH_BUFFER_TIER_PAIRED, MESH_RELAY_WINDOW,
                                   MESH_RELAY_WINDOW)) {
        mesh_receive_ring_clear(&s->a_to_b);
        mesh_receive_ring_clear(&s->b_to_a);
        g_stats.sessions_refused++;
        relay_unlock();
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    s->state = SPLICE_DIALING_B;
    s->a_live = true;
    s->gen = relay_alloc_gen_locked();
    memcpy(s->a_pub, st->peer_static, 32);
    memcpy(s->b_pub, target_pub, 32);
    s->credit_a.target = st->recv_credit;
    s->credit_b.target = MESH_RELAY_WINDOW;
    g_stats.sessions_opened++;
    g_stats.active_sessions++;
    relay_mark_need_tick_locked();
    void *tag = relay_make_tag(RELAY_ROLE_SPLICE_A, idx, s->gen);
    relay_unlock();
    st->service_state = tag;
    return MESH_STREAM_OK;
}

static enum mesh_stream_refusal relay_on_open(struct mesh_stream *st,
                                              const uint8_t *payload,
                                              size_t len, uint8_t *reply,
                                              size_t reply_cap,
                                              size_t *reply_len, void *ctx)
{
    (void)reply;
    (void)reply_cap;
    (void)ctx;
    if (reply_len)
        *reply_len = 0;
    if (!st || !payload || len != MESH_RELAY_OPEN_LEN)
        return MESH_STREAM_REFUSED_MALFORMED;
    if (memcmp(payload, MESH_RELAY_DELIVER_MAGIC, MESH_RELAY_MAGIC_LEN) == 0)
        return relay_ep_accept_deliver(st, payload, len);
    return relay_accept_splice(st, payload, len);
}

static void relay_splice_on_data(struct mesh_stream *st, enum relay_role role,
                                 size_t idx, uint32_t gen,
                                 const uint8_t *payload, size_t len)
{
    bool overflow = false;
    relay_lock();
    struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
    if (s && !s->closing) {
        struct mesh_receive_ring *dst =
            role == RELAY_ROLE_SPLICE_A ? &s->a_to_b : &s->b_to_a;
        if (mesh_receive_ring_append(dst, payload, len)) {
            relay_mark_need_tick_locked();
        } else {
            overflow = true;
            s->closing = true;
            s->close_reason = MESH_STREAM_REFUSED_CREDIT_EXCEEDED;
        }
    }
    relay_unlock();
    if (overflow)
        mesh_stream_close(st, MESH_STREAM_REFUSED_CREDIT_EXCEEDED, NULL, 0);
}

/* The stream primitive revalidates negotiated hops. Legacy hops also
 * revalidate the authority they used at OPEN before relaying any bytes. */
static bool relay_pairing_current(struct mesh_stream *st, enum relay_role role,
                                  size_t idx, uint32_t gen)
{
    /* An unbound stream has no local relay leg or pairing to revalidate. */
    if (role == RELAY_ROLE_NONE || st->negotiated_features)
        return true;
    bool current;
    if (role == RELAY_ROLE_CLIENT)
        current = !relay_ep_uses_pairing(idx, gen) ||
                  relay_peer_is_paired(st->peer_static);
    else if (role == RELAY_ROLE_SPLICE_B)
        current = relay_peer_is_paired(st->peer_static);
    else
        current = relay_peer_has_tunnel_cap(st->peer_static);
    if (!current)
        mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
    return current;
}

static void relay_on_data(struct mesh_stream *st, const uint8_t *payload,
                          size_t len, void *ctx)
{
    (void)ctx;
    if (!st || len == 0)
        return;
    size_t idx = 0;
    uint32_t gen = 0;
    enum relay_role role = relay_parse_tag(st->service_state, &idx, &gen);
    if (!relay_pairing_current(st, role, idx, gen))
        return;
    if (role == RELAY_ROLE_SPLICE_A || role == RELAY_ROLE_SPLICE_B)
        relay_splice_on_data(st, role, idx, gen, payload, len);
    else if (role == RELAY_ROLE_DELIVERED || role == RELAY_ROLE_CLIENT)
        relay_ep_on_data(st, idx, gen, payload, len);
}

static bool relay_splice_is_graceful(enum mesh_stream_refusal reason)
{
    return reason == MESH_STREAM_CLOSED_BY_SERVICE || reason == MESH_STREAM_OK;
}

static size_t relay_bound_send_n(size_t avail, uint32_t credit)
{
    size_t n = avail < credit ? avail : credit;
    return n > MESH_RELAY_DATA_MAX ? MESH_RELAY_DATA_MAX : n;
}

static struct mesh_receive_ring *relay_splice_ring(struct relay_splice_slot *s,
                                                   bool from_a)
{
    struct mesh_receive_ring *ring = from_a ? &s->a_to_b : &s->b_to_a;
    return ring->data ? ring : (from_a ? &s->a_drain : &s->b_drain);
}

static void relay_splice_tick_prepare_locked(struct relay_splice_slot *s,
                                             enum relay_role role,
                                             uint32_t send_credit,
                                             struct relay_tick_plan *plan)
{
    struct mesh_receive_ring *src =
        relay_splice_ring(s, role == RELAY_ROLE_SPLICE_B);
    size_t src_len = src->length;
    plan->graceful = !s->closing || relay_splice_is_graceful(s->close_reason);
    if (plan->graceful && src_len && s->drain_deadline_ms &&
        platform_time_monotonic_ms() >= s->drain_deadline_ms) {
        /* Closing the surviving leg after unlock reclaims the drain lease. */
        plan->should_close = true;
        plan->close_reason = MESH_STREAM_REFUSED_UNAVAILABLE;
        return;
    }
    if (plan->graceful && src_len > 0 && send_credit > 0) {
        plan->send_n = relay_bound_send_n(mesh_receive_ring_span(src), send_credit);
        memcpy(plan->chunk, src->data + src->offset, plan->send_n);
    }
    if (s->closing && (!plan->graceful || src_len == plan->send_n)) {
        plan->should_close = true;
        plan->close_reason = s->close_reason;
    }
}

static void relay_splice_tick_commit_locked(struct relay_splice_slot *s,
                                            enum relay_role role, size_t sent)
{
    struct mesh_receive_ring *src =
        relay_splice_ring(s, role == RELAY_ROLE_SPLICE_B);
    mesh_receive_ring_consume(src, (uint32_t)sent);
    struct mesh_receive_credit *credit = role == RELAY_ROLE_SPLICE_A
        ? &s->credit_b : &s->credit_a;
    int64_t *due_ms = role == RELAY_ROLE_SPLICE_A
        ? &s->credit_b_due_ms : &s->credit_a_due_ms;
    if (!credit->pending)
        *due_ms = platform_time_monotonic_ms() + MESH_RECEIVE_CREDIT_DELAY_MS;
    mesh_receive_credit_consume(credit, (uint32_t)sent);
    g_stats.bytes_relayed += sent;
    relay_mark_need_tick_locked();
}

static void relay_splice_flush_credit(struct mesh_stream *st, enum relay_role role,
                                      size_t idx, uint32_t gen)
{
    relay_lock();
    struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
    if (!s || s->closing) {
        relay_unlock();
        return;
    }
    bool from_a = role == RELAY_ROLE_SPLICE_A;
    struct mesh_receive_ring *ring = from_a ? &s->a_to_b : &s->b_to_a;
    struct mesh_receive_credit *credit = from_a ? &s->credit_a : &s->credit_b;
    struct mesh_receive_credit turn = *credit;
    if (mesh_receive_credit_wants_growth(&turn, st, ring->capacity))
        (void)mesh_receive_ring_grow(ring, st->peer_static);
    uint32_t capacity = ring->capacity;
    int64_t due = from_a ? s->credit_a_due_ms : s->credit_b_due_ms;
    relay_unlock();

    /* The periodic pump retries short remainders and failed WINDOW enqueue.
     * The stream lock serializes mutations of this leg's credit. */
    (void)mesh_receive_credit_flush(&turn, st, capacity,
                                    platform_time_monotonic_ms() >= due,
                                    mesh_stream_grant_retryable);
    relay_lock();
    *credit = turn;
    relay_unlock();
}

#define RELAY_TICK_BURST_MAX 4u

static bool relay_splice_tick_one(struct mesh_stream *st, enum relay_role role,
                                  size_t idx, uint32_t gen, bool *closed_out)
{
    struct relay_tick_plan plan = {.close_reason = MESH_STREAM_CLOSED_BY_SERVICE};
    relay_lock();
    struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
    if (s)
        relay_splice_tick_prepare_locked(s, role, st->send_credit, &plan);
    relay_unlock();
    bool sent_ok = false;
    if (plan.send_n > 0) {
#ifdef ZCL_TESTING
        if (g_test_forward)
            g_test_forward(role == RELAY_ROLE_SPLICE_B, plan.chunk, plan.send_n,
                           g_test_forward_ctx);
#endif
        if (mesh_stream_send(st, plan.chunk, plan.send_n)) {
            sent_ok = true;
            relay_lock();
            s = relay_find_splice_locked(idx, gen);
            if (s)
                relay_splice_tick_commit_locked(s, role, plan.send_n);
            relay_unlock();
        } else if (plan.graceful) {
            plan.should_close = false;
        }
    }
    if (plan.should_close) {
        mesh_stream_close(st, plan.close_reason, NULL, 0);
        *closed_out = true;
        return false;
    }
    return sent_ok;
}

static void relay_splice_tick(struct mesh_stream *st, enum relay_role role,
                              size_t idx, uint32_t gen)
{
    relay_splice_flush_credit(st, role, idx, gen);
    bool closed = false;
    for (unsigned burst = 0; burst < RELAY_TICK_BURST_MAX; burst++)
        if (!relay_splice_tick_one(st, role, idx, gen, &closed))
            break;
    if (closed || !st->used || st->ended)
        return;
    size_t rem_src = 0;
    relay_lock();
    struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
    if (s && (!s->closing || relay_splice_is_graceful(s->close_reason)))
        rem_src = relay_splice_ring(s, role == RELAY_ROLE_SPLICE_B)->length;
    if (rem_src > 0 && st->send_credit > 0)
        relay_mark_need_tick_locked();
    relay_unlock();
    mesh_stream_arm_credit_wake(st, (rem_src > 0 && st->send_credit == 0) ? 1u : 0u);
}

static void relay_on_tick(struct mesh_stream *st, int64_t now_unix, void *ctx)
{
    (void)now_unix;
    (void)ctx;
    if (!st || st->ended)
        return;
    size_t idx = 0;
    uint32_t gen = 0;
    enum relay_role role = relay_parse_tag(st->service_state, &idx, &gen);
    if (!relay_pairing_current(st, role, idx, gen))
        return;
    if (role == RELAY_ROLE_SPLICE_A || role == RELAY_ROLE_SPLICE_B)
        relay_splice_tick(st, role, idx, gen);
    else if (role == RELAY_ROLE_DELIVERED || role == RELAY_ROLE_CLIENT)
        relay_ep_tick(st, idx, gen);
}

static void relay_splice_mark_leg_closed_locked(struct relay_splice_slot *s,
                                                enum relay_role role)
{
    struct mesh_receive_ring *ring = role == RELAY_ROLE_SPLICE_A
        ? &s->a_to_b : &s->b_to_a;
    struct mesh_receive_ring *drain = role == RELAY_ROLE_SPLICE_A
        ? &s->a_drain : &s->b_drain;
    /* A clean close may leave bytes to forward. Retire the stream lease
     * immediately while the drain retains the very same allocation. */
    if (ring->data && ring->length &&
        relay_splice_is_graceful(s->close_reason)) {
        if (mesh_receive_ring_move(ring, drain)) {
            s->drain_deadline_ms = platform_time_monotonic_ms() + RELAY_SPLICE_DRAIN_MS;
        } else {
            s->close_reason = MESH_STREAM_REFUSED_UNAVAILABLE;
            mesh_receive_ring_clear(ring);
        }
    } else {
        mesh_receive_ring_clear(ring);
    }
    if (role == RELAY_ROLE_SPLICE_A) {
        s->a_live = false;
    } else {
        s->b_live = false;
        s->b_closed = true;
    }
}

static void relay_on_close(struct mesh_stream *st,
                           enum mesh_stream_refusal reason,
                           const uint8_t *payload, size_t len, void *ctx)
{
    (void)payload;
    (void)len;
    (void)ctx;
    if (!st)
        return;
    size_t idx = 0;
    uint32_t gen = 0;
    enum relay_role role = relay_parse_tag(st->service_state, &idx, &gen);
    if (role == RELAY_ROLE_SPLICE_A || role == RELAY_ROLE_SPLICE_B) {
        relay_lock();
        struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
        if (s) {
            if (!s->closing || !relay_splice_is_graceful(reason)) {
                s->closing = true;
                s->close_reason = reason;
            }
            relay_splice_mark_leg_closed_locked(s, role);
            relay_mark_need_tick_locked();
            relay_splice_try_reclaim_locked(s);
        }
        relay_unlock();
        mesh_stream_release(st);
        return;
    }
    if (role == RELAY_ROLE_DELIVERED || role == RELAY_ROLE_CLIENT)
        relay_ep_on_close(st, idx, gen, reason);
}

static void relay_on_release(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    if (!st)
        return;
    size_t idx = 0;
    uint32_t gen = 0;
    enum relay_role role = relay_parse_tag(st->service_state, &idx, &gen);
    if (role == RELAY_ROLE_SPLICE_A || role == RELAY_ROLE_SPLICE_B) {
        relay_lock();
        struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
        if (s) {
            relay_splice_mark_leg_closed_locked(s, role);
            relay_splice_try_reclaim_locked(s);
        }
        relay_unlock();
    } else if (role == RELAY_ROLE_DELIVERED || role == RELAY_ROLE_CLIENT) {
        relay_ep_on_release(idx, gen);
    }
    st->service_state = NULL;
}

static size_t relay_collect_dial_jobs(struct relay_dial_job *jobs)
{
    size_t n_jobs = 0;
    relay_lock();
    for (size_t i = 0; i < MESH_RELAY_MAX_SESSIONS; i++) {
        struct relay_splice_slot *s = &g_splices[i];
        if (s->state == SPLICE_DIALING_B && !s->dial_in_progress && !s->closing &&
            s->a_live) {
            s->dial_in_progress = true;
            jobs[n_jobs].idx = i;
            jobs[n_jobs].gen = s->gen;
            memcpy(jobs[n_jobs].a_pub, s->a_pub, 32);
            memcpy(jobs[n_jobs].b_pub, s->b_pub, 32);
            n_jobs++;
        }
    }
    relay_unlock();
    return n_jobs;
}

static enum mesh_stream_refusal relay_run_dial_job(
    const struct relay_dial_job *job)
{
    /* Match relay_validate_splice_open: outbound target B needs an active
     * pairing (STATUS_READ covers asymmetric pair-join rows); B enforces
     * MESH_PAIRING_CAP_TUNNEL inbound on both this relay and origin A. */
    if (!relay_peer_is_paired(job->b_pub))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    uint8_t wire[MESH_RELAY_OPEN_LEN];
    if (mesh_relay_encode_deliver(job->a_pub, wire) != MESH_RELAY_OK)
        return MESH_STREAM_REFUSED_MALFORMED;
    void *tag_b = relay_make_tag(RELAY_ROLE_SPLICE_B, job->idx, job->gen);
    uint64_t b_sid = 0;
    return relay_open_stream(job->b_pub, wire, tag_b, &b_sid);
}

static void relay_finish_dial_job(const struct relay_dial_job *job,
                                  enum mesh_stream_refusal rc)
{
    relay_lock();
    struct relay_splice_slot *s = relay_find_splice_locked(job->idx, job->gen);
    if (s) {
        s->dial_in_progress = false;
        if (rc == MESH_STREAM_OK) {
            s->state = SPLICE_ACTIVE;
            s->b_live = !s->b_closed;
            g_stats.sessions_spliced++;
            if ((!s->a_live || s->b_closed) && !s->closing) {
                s->closing = true;
                s->close_reason = MESH_STREAM_CLOSED_BY_SERVICE;
            }
        } else {
            s->closing = true;
            s->close_reason = rc;
            g_stats.sessions_refused++;
            LOG_WARN(RELAY_TAG, "relay dial target refused: %s",
                     mesh_stream_refusal_string(rc));
        }
        relay_mark_need_tick_locked();
        relay_splice_try_reclaim_locked(s);
    }
    relay_unlock();
}

void mesh_relay_step(void)
{
    struct relay_dial_job jobs[MESH_RELAY_MAX_SESSIONS];
    size_t n_jobs = relay_collect_dial_jobs(jobs);
    for (size_t j = 0; j < n_jobs; j++)
        relay_finish_dial_job(&jobs[j], relay_run_dial_job(&jobs[j]));
    (void)mesh_relay_dispatch_tick();
}

bool mesh_relay_dispatch_tick(void)
{
    relay_lock();
    bool kick = g_need_tick;
    g_need_tick = false;
    relay_unlock();
    if (kick)
        mesh_stream_request_tick();
    return kick;
}

void mesh_relay_get_stats(struct mesh_relay_stats *out)
{
    if (!out)
        return;
    relay_lock();
    *out = g_stats;
    relay_unlock();
}

void mesh_relay_wire(struct boot_svc_ctx *svc)
{
    relay_lock();
    g_relay_svc = svc;
    bool already = g_relay_registered;
    relay_unlock();
    if (already)
        return;
    if (!mesh_receive_budget_start(NULL)) {
        LOG_ERROR(RELAY_TAG, "receive buffer budget could not be started");
        return;
    }
    const struct mesh_stream_service desc = {
        .name = MESH_RELAY_SERVICE_NAME,
        .required_pairing_capability = MESH_PAIRING_CAP_TUNNEL,
        .owner_key_pairing_capability = MESH_PAIRING_CAP_TUNNEL,
        .outbound_pairing_capability = MESH_PAIRING_CAP_STATUS_READ,
        .on_open = relay_on_open,
        .on_data = relay_on_data,
        .on_close = relay_on_close,
        .on_tick = relay_on_tick,
        .on_release = relay_on_release,
        .allow_extended_window = true,
        .ctx = NULL,
    };
    if (mesh_stream_service_register(&desc)) {
        relay_lock();
        g_relay_registered = true;
        relay_unlock();
    } else {
        mesh_receive_budget_stop();
        LOG_ERROR(RELAY_TAG, "failed to register mesh_stream service '%s'",
                  MESH_RELAY_SERVICE_NAME);
    }
}

void mesh_relay_shutdown(void)
{
    relay_lock();
    bool was_reg = g_relay_registered;
    g_relay_registered = false;
    relay_unlock();
    /* Unregister first so no new OPEN arrives and live streams emit on_close
     * before we clear service hooks and reclaim residual slots. */
    if (was_reg)
        mesh_stream_service_unregister(MESH_RELAY_SERVICE_NAME);

    relay_lock();
    g_relay_svc = NULL;
    g_need_tick = false;
    for (size_t i = 0; i < MESH_RELAY_MAX_SESSIONS; i++)
        relay_splice_clear_locked(&g_splices[i]);
    relay_ep_reset_locked();
    g_stats.active_sessions = 0;
    relay_unlock();
    if (was_reg)
        mesh_receive_budget_stop();
}

#ifdef ZCL_TESTING
void mesh_relay_test_bind(struct boot_svc_ctx *svc)
{
    if (svc)
        mesh_relay_wire(svc);
    else
        mesh_relay_shutdown();
}

void mesh_relay_test_reset(void)
{
    relay_lock();
    for (size_t i = 0; i < MESH_RELAY_MAX_SESSIONS; i++)
        relay_splice_clear_locked(&g_splices[i]);
    relay_ep_reset_locked();
    memset(&g_stats, 0, sizeof(g_stats));
    g_need_tick = false;
    g_test_local_pub_set = false;
    memset(g_test_local_pub, 0, sizeof(g_test_local_pub));
    relay_unlock();
}

void mesh_relay_test_set_local_pubkey(const uint8_t pubkey[32])
{
    relay_lock();
    if (pubkey) {
        memcpy(g_test_local_pub, pubkey, 32);
        g_test_local_pub_set = true;
    } else {
        g_test_local_pub_set = false;
        memset(g_test_local_pub, 0, sizeof(g_test_local_pub));
    }
    relay_unlock();
}

void mesh_relay_test_clear_local_pubkey(void) { mesh_relay_test_set_local_pubkey(NULL); }
#endif
