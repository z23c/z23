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
    struct relay_grants grants;
    struct mesh_stream *leg_a, *leg_b;
    struct mesh_receive_ring a_to_b, b_to_a;
    struct mesh_receive_ring a_drain, b_drain;
    struct mesh_receive_credit credit_a, credit_b;
    int64_t credit_a_due_ms, credit_b_due_ms;
};

struct relay_dial_job {
    size_t idx;
    uint32_t gen;
    struct relay_grants grants;
};

struct relay_tick_plan {
    uint8_t *chunk;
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
static uint32_t g_splice_gen[MESH_RELAY_MAX_SESSIONS];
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
    uintptr_t tag = ((uintptr_t)gen << 8) | (idx << 4) | (uintptr_t)role;
    return (void *)tag;
}

enum relay_role relay_parse_tag(void *ptr, size_t *idx_out, uint32_t *gen_out)
{
    uintptr_t tag = (uintptr_t)ptr;
    if (idx_out)
        *idx_out = (size_t)((tag >> 4) & 0xfu);
    if (gen_out)
        *gen_out = (uint32_t)(tag >> 8);
    return (enum relay_role)(tag & 0xfu);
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

static const struct mesh_stream_service relay_service;

/* Keep the OPEN grant even after a clean FIN. The stream cache checks the
 * original id, generation, capability, clock and both SQLite write paths. */
bool relay_pin_grant(struct stream_data_authority *grant,
                     const uint8_t peer[32], bool outbound)
{
    struct mesh_stream hop = {.local_initiator = outbound};
    memcpy(hop.peer_static, peer, sizeof(hop.peer_static));
    struct db_mesh_pairing row;
    if (!mesh_stream_feature_pairing(&hop, &relay_service,
                                     (int64_t)platform_time_wall_time_t(), &row))
        return false;
    mesh_stream_record_feature(&hop, &row, false);
    mesh_stream_build_data_authority(&hop, &relay_service, grant);
    grant->ended = NULL; /* Only used for pairing checks, never for I/O. */
    return true;
}

/* Plain relay authorization may see several live rows for one Noise key.
 * Pin an eligible row in the model's stable order. The DELIVER hop keeps
 * its unique-TUNNEL requirement. Extended windows use the stream lookup. */
static bool relay_select_tunnel(struct node_db *ndb, const uint8_t peer[32],
                                struct stream_data_authority *hop, bool require_unique)
{
    struct db_mesh_pairing rows[MESH_OVERLAY_TABLE_MAX + 1];
    int count = db_mesh_pairing_list_after_checked(ndb, rows, MESH_OVERLAY_TABLE_MAX + 1, 0);
    if (count < 0 || count > MESH_OVERLAY_TABLE_MAX)
        return false;
    int64_t now = (int64_t)platform_time_wall_time_t();
    const struct db_mesh_pairing *tunnel = NULL;
    int live = 0;
    for (int i = 0; i < count; i++) {
        const struct db_mesh_pairing *row = &rows[i];
        if (memcmp(peer, row->peer_noise_pubkey, 32) || row->revoked_at || row->expires_at <= now)
            continue;
        live++;
        if (!mesh_pairing_allows(row, MESH_PAIRING_CAP_TUNNEL, now))
            continue;
        if (tunnel && require_unique)
            return false;
        if (!tunnel)
            tunnel = row;
    }
    if (live < 2 || !tunnel)
        return false;
    /* No stream feature service for this pin. Recheck by exact row id. */
    *hop = (struct stream_data_authority){.db = ndb->db,
        .feature_pairing_generation = tunnel->revocation_generation};
    memcpy(hop->peer_static, peer, 32);
    memcpy(hop->feature_pairing_id, tunnel->pairing_id, sizeof(hop->feature_pairing_id));
    return true;
}

/* The primary lookup sees committed state only outside a transaction.
 * Fail closed on a pinned snapshot, including an active read cursor. */
static bool relay_plain_tunnel(struct stream_data_authority *hop, const uint8_t *peer,
                               bool require_unique)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open || !ndb->db)
        return false;
    sqlite3_mutex *lock = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(lock);
    uint64_t epoch = mesh_pairing_mutation_epoch();
    bool ok = epoch && sqlite3_get_autocommit(ndb->db) &&
              sqlite3_txn_state(ndb->db, "main") == SQLITE_TXN_NONE;
    if (ok && peer) {
        ok = relay_select_tunnel(ndb, peer, hop, require_unique);
    } else if (ok) {
        struct db_mesh_pairing row;
        ok = ndb->db == hop->db && db_mesh_pairing_find(ndb, hop->feature_pairing_id, &row) &&
             row.revocation_generation == hop->feature_pairing_generation &&
             memcmp(row.peer_noise_pubkey, hop->peer_static, 32) == 0 &&
             mesh_pairing_allows(&row, MESH_PAIRING_CAP_TUNNEL, (int64_t)platform_time_wall_time_t());
    }
    ok = ok && epoch == mesh_pairing_mutation_epoch();
    sqlite3_mutex_leave(lock);
    return ok;
}

bool relay_pin_plain_tunnel(struct stream_data_authority *grant,
                            const uint8_t peer[32], bool require_unique)
{
    return relay_plain_tunnel(grant, peer, require_unique);
}

bool relay_grant_current(struct stream_data_authority *grant)
{
    return grant->service ? mesh_stream_data_pairing_current(grant)
                          : relay_plain_tunnel(grant, NULL, false);
}

static bool relay_grants_current(struct relay_grants *grants)
{
    uint64_t epoch = mesh_pairing_mutation_epoch();
    return epoch && grants && relay_grant_current(&grants->hop) &&
           (!grants->other.db || relay_grant_current(&grants->other)) &&
           epoch == mesh_pairing_mutation_epoch();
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
        if (g_splices[i].state == SPLICE_FREE && g_splice_gen[i] < RELAY_GEN_MAX)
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
    struct relay_grants *grants)
{
    uint8_t target_pub[32];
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
    if (!relay_pin_grant(&grants->hop, st->peer_static, false) &&
        (st->negotiated_features ||
         !relay_pin_plain_tunnel(&grants->hop, st->peer_static, false)))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    if (!relay_pin_grant(&grants->other, target_pub, true))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    return MESH_STREAM_OK;
}

static enum mesh_stream_refusal relay_accept_splice(struct mesh_stream *st,
                                                    const uint8_t *payload,
                                                    size_t len)
{
    struct relay_grants grants;
    enum mesh_stream_refusal vr =
        relay_validate_splice_open(st, payload, len, &grants);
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
        !mesh_receive_ring_reserve(&s->b_to_a, grants.other.peer_static,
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
    s->gen = ++g_splice_gen[idx];
    s->grants = grants;
    s->leg_a = st;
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
            const struct mesh_stream *out =
                role == RELAY_ROLE_SPLICE_A ? s->leg_b : s->leg_a;
            /* A stalled destination already has a one-shot WINDOW wake. */
            if (!out || !out->credit_wake_min)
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

/* on_local_open runs under the stream lock before B is visible to DATA.
 * Both pointers are retired by close/release under that same lock. */
static void relay_on_local_open(struct mesh_stream *st)
{
    size_t idx;
    uint32_t gen;
    if (relay_parse_tag(st->service_state, &idx, &gen) != RELAY_ROLE_SPLICE_B)
        return;
    relay_lock();
    struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
    if (s)
        s->leg_b = st;
    bool cancel = !s || s->closing;
    relay_unlock();
    if (cancel)
        mesh_stream_close(st, MESH_STREAM_REFUSED_UNAVAILABLE, NULL, 0);
}

static bool relay_splice_current(size_t idx, uint32_t gen)
{
    /* The stream lane pins a live slot. While the worker can still copy
     * grants for its dial job, refresh a private snapshot instead. */
    struct relay_grants snapshot;
    relay_lock();
    struct relay_splice_slot *s = relay_find_splice_locked(idx, gen);
    struct relay_grants *grants = s ? &s->grants : NULL;
    if (s && s->state == SPLICE_DIALING_B) {
        snapshot = s->grants;
        grants = &snapshot;
    }
    relay_unlock();
    return relay_grants_current(grants);
}

static bool relay_pairing_current(struct mesh_stream *st, enum relay_role role,
                                  size_t idx, uint32_t gen)
{
    if (role == RELAY_ROLE_NONE)
        return true;
    bool current = role == RELAY_ROLE_SPLICE_A || role == RELAY_ROLE_SPLICE_B
        ? relay_splice_current(idx, gen) : relay_ep_pairing_current(idx, gen);
    if (!current)
        mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
    return current;
}

/* g_stream_lock -> g_relay_lock (snapshot only), then release relay
 * before DB access. DATA takes g_stream_lock -> peer cs_send -> db_mutex.
 * Sending in a pairing callback would invert cs_send and db_mutex. The
 * sender checks only its own negotiated grant, with no second-grant hook.
 * Reject in-process mutations spanning our checks (zero means a writer is
 * active; the mutation epoch is process-local). Cross-process DB writes
 * and withdrawals after this fence, including during queue wait, can race. */
bool relay_forward_current(struct mesh_stream *st, enum relay_role role,
                           size_t idx, uint32_t gen)
{
    if (role == RELAY_ROLE_NONE)
        return true;
    uint64_t epoch = mesh_pairing_mutation_epoch();
    if (!relay_pairing_current(st, role, idx, gen))
        return false;
    if (epoch && epoch == mesh_pairing_mutation_epoch())
        return true;
    mesh_stream_close(st, MESH_STREAM_REFUSED_PEER_UNPAIRED, NULL, 0);
    return false;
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
    if (!relay_forward_current(st, role, idx, gen))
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
        /* mesh_stream_send is synchronous under the lane lock. Only
         * stream callbacks consume, grow, move or release a live ring. */
        plan->chunk = src->data + src->offset;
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
        if (!relay_forward_current(st, role, idx, gen)) {
            *closed_out = true;
            return false;
        }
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
    if (!relay_forward_current(st, role, idx, gen))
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
        s->leg_a = NULL;
        s->a_live = false;
    } else {
        s->leg_b = NULL;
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
        struct mesh_stream *other = NULL;
        if (s) {
            if (!s->closing || !relay_splice_is_graceful(reason)) {
                s->closing = true;
                s->close_reason = reason;
            }
            relay_splice_mark_leg_closed_locked(s, role);
            if (reason == MESH_STREAM_REFUSED_PEER_UNPAIRED)
                other = s->leg_a ? s->leg_a : s->leg_b;
            else
                relay_mark_need_tick_locked();
            relay_splice_try_reclaim_locked(s);
        }
        relay_unlock();
        st->service_state = NULL;
        mesh_stream_release(st);
        if (other)
            mesh_stream_close(other, reason, NULL, 0);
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
            s->closing = true;
            s->close_reason = MESH_STREAM_ENDED_SESSION_LOST;
            relay_mark_need_tick_locked();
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
            jobs[n_jobs].grants = s->grants;
            n_jobs++;
        }
    }
    relay_unlock();
    return n_jobs;
}

static enum mesh_stream_refusal relay_run_dial_job(
    struct relay_dial_job *job)
{
    /* Match relay_validate_splice_open: outbound target B needs an active
     * pairing (STATUS_READ covers asymmetric pair-join rows); B enforces
     * MESH_PAIRING_CAP_TUNNEL inbound on both this relay and origin A. */
    if (!relay_grants_current(&job->grants))
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    uint8_t wire[MESH_RELAY_OPEN_LEN];
    if (mesh_relay_encode_deliver(job->grants.hop.peer_static, wire) != MESH_RELAY_OK)
        return MESH_STREAM_REFUSED_MALFORMED;
    void *tag_b = relay_make_tag(RELAY_ROLE_SPLICE_B, job->idx, job->gen);
    uint64_t b_sid = 0;
    return relay_open_stream(job->grants.other.peer_static, wire, tag_b, &b_sid);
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

static const struct mesh_stream_service relay_service = {
    .name = MESH_RELAY_SERVICE_NAME,
    .required_pairing_capability = MESH_PAIRING_CAP_TUNNEL,
    .owner_key_pairing_capability = MESH_PAIRING_CAP_TUNNEL,
    .outbound_pairing_capability = MESH_PAIRING_CAP_STATUS_READ,
    .on_local_open = relay_on_local_open,
    .on_open = relay_on_open,
    .on_data = relay_on_data,
    .on_close = relay_on_close,
    .on_tick = relay_on_tick,
    .on_release = relay_on_release,
    .allow_extended_window = true,
    .ctx = NULL,
};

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
    if (mesh_stream_service_register(&relay_service)) {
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
