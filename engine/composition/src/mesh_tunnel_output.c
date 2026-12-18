/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Nonblocking TCP output and bounded draining after peer CLOSE. */

#include "mesh_tunnel_internal.h"
#include "mesh_stream_internal.h"
#include "mesh_tcp_poll.h"
#include "mesh_receive_ring.h"
#include "boot_mesh_status_internal.h"

#include "config/boot_internal.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

/* Bound socket and buffer retention after any clean peer FIN if the local
 * reader stops consuming, whether or not the stream is paired. */
#define TUNNEL_DRAIN_MS 5000
#define TUNNEL_NS_PER_SECOND UINT64_C(1000000000)
#define TUNNEL_RTT_MIN_NS UINT64_C(1000000)
#define TUNNEL_RTT_FALLBACK_NS UINT64_C(10000000)
#define TUNNEL_RTT_MAX_NS TUNNEL_NS_PER_SECOND
#define TUNNEL_RTT_EXPIRY_NS INT64_C(30000000000)
#define TUNNEL_RTT_CHECK_NS INT64_C(250000000)
#define TUNNEL_IDLE_NS INT64_C(2000000000)
#define TUNNEL_PAIRED_SEED (512u * 1024u)
#define TUNNEL_SEND_QUEUE_HIGH (8u * MESH_STREAM_FRAME_MAX)

static _Atomic unsigned g_sessions;
static struct mesh_tunnel_session *g_drains;
static struct mesh_buffer_budget g_receive_budget;
static size_t g_receive_users;
static bool g_tunnel_budget_user;
static zcl_mutex_t g_receive_lock;
static zcl_once_t g_receive_once = ZCL_ONCE_INIT;
static struct {
    uint8_t noise_static[32];
    size_t sessions;
} g_receive_peers[MESH_BUFFER_BUDGET_PEERS_MAX];

static_assert(MESH_STREAM_EXTENDED_WINDOW == MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX);

static void receive_lock_init(void) { zcl_mutex_init(&g_receive_lock); }
static void receive_lock(void)
{
    (void)zcl_once_call(&g_receive_once, receive_lock_init);
    zcl_mutex_lock(&g_receive_lock);
}
static void receive_reclaim_locked(void)
{
    struct mesh_buffer_budget_stats stats = {0};
    if (!g_receive_users && g_receive_budget.self &&
        zcl_result_is_ok(mesh_buffer_budget_stats(&g_receive_budget, &stats)) &&
        !stats.active_leases)
        mesh_buffer_budget_destroy(&g_receive_budget);
}
bool mesh_receive_budget_start(const struct mesh_buffer_budget_config *config)
{
    receive_lock();
    bool ok = g_receive_budget.self || zcl_result_is_ok(
        mesh_buffer_budget_init(&g_receive_budget, config));
    if (ok)
        g_receive_users++;
    zcl_mutex_unlock(&g_receive_lock);
    return ok;
}
void mesh_receive_budget_stop(void)
{
    receive_lock();
    if (g_receive_users)
        g_receive_users--;
    receive_reclaim_locked();
    zcl_mutex_unlock(&g_receive_lock);
}
bool mesh_receive_budget_stats(struct mesh_buffer_budget_stats *out)
{
    if (!out)
        return false;
    receive_lock();
    *out = (struct mesh_buffer_budget_stats){0};
    bool ok = !g_receive_budget.self || zcl_result_is_ok(
        mesh_buffer_budget_stats(&g_receive_budget, out));
    zcl_mutex_unlock(&g_receive_lock);
    return ok;
}
bool mesh_tunnel_budget_start_locked(const struct mesh_buffer_budget_config *config)
{
    if (!g_tunnel_budget_user)
        g_tunnel_budget_user = mesh_receive_budget_start(config);
    return g_tunnel_budget_user;
}
void mesh_tunnel_budget_stop_locked(void)
{
    if (g_tunnel_budget_user) {
        g_tunnel_budget_user = false;
        mesh_receive_budget_stop();
    }
}

/* Full authenticated keys own IDs until the last lease releases them. */
static uint64_t receive_peer_id(const uint8_t peer[32])
{
    uint64_t free_id = 0;
    for (size_t i = 0; i < MESH_BUFFER_BUDGET_PEERS_MAX; i++) {
        if (!g_receive_peers[i].sessions) {
            if (!free_id)
                free_id = i + 1u;
        } else if (memcmp(g_receive_peers[i].noise_static, peer, 32) == 0) {
            return i + 1u;
        }
    }
    return free_id;
}

static void receive_replace_buffer(uint8_t *ring, uint8_t *old,
    uint32_t capacity, uint32_t added, uint32_t *offset, uint32_t length)
{
    if (!old)
        return;
    uint32_t tail = capacity - *offset;
    uint32_t span = length < tail ? length : tail;
    uint32_t old_offset = *offset;
    if (length > tail)
        *offset += added;
    memcpy(ring + *offset, old + old_offset, span);
    memcpy(ring, old, length - span);
    /* Growth must also wipe the old allocation, which can hold plaintext. */
    memory_cleanse(old, capacity);
    free(old);
}

static bool receive_reserve(struct mesh_buffer_lease *lease, uint8_t **data,
    uint32_t *capacity, uint32_t *offset, uint32_t length,
    const uint8_t peer[32], enum mesh_buffer_tier tier,
    uint32_t minimum, uint32_t desired, const char *allocation_label)
{
    if (!peer || !minimum || desired > MESH_STREAM_EXTENDED_WINDOW - *capacity)
        return false;
    receive_lock();
    uint64_t id = receive_peer_id(peer);
    size_t granted = 0;
    bool fresh = !lease->active;
    bool ok = g_receive_users && id && zcl_result_is_ok(mesh_buffer_budget_reserve(
        &g_receive_budget, lease, id, MESH_BUFFER_CLASS_BULK, tier,
        minimum, desired, &granted));
    uint8_t *ring = ok ? zcl_malloc(*capacity + granted, allocation_label) : NULL;
    if (ok && !ring)
        (void)mesh_buffer_budget_release(&g_receive_budget, lease, granted);
    if (ring) {
        receive_replace_buffer(ring, *data, *capacity, (uint32_t)granted,
                               offset, length);
        *data = ring;
        *capacity += (uint32_t)granted;
        if (fresh) {
            memcpy(g_receive_peers[id - 1u].noise_static, peer, 32);
            g_receive_peers[id - 1u].sessions++;
        }
    }
    zcl_mutex_unlock(&g_receive_lock);
    return ring != NULL;
}
static bool receive_release_locked(struct mesh_buffer_lease *lease)
{
    if (!lease->active)
        return true;
    uint64_t id = lease->peer_id;
    if (!zcl_result_is_ok(mesh_buffer_budget_release_all(&g_receive_budget, lease)))
        return false;
    g_receive_peers[id - 1u].sessions--;
    receive_reclaim_locked();
    return true;
}
bool mesh_receive_ring_reserve(struct mesh_receive_ring *r, const uint8_t peer[32],
    enum mesh_buffer_tier tier, uint32_t minimum, uint32_t desired)
{
    return r && receive_reserve(&r->lease, &r->data, &r->capacity, &r->offset,
        r->length, peer, tier, minimum, desired, "mesh_receive_ring");
}
void mesh_receive_ring_clear(struct mesh_receive_ring *r)
{
    if (!r)
        return;
    receive_lock();
    bool ok = receive_release_locked(&r->lease);
    zcl_mutex_unlock(&g_receive_lock);
    if (!ok) {
        LOG_ERROR("net.mesh_tunnel", "receive lease could not be released");
        return;
    }
    if (r->data) {
        memory_cleanse(r->data, r->capacity);
        free(r->data);
    }
    memset(r, 0, sizeof(*r));
}
bool mesh_receive_ring_move(struct mesh_receive_ring *from, struct mesh_receive_ring *to)
{
    if (!from || !to || from == to || to->data || to->lease.active ||
        to->capacity || to->length || !from->lease.active)
        return false;
    receive_lock();
    bool ok = zcl_result_is_ok(mesh_buffer_budget_transfer(&g_receive_budget,
        &from->lease, &to->lease, from->lease.reserved_bytes));
    if (ok) {
        to->data = from->data;
        to->capacity = from->capacity;
        to->offset = from->offset;
        to->length = from->length;
        memset(from, 0, sizeof(*from));
    }
    zcl_mutex_unlock(&g_receive_lock);
    return ok;
}
uint32_t mesh_receive_ring_span(const struct mesh_receive_ring *r)
{
    uint32_t tail = r->capacity - r->offset;
    return r->length < tail ? r->length : tail;
}
bool mesh_receive_ring_append(struct mesh_receive_ring *r, const uint8_t *data, size_t n)
{
    if (!r || (!data && n) || n > r->capacity - r->length)
        return false;
    if (!n)
        return true;
    uint32_t tail = (r->offset + r->length) % r->capacity;
    size_t span = r->capacity - tail;
    if (span > n)
        span = n;
    memcpy(r->data + tail, data, span);
    memcpy(r->data, data + span, n - span);
    r->length += (uint32_t)n;
    return true;
}
void mesh_receive_ring_consume(struct mesh_receive_ring *r, uint32_t n)
{
    if (!r || n > r->length || !n)
        return;
    uint32_t span = mesh_receive_ring_span(r);
    if (span > n)
        span = n;
    memory_cleanse(r->data + r->offset, span);
    memory_cleanse(r->data, n - span);
    r->length -= n;
    r->offset = (r->offset + n) % r->capacity;
}
void mesh_receive_credit_consume(struct mesh_receive_credit *c, uint32_t n)
{
    c->pending += n;
    c->total_consumed += n;
}
bool mesh_receive_credit_wants_growth(struct mesh_receive_credit *c,
    const struct mesh_stream *st, uint32_t capacity)
{
    bool want = capacity == c->target && capacity < MESH_STREAM_EXTENDED_WINDOW &&
        (st->negotiated_features & MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M) &&
        c->total_consumed - c->growth_at >= c->target / 2u;
    if (want)
        c->growth_at = c->total_consumed;
    return want;
}
bool mesh_receive_ring_grow(struct mesh_receive_ring *r, const uint8_t peer[32])
{
    if (!r || !r->capacity || r->capacity >= MESH_STREAM_EXTENDED_WINDOW)
        return false;
    uint32_t desired = r->capacity;
    if (desired > MESH_STREAM_EXTENDED_WINDOW - r->capacity)
        desired = MESH_STREAM_EXTENDED_WINDOW - r->capacity;
    uint32_t minimum = desired < MESH_TUNNEL_WINDOW_BATCH_MIN
        ? desired : MESH_TUNNEL_WINDOW_BATCH_MIN;
    return mesh_receive_ring_reserve(r, peer, MESH_BUFFER_TIER_PAIRED, minimum, desired);
}
bool mesh_receive_credit_flush(struct mesh_receive_credit *c, struct mesh_stream *st,
    uint32_t capacity, bool flush_remainder,
    bool (*grant)(struct mesh_stream *, uint32_t))
{
    if (capacity < c->target || c->pending > c->target)
        return false;
    uint32_t growth = capacity - c->target;
    uint32_t threshold = c->target / 8u;
    if (threshold < MESH_TUNNEL_WINDOW_BATCH_MIN)
        threshold = MESH_TUNNEL_WINDOW_BATCH_MIN;
    if (!growth && !flush_remainder && c->pending < threshold &&
        st->recv_credit > c->target / 4u)
        return true;
    uint32_t credit = growth + c->pending;
    if (credit && !grant(st, credit))
        return false;
    c->target = capacity;
    c->pending = 0;
    return true;
}
static uint32_t tunnel_ring_span(const struct mesh_tunnel_session *s)
{
    uint32_t tail = s->receive_capacity - s->pending_off;
    return s->pending_len < tail ? s->pending_len : tail;
}
bool mesh_tunnel_reserve_initial(struct mesh_tunnel_session *s,
    const uint8_t peer[32], enum mesh_buffer_tier tier, uint32_t capacity)
{
    bool ok = receive_reserve(&s->receive_lease, &s->pending,
        &s->receive_capacity, &s->pending_off, s->pending_len, peer, tier,
        capacity, capacity, "mesh_tunnel_receive_ring");
    if (ok)
        s->target_bytes = capacity;
    return ok;
}
static uint32_t tunnel_window_cap(const struct mesh_stream *st,
                                  const struct mesh_tunnel_session *s)
{
    uint32_t cap = mesh_stream_window_limit(st);
    receive_lock();
    struct mesh_buffer_budget_stats stats = {0};
    bool ok = zcl_result_is_ok(mesh_buffer_budget_stats(&g_receive_budget, &stats));
    size_t peer_sessions = g_receive_peers[s->receive_lease.peer_id - 1u].sessions;
    zcl_mutex_unlock(&g_receive_lock);
    if (!ok || !stats.active_leases || !peer_sessions)
        return MESH_TUNNEL_WINDOW;
    size_t node_share = stats.bulk_limit_bytes / stats.active_leases;
    size_t peer_limit = s->receive_lease.tier == MESH_BUFFER_TIER_PAIRED ||
                        cap > MESH_STREAM_INITIAL_WINDOW
        ? MESH_BUFFER_BUDGET_PAIRED_PEER_MAX : MESH_BUFFER_BUDGET_UNPAIRED_PEER_MAX;
    size_t peer_share = peer_limit / peer_sessions;
    size_t share = node_share < peer_share ? node_share : peer_share;
    if (share < MESH_TUNNEL_WINDOW)
        return MESH_TUNNEL_WINDOW; /* already backed at admission */
    return share < cap ? (uint32_t)share : cap;
}

static void tunnel_grow_receive(const struct mesh_stream *st,
                                struct mesh_tunnel_session *s, uint32_t capacity)
{
    uint32_t increment = capacity - s->receive_capacity;
    uint32_t minimum = increment < MESH_TUNNEL_WINDOW_BATCH_MIN
        ? increment : MESH_TUNNEL_WINDOW_BATCH_MIN;
    enum mesh_buffer_tier tier = mesh_stream_window_limit(st) > MESH_STREAM_INITIAL_WINDOW
        ? MESH_BUFFER_TIER_PAIRED : s->receive_lease.tier;
    (void)receive_reserve(&s->receive_lease, &s->pending, &s->receive_capacity,
        &s->pending_off, s->pending_len, st->peer_static, tier,
        minimum, increment, "mesh_tunnel_receive_ring");
}

static void tunnel_shrink_receive(struct mesh_tunnel_session *s, uint32_t capacity)
{
    uint8_t *ring = zcl_malloc(capacity, "mesh_tunnel_receive_ring");
    if (!ring)
        return;
    uint32_t tail = s->receive_capacity - s->pending_off;
    uint32_t span = s->pending_len < tail ? s->pending_len : tail;
    memcpy(ring, s->pending + s->pending_off, span);
    memcpy(ring + span, s->pending, s->pending_len - span);
    memory_cleanse(s->pending, s->receive_capacity);
    free(s->pending);
    s->pending = ring;
    s->pending_off = 0;
    uint32_t released = s->receive_capacity - capacity;
    s->receive_capacity = capacity;
    receive_lock();
    bool ok = zcl_result_is_ok(mesh_buffer_budget_release(
        &g_receive_budget, &s->receive_lease, released));
    zcl_mutex_unlock(&g_receive_lock);
    if (!ok)
        LOG_ERROR("net.mesh_tunnel", "receive backing shrank but lease release failed");
}

/* The stream owns this allocation through service_state. Only the pinned
 * local reader uses the hint, including while the stream lock is dropped. */
struct tunnel_stream_state {
    struct mesh_tunnel_session session;
    struct mesh_peer_hint hint;
    bool idle_reclaim;
};

/* Detached sessions retain their reservation against the total tunnel limit. */
struct mesh_tunnel_session *mesh_tunnel_session_alloc(void)
{
    struct mesh_tunnel_session *s = NULL;
    if (atomic_fetch_add(&g_sessions, 1) < MESH_STREAM_TABLE_MAX)
        s = zcl_calloc(1, sizeof(struct tunnel_stream_state), "mesh_tunnel_session");
    if (!s)
        atomic_fetch_sub(&g_sessions, 1);
    return s;
}

void mesh_tunnel_session_free(struct mesh_tunnel_session *s)
{
    memory_cleanse(s->prefix, sizeof(s->prefix));
    if (s->pending) {
        struct mesh_buffer_lease *lease = s->drain_lease.active
            ? &s->drain_lease : &s->receive_lease;
        receive_lock();
        bool released = receive_release_locked(lease);
        zcl_mutex_unlock(&g_receive_lock);
        if (!released) {
            LOG_ERROR("net.mesh_tunnel", "receive lease could not be released");
            return;
        }
        memory_cleanse(s->pending, s->receive_capacity);
        free(s->pending);
    }
    free(s);
    atomic_fetch_sub(&g_sessions, 1);
}

/* All published tunnel sockets are nonblocking. A temporary failure is
 * retried on the next readiness notification. */
static int tunnel_write(platform_socket_t sock, const uint8_t *buf, size_t len)
{
    int n = platform_socket_send(sock, buf, len);
    if (n > 0)
        return n;
    return n < 0 && mesh_tcp_socket_retry_later() ? 0 : -1;
}

static void tunnel_note_write(struct mesh_tunnel_session *s, uint32_t n)
{
    s->bytes_from_peer += n;
    s->last_byte_unix = mesh_tunnel_now_unix();
}

static bool tunnel_send_queue_full(struct p2p_node *peer)
{
    if (p2p_node_bulk_send_congested(peer))
        return true;
    zcl_mutex_lock(&peer->cs_send);
    bool full = net_send_over_budget(peer) ||
                peer->send_size - peer->send_offset >= TUNNEL_SEND_QUEUE_HIGH;
    zcl_mutex_unlock(&peer->cs_send);
    return full;
}

struct tunnel_read_result {
    int bytes;
    bool full;
    bool eof;
};

static struct tunnel_read_result tunnel_pull(struct p2p_node *peer, platform_socket_t sock,
                                              uint8_t *buffer, size_t take)
{
    if (!peer)
        return (struct tunnel_read_result){.bytes = -1};
    if (tunnel_send_queue_full(peer))
        return (struct tunnel_read_result){.bytes = -1, .full = true};
    int n = platform_socket_receive(sock, buffer, take);
    return (struct tunnel_read_result){.bytes = n,
        .eof = n == 0 || (n < 0 && !mesh_tcp_socket_retry_later())};
}

static enum mesh_stream_send_state tunnel_read_local(
    struct mesh_stream *st, struct mesh_tunnel_session *s, struct net_manager *nm,
    uint32_t allowance)
{
    platform_socket_t sock = s->sock;
    struct tunnel_stream_state *state = (struct tunnel_stream_state *)s;
    struct mesh_peer_hint hint = state->hint;
    mesh_stream_io_unlock();
    struct noise_transport_snapshot snap;
    struct p2p_node *peer = mesh_stream_find_hinted(nm, st, &hint, &snap);
    static _Thread_local uint8_t read_buffer[MESH_TUNNEL_READ_CHUNK];
    size_t take = allowance < sizeof(read_buffer) ? allowance : sizeof(read_buffer);
    bool found = peer != NULL;
    struct tunnel_read_result read = tunnel_pull(peer, sock, read_buffer, take);
    int n = read.bytes;
    mesh_stream_io_relock();
    state->hint = hint;
    bool sent = n > 0 && mesh_stream_send_to_peer_locked(st, peer, &snap,
                                                         read_buffer, (size_t)n);
    if (peer) {
        mesh_stream_io_unlock();
        mesh_stream_drop_peer(nm, peer);
        if (n > 0)
            memory_cleanse(read_buffer, (size_t)n);
        mesh_stream_io_relock();
    }
    if (sent) {
        s->bytes_to_peer += (uint64_t)n;
        s->last_byte_unix = mesh_tunnel_now_unix();
    }
    if (st->ended)
        return MESH_STREAM_SEND_IDLE;
    if (!found || (n > 0 && !sent)) {
        mesh_tunnel_end(st, MESH_TUNNEL_REFUSED_UNAVAILABLE);
        return MESH_STREAM_SEND_IDLE;
    }
    if (read.eof)
        mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
    if (read.full) {
        s->send_retry_ms = platform_time_monotonic_ms() + 1;
        return MESH_STREAM_SEND_BLOCKED;
    }
    return sent ? MESH_STREAM_SEND_READY : MESH_STREAM_SEND_IDLE;
}

/* Pull only when both the scheduler and the bound peer queue have room.
 * CLOSE can stop admission during the turn while the pin owns the socket. */
enum mesh_stream_send_state mesh_tunnel_drain_socket(
    struct mesh_stream *st, uint32_t allowance, void *ctx)
{
    struct mesh_tunnel_session *s = st->service_state;
    const struct boot_svc_ctx *svc = ctx;
    if (!s || !svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return MESH_STREAM_SEND_IDLE;
    mesh_stream_io_pin(st);
    enum mesh_stream_send_state state =
        tunnel_read_local(st, s, svc->msg_processor->net_mgr, allowance);
    if (state == MESH_STREAM_SEND_READY && !st->send_credit) {
        mesh_stream_arm_credit_wake(st, 1u);
        platform_socket_t sock = s->sock;
        mesh_stream_io_unlock();
        bool readable = platform_socket_wait_readable(sock, 0) > 0;
        mesh_stream_io_relock();
        if (!st->send_credit)
            state = readable ? MESH_STREAM_SEND_BLOCKED : MESH_STREAM_SEND_IDLE;
    }
    mesh_stream_io_unpin(st);
    return state;
}

static bool tunnel_output_pending(const struct mesh_tunnel_session *s)
{
    return s->prefix_off < s->prefix_len || s->pending_len > 0;
}

struct tunnel_sink_span {
    platform_socket_t sock;
    const uint8_t *bytes;
    size_t len;
    int written;
};

static void tunnel_send_sink_span(void *ctx)
{
    struct tunnel_sink_span *span = ctx;
#if defined(ZCL_TESTING)
    mesh_stream_test_sink_boundary(true);
#endif
    span->written = tunnel_write(span->sock, span->bytes, span->len);
}

/* Live authority refusal schedules close. Detached refusal retires the drain
 * just like a socket error, so it cannot be mistaken for backpressure. */
static int tunnel_write_sink(struct mesh_stream *st, struct mesh_tunnel_session *s,
                             const uint8_t *bytes, size_t len)
{
    if (!st && !s->has_drain_authority)
        return tunnel_write(s->sock, bytes, len);
#if defined(ZCL_TESTING)
    mesh_stream_test_sink_boundary(false);
#endif
    struct tunnel_sink_span span = {.sock = s->sock, .bytes = bytes, .len = len};
    if (!st)
        return mesh_stream_with_data_authority_locked(&s->drain_authority,
                    tunnel_send_sink_span, &span) ? span.written : -1;
    return mesh_stream_with_sink_authority_locked(st, tunnel_send_sink_span, &span)
               ? span.written : 0;
}

static void tunnel_consume_prefix(struct mesh_tunnel_session *s, int n)
{
    memory_cleanse(s->prefix + s->prefix_off, (size_t)n);
    s->prefix_off += (uint32_t)n;
}

static int tunnel_flush_prefix(struct mesh_stream *st,
                               struct mesh_tunnel_session *s)
{
    while (s->prefix_off < s->prefix_len) {
        int n = tunnel_write_sink(st, s, s->prefix + s->prefix_off,
                                  s->prefix_len - s->prefix_off);
        if (n <= 0)
            return n;
        tunnel_consume_prefix(s, n);
        if (st->ended)
            return 0;
    }
    return 1;
}

static int tunnel_flush_output(struct mesh_stream *st, struct mesh_tunnel_session *s,
                               uint32_t limit)
{
    if (s->prefix_off < s->prefix_len) {
        int n = tunnel_write_sink(st, s, s->prefix + s->prefix_off,
                                  s->prefix_len - s->prefix_off);
        if (n > 0)
            tunnel_consume_prefix(s, n);
        return n;
    }
    uint32_t remaining = tunnel_ring_span(s);
    if (remaining == 0)
        return 0;
    int n = tunnel_write_sink(st, s, s->pending + s->pending_off,
                              remaining < limit ? remaining : limit);
    if (n > 0) {
        memory_cleanse(s->pending + s->pending_off, (size_t)n);
        s->pending_len -= (uint32_t)n;
        s->pending_off = (s->pending_off + (uint32_t)n) % s->receive_capacity;
        tunnel_note_write(s, (uint32_t)n);
    }
    return n;
}

static void tunnel_reset_sample(struct mesh_tunnel_session *s)
{
    s->sample_start_ns = 0;
    s->delivered_sample_bytes = 0;
}

static uint64_t tunnel_rtt_observation(struct p2p_node *peer, int64_t now,
                                       int64_t *observed_ns)
{
    int64_t sent_us = peer->ping_usec_start;
    int64_t rtt_us = peer->ping_nonce_sent ? 0 : peer->ping_usec_time;
    int64_t now_us = now / 1000;
    if (sent_us <= 0 || sent_us > now_us || rtt_us <= 0 || rtt_us > now_us - sent_us)
        return 0;
    *observed_ns = (sent_us + rtt_us) * 1000;
    if (now - *observed_ns >= TUNNEL_RTT_EXPIRY_NS)
        return 0;
    uint64_t rtt = (uint64_t)rtt_us > TUNNEL_RTT_MAX_NS / 1000u
        ? TUNNEL_RTT_MAX_NS : (uint64_t)rtt_us * 1000u;
    return rtt < TUNNEL_RTT_MIN_NS ? TUNNEL_RTT_MIN_NS : rtt;
}

/* DATA and pong run on the connman message thread. Read its RTT fields here
 * and publish only the tunnel's estimator under the stream lane lock. */
static void tunnel_read_rtt(const struct mesh_stream *st,
                            struct mesh_tunnel_session *s,
                            const struct boot_svc_ctx *svc, int64_t now)
{
    if (now < s->next_rtt_check_ns)
        return;
    s->next_rtt_check_ns = now + TUNNEL_RTT_CHECK_NS;
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return;
    struct net_manager *nm = svc->msg_processor->net_mgr;
    struct noise_transport_snapshot snap;
    struct p2p_node *peer = mesh_stream_find_peer(nm, st, &snap);
    if (!peer)
        return;
    int64_t observed_ns = 0;
    uint64_t rtt = tunnel_rtt_observation(peer, now, &observed_ns);
    mesh_stream_drop_peer(nm, peer);
    if (!rtt)
        return;
    /* Keep the measured minimum until a fresh pong starts a new epoch. */
    if (!s->min_rtt_ns || observed_ns - s->rtt_epoch_ns >= TUNNEL_RTT_EXPIRY_NS) {
        s->min_rtt_ns = rtt;
        s->rtt_epoch_ns = observed_ns;
        tunnel_reset_sample(s);
    } else if (rtt < s->min_rtt_ns) {
        s->min_rtt_ns = rtt;
    }
}

static void tunnel_update_target(const struct mesh_stream *st,
                                 struct mesh_tunnel_session *s,
                                 uint64_t rtt, uint64_t delivered)
{
    uint64_t bdp = 2u * s->rate_Bps * rtt / TUNNEL_NS_PER_SECOND;
    uint32_t cap = tunnel_window_cap(st, s);
    uint32_t target = bdp > cap ? cap : (uint32_t)bdp;
    if (target < MESH_TUNNEL_WINDOW)
        target = MESH_TUNNEL_WINDOW;
    uint32_t hysteresis = s->target_bytes / 8u;
    if (target + hysteresis < s->target_bytes || s->target_bytes > cap ||
        (target > s->target_bytes + hysteresis && delivered >= s->target_bytes / 2u))
        s->target_bytes = target;
}

static void tunnel_sample_delivery(const struct mesh_stream *st,
                                   struct mesh_tunnel_session *s, uint32_t n,
                                   const struct boot_svc_ctx *svc, int64_t now)
{
    if (now <= 0)
        return;
    tunnel_read_rtt(st, s, svc, now);
    uint64_t rtt = s->min_rtt_ns ? s->min_rtt_ns : TUNNEL_RTT_FALLBACK_NS;
    int64_t gap = now - s->last_progress_ns;
    s->last_progress_ns = now;
    if (!s->sample_start_ns || gap < 0 || (uint64_t)gap > 4u * rtt) {
        s->sample_start_ns = now;
        s->delivered_sample_bytes = 0;
        return;
    }
    const uint64_t ceiling = UINT64_MAX / TUNNEL_NS_PER_SECOND;
    uint64_t delivered = s->delivered_sample_bytes + n;
    s->delivered_sample_bytes = delivered < ceiling ? delivered : ceiling;
    uint64_t elapsed = (uint64_t)(now - s->sample_start_ns);
    if (elapsed < rtt)
        return;
    uint64_t rate = s->delivered_sample_bytes * TUNNEL_NS_PER_SECOND / elapsed;
    const uint64_t max_rate = MESH_STREAM_EXTENDED_WINDOW *
        TUNNEL_NS_PER_SECOND / (2u * TUNNEL_RTT_MIN_NS);
    if (rate > max_rate)
        rate = max_rate;
    s->rate_Bps = s->rate_Bps ? (3u * s->rate_Bps + rate) / 4u : rate;
    tunnel_update_target(st, s, rtt, s->delivered_sample_bytes);
    s->sample_start_ns = now;
    s->delivered_sample_bytes = 0;
}

static void tunnel_idle_target(struct mesh_tunnel_session *s, int64_t now)
{
    if (s->last_progress_ns > 0 && now - s->last_progress_ns >= TUNNEL_IDLE_NS) {
        ((struct tunnel_stream_state *)s)->idle_reclaim = s->receive_capacity > MESH_TUNNEL_WINDOW;
        if (s->target_bytes > MESH_TUNNEL_WINDOW)
            s->target_bytes = MESH_TUNNEL_WINDOW;
        s->rate_Bps = 0;
        tunnel_reset_sample(s);
    }
}

/* Keep slack during active delivery. After idle or under pressure, wait
 * for outstanding credit to drain to target before reclaiming small drops. */
static void tunnel_resize_receive(const struct mesh_stream *st, struct mesh_tunnel_session *s,
                                  uint32_t committed, bool pressure)
{
    struct tunnel_stream_state *state = (struct tunnel_stream_state *)s;
    uint32_t target = s->target_bytes;
    if (target > MESH_TUNNEL_WINDOW)
        state->idle_reclaim = false;
    uint32_t needed = committed > target ? committed : target;
    if (needed < MESH_TUNNEL_WINDOW)
        needed = MESH_TUNNEL_WINDOW;
    if (needed > s->receive_capacity) {
        tunnel_grow_receive(st, s, needed);
    } else if (needed < s->receive_capacity &&
               (needed <= s->receive_capacity / 2u ||
                ((pressure || state->idle_reclaim) && needed == target))) {
        tunnel_shrink_receive(s, needed);
        if (s->receive_capacity == MESH_TUNNEL_WINDOW)
            state->idle_reclaim = false;
    }
}

static void tunnel_flush_available_credit(struct mesh_stream *st, struct mesh_tunnel_session *s,
                                          bool flush_remainder)
{
    bool pressure = false;
    if (flush_remainder) {
        tunnel_idle_target(s, clock_now_monotonic_ns());
        uint32_t cap = tunnel_window_cap(st, s);
        pressure = cap < s->receive_capacity;
        if (s->target_bytes > cap)
            s->target_bytes = cap;
    }
    uint32_t committed = s->pending_len + st->recv_credit;
    tunnel_resize_receive(st, s, committed, pressure);
    uint32_t target = s->target_bytes;
    uint32_t backed = target < s->receive_capacity ? target : s->receive_capacity;
    if (committed >= backed)
        return;
    uint32_t credit = backed - committed;
    uint32_t threshold = backed / 8u;
    if (threshold < MESH_TUNNEL_WINDOW_BATCH_MIN)
        threshold = MESH_TUNNEL_WINDOW_BATCH_MIN;
    if (flush_remainder || credit >= threshold || st->recv_credit <= backed / 4u)
        (void)mesh_stream_grant_retryable(st, credit);
}

static void tunnel_seed_credit(struct mesh_stream *st, struct mesh_tunnel_session *s)
{
    s->seed_pending = false;
    if (s->receive_capacity >= TUNNEL_PAIRED_SEED ||
        tunnel_window_cap(st, s) < TUNNEL_PAIRED_SEED)
        return;
    uint32_t increment = TUNNEL_PAIRED_SEED - s->receive_capacity;
    if (receive_reserve(&s->receive_lease, &s->pending, &s->receive_capacity,
                        &s->pending_off, s->pending_len, st->peer_static,
                        MESH_BUFFER_TIER_PAIRED, increment, increment,
                        "mesh_tunnel_receive_ring")) {
        s->target_bytes = TUNNEL_PAIRED_SEED;
        s->last_progress_ns = clock_now_monotonic_ns();
    }
}

void mesh_tunnel_flush_credit(struct mesh_stream *st, struct mesh_tunnel_session *s,
                              bool flush_remainder)
{
    if (st->ended || s->write_busy)
        return;
    if (s->seed_pending)
        tunnel_seed_credit(st, s);
    tunnel_flush_available_credit(st, s, flush_remainder);
}

void mesh_tunnel_paired_window(struct mesh_stream *st)
{
    struct mesh_tunnel_session *s = st->service_state;
    if (s) {
        s->paired_window = true;
        s->seed_pending = true;
        mesh_tunnel_flush_credit(st, s, false);
    }
}

void mesh_tunnel_write_ready(struct mesh_stream *st, struct mesh_tunnel_session *s)
{
    if (s->write_busy || !tunnel_output_pending(s))
        return;
    /* Published sinks are nonblocking. Keep close/reset serialized with
     * the authority check and this bounded write. */
    int64_t now = clock_now_monotonic_ns();
    tunnel_idle_target(s, now);
    int n = tunnel_flush_output(st, s, MESH_TUNNEL_CHUNK);
    if (n < 0) {
        mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
        return;
    }
    if (n > 0) {
        s->last_progress_ns = now;
        mesh_tunnel_flush_credit(st, s, false);
    }
}

static void tunnel_queue_output(struct mesh_tunnel_session *s, uint32_t at,
                                const uint8_t *payload, size_t len)
{
    size_t span = s->receive_capacity - at;
    if (span > len)
        span = len;
    memcpy(s->pending + at, payload, span);
    memcpy(s->pending, payload + span, len - span);
    s->pending_len += (uint32_t)len;
    mesh_tcp_poll_wake();
}

static void tunnel_inline_output(struct mesh_stream *st, struct mesh_tunnel_session *s,
                                 const uint8_t *payload, size_t len, void *ctx)
{
    /* Hold the stream lane through prefix and DATA sends. The pin retains
     * the session if the liveness check requests close. */
    mesh_stream_io_pin(st);
    s->write_busy = true;
    s->write_reserved = (uint32_t)len;
    int64_t now = clock_now_monotonic_ns();
    int prefix = tunnel_flush_prefix(st, s);
    int n = prefix > 0 ? tunnel_write_sink(st, s, payload, len) : prefix;
    s->write_reserved = 0;
    if (st->ended) {
        s->write_busy = false;
        mesh_stream_io_unpin(st);
        return;
    }
    if (n < 0) {
        mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
    } else if ((size_t)n == len) {
        tunnel_note_write(s, (uint32_t)n);
        if (!st->ended)
            tunnel_sample_delivery(st, s, (uint32_t)n, ctx, now);
    } else {
        if (n > 0) {
            tunnel_note_write(s, (uint32_t)n);
            s->last_progress_ns = now;
        }
        uint32_t left = (uint32_t)(len - (size_t)n);
        s->pending_off = (s->pending_off + s->receive_capacity - left) % s->receive_capacity;
        tunnel_queue_output(s, s->pending_off, payload + n, left);
        tunnel_reset_sample(s);
        s->rate_Bps = 0;
    }
    s->write_busy = false;
    if (s->pending_len)
        mesh_tcp_poll_wake();
    mesh_tunnel_flush_credit(st, s, false);
    mesh_stream_io_unpin(st);
}

/* Write directly on an empty queue and keep short writes at its head. */
void mesh_tunnel_service_data(struct mesh_stream *st, const uint8_t *payload,
                              size_t payload_len, void *ctx)
{
    struct mesh_tunnel_session *s = st->service_state;
    if (!s)
        return;
    if (!payload || payload_len == 0) {
        mesh_tunnel_end(st, MESH_TUNNEL_REFUSED_MALFORMED);
        return;
    }
    if (payload_len > s->receive_capacity - s->pending_len - s->write_reserved) {
        mesh_tunnel_end(st, MESH_TUNNEL_REFUSED_CAP);
        return;
    }
    tunnel_idle_target(s, clock_now_monotonic_ns());
    if (!s->write_busy && !s->connecting && !s->read_hangup && !s->pending_len) {
        tunnel_inline_output(st, s, payload, payload_len, ctx);
        return;
    }
    tunnel_reset_sample(s);
    s->rate_Bps = 0;
    uint32_t tail = (s->pending_off + s->pending_len) % s->receive_capacity;
    tunnel_queue_output(s, tail, payload, payload_len);
    mesh_tunnel_flush_credit(st, s, false);
}

/* The window bounds the work. Every successful send consumes queued bytes,
 * and an ended stream has no credit to return. */
static bool tunnel_drain_output(struct mesh_tunnel_session *s)
{
    while (tunnel_output_pending(s)) {
        int n = tunnel_flush_output(NULL, s, MESH_STREAM_EXTENDED_WINDOW);
        if (n < 0)
            return false;
        if (n == 0)
            return tunnel_output_pending(s);
    }
    return false;
}

bool mesh_tunnel_defer_close(struct mesh_tunnel_session *s)
{
    if (s->sock == PLATFORM_SOCKET_INVALID || !tunnel_output_pending(s))
        return false;
    receive_lock();
    bool moved = zcl_result_is_ok(mesh_buffer_budget_transfer(
        &g_receive_budget, &s->receive_lease, &s->drain_lease,
        s->receive_lease.reserved_bytes));
    zcl_mutex_unlock(&g_receive_lock);
    if (!moved)
        return false;
    s->drain_deadline_ms = platform_time_monotonic_ms() + TUNNEL_DRAIN_MS;
    s->next_drain = g_drains;
    g_drains = s;
    mesh_tcp_poll_wake();
    return true;
}

static void tunnel_remove_drain(struct mesh_tunnel_session **link)
{
    struct mesh_tunnel_session *s = *link;
    *link = s->next_drain;
    mesh_tunnel_session_retire(s);
}

static bool tunnel_drain_authorized(struct mesh_tunnel_session *s)
{
    return !s->has_drain_authority ||
           mesh_stream_with_data_authority_locked(&s->drain_authority, NULL, NULL);
}

static int64_t tunnel_drain_wait_deadline(const struct mesh_tunnel_session *s)
{
    int64_t expires_at = s->drain_authority.expires_at;
    if (!s->has_drain_authority || expires_at <= 0)
        return s->drain_deadline_ms;

    int64_t wall_ms = clock_now_wall_ms();
    int64_t wall_seconds = wall_ms / 1000;
    if (expires_at > wall_seconds + TUNNEL_DRAIN_MS / 1000 + 1)
        return s->drain_deadline_ms;
    if (expires_at <= wall_seconds)
        return platform_time_monotonic_ms();

    int64_t remaining_ms = (expires_at - wall_seconds) * 1000 - wall_ms % 1000;
    int64_t expiry_deadline_ms = platform_time_monotonic_ms() + remaining_ms;
    return expiry_deadline_ms < s->drain_deadline_ms
         ? expiry_deadline_ms : s->drain_deadline_ms;
}

int64_t mesh_tunnel_snapshot_drains(struct mesh_tcp_poll_set *set)
{
    int64_t now = platform_time_monotonic_ms();
    int64_t deadline_ms = -1;
    for (struct mesh_tunnel_session **link = &g_drains; *link;) {
        struct mesh_tunnel_session *s = *link;
        if (s->drain_deadline_ms <= now || !tunnel_drain_authorized(s)) {
            tunnel_remove_drain(link);
            continue;
        }
        int64_t drain_deadline_ms = tunnel_drain_wait_deadline(s);
        if (deadline_ms < 0 || drain_deadline_ms < deadline_ms)
            deadline_ms = drain_deadline_ms;
        s->poll_index = mesh_tcp_poll_add(set, s->sock, PLATFORM_SOCKET_POLL_WRITE);
        link = &s->next_drain;
    }
    return deadline_ms;
}

static bool tunnel_drain_ready(struct mesh_tunnel_session *s, short events)
{
    if (!tunnel_drain_authorized(s) || (events & (POLLERR | POLLHUP | POLLNVAL)))
        return false;
    if (!(events & PLATFORM_SOCKET_POLL_WRITE))
        return true;
    if (s->connecting && !mesh_tcp_connect_ready(s->sock, events))
        return false;
    s->connecting = false;
    return tunnel_drain_output(s);
}

void mesh_tunnel_dispatch_drains(const struct mesh_tcp_poll_set *set)
{
    /* Tunnel mutex -> SQLite connection mutex for paired sends. Pairing
     * writers release SQLite before any tunnel operation. */
    int64_t now = platform_time_monotonic_ms();
    for (struct mesh_tunnel_session **link = &g_drains; *link;) {
        struct mesh_tunnel_session *s = *link;
        short events = mesh_tcp_poll_events(set, s->sock, s->poll_index);
        if (now >= s->drain_deadline_ms || !tunnel_drain_ready(s, events))
            tunnel_remove_drain(link);
        else
            link = &s->next_drain;
    }
}

static bool tunnel_drain_matches(const struct mesh_tunnel_session *s,
                                 uint64_t listener_id, const char *peer,
                                 uint16_t port)
{
    if (peer)
        return s->target_port == port && strcmp(s->peer, peer) == 0;
    return listener_id == 0 || s->listener_id == listener_id;
}

void mesh_tunnel_cancel_drains(uint64_t listener_id, const char *peer,
                               uint16_t port)
{
    for (struct mesh_tunnel_session **link = &g_drains; *link;) {
        if (tunnel_drain_matches(*link, listener_id, peer, port))
            tunnel_remove_drain(link);
        else
            link = &(*link)->next_drain;
    }
}

#ifdef ZCL_TESTING
bool mesh_tunnel_test_budget_stats(struct mesh_buffer_budget_stats *out)
{
    return mesh_receive_budget_stats(out);
}

bool mesh_tunnel_test_budget_limit(size_t bulk_limit)
{
    const struct mesh_buffer_budget_config config = {
        .bulk_limit_bytes = bulk_limit,
        .interactive_limit_bytes = MESH_BUFFER_BUDGET_INTERACTIVE_RESERVE,
    };
    struct mesh_buffer_budget_stats stats = {0};
    mesh_tunnel_lock();
    receive_lock();
    bool ok = !g_receive_budget.self || (zcl_result_is_ok(
        mesh_buffer_budget_stats(&g_receive_budget, &stats)) && !stats.active_leases);
    if (ok) {
        mesh_buffer_budget_destroy(&g_receive_budget);
        ok = zcl_result_is_ok(mesh_buffer_budget_init(&g_receive_budget, &config));
    }
    zcl_mutex_unlock(&g_receive_lock);
    if (ok)
        ok = mesh_tunnel_budget_start_locked(&config);
    mesh_tunnel_unlock();
    return ok;
}

size_t mesh_tunnel_count_drains_locked(void)
{
    size_t count = 0;
    for (struct mesh_tunnel_session *s = g_drains; s; s = s->next_drain)
        count++;
    return count;
}
#endif
