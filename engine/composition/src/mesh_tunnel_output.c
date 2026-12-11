/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Nonblocking TCP output and bounded draining after peer CLOSE. */

#include "mesh_tunnel_internal.h"
#include "mesh_stream_internal.h"
#include "mesh_tcp_poll.h"
#include "mesh_receive_ring.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define TUNNEL_DRAIN_MS 5000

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
    const uint8_t peer[32], enum mesh_buffer_tier tier)
{
    bool ok = receive_reserve(&s->receive_lease, &s->pending,
        &s->receive_capacity, &s->pending_off, s->pending_len, peer, tier,
        MESH_TUNNEL_WINDOW, MESH_TUNNEL_WINDOW, "mesh_tunnel_receive_ring");
    if (ok)
        s->target_window = MESH_TUNNEL_WINDOW;
    return ok;
}
static void tunnel_grow_receive(struct mesh_tunnel_session *s)
{
    uint8_t peer[32];
    receive_lock();
    memcpy(peer, g_receive_peers[s->receive_lease.peer_id - 1u].noise_static, 32);
    zcl_mutex_unlock(&g_receive_lock);
    uint32_t increment = s->receive_capacity;
    if (increment > MESH_STREAM_EXTENDED_WINDOW - s->receive_capacity)
        increment = MESH_STREAM_EXTENDED_WINDOW - s->receive_capacity;
    uint32_t minimum = increment < MESH_TUNNEL_WINDOW_BATCH_MIN
        ? increment : MESH_TUNNEL_WINDOW_BATCH_MIN;
    (void)receive_reserve(&s->receive_lease, &s->pending, &s->receive_capacity,
        &s->pending_off, s->pending_len, peer, MESH_BUFFER_TIER_PAIRED,
        minimum, increment, "mesh_tunnel_receive_ring");
}

/* Detached sessions retain their reservation against the total tunnel limit. */
struct mesh_tunnel_session *mesh_tunnel_session_alloc(void)
{
    struct mesh_tunnel_session *s = NULL;
    if (atomic_fetch_add(&g_sessions, 1) < MESH_STREAM_TABLE_MAX)
        s = zcl_calloc(1, sizeof(*s), "mesh_tunnel_session");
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

static bool tunnel_output_pending(const struct mesh_tunnel_session *s)
{
    return s->prefix_off < s->prefix_len || s->pending_len > 0;
}

static int tunnel_flush_output(struct mesh_tunnel_session *s, uint32_t limit)
{
    while (s->prefix_off < s->prefix_len) {
        int n = tunnel_write(s->sock, s->prefix + s->prefix_off,
                             s->prefix_len - s->prefix_off);
        if (n <= 0)
            return n;
        memory_cleanse(s->prefix + s->prefix_off, (size_t)n);
        s->prefix_off += (uint32_t)n;
    }
    uint32_t remaining = tunnel_ring_span(s);
    if (remaining == 0)
        return 0;
    int n = tunnel_write(s->sock, s->pending + s->pending_off,
                         remaining < limit ? remaining : limit);
    if (n > 0) {
        memory_cleanse(s->pending + s->pending_off, (size_t)n);
        s->pending_len -= (uint32_t)n;
        s->pending_off = (s->pending_off + (uint32_t)n) % s->receive_capacity;
        tunnel_note_write(s, (uint32_t)n);
    }
    return n;
}

void mesh_tunnel_flush_credit(struct mesh_stream *st, struct mesh_tunnel_session *s,
                              bool flush_remainder)
{
    struct mesh_receive_credit credit = {
        .target = s->target_window,
        .pending = s->consumed_pending,
        .total_consumed = s->bytes_from_peer,
        .growth_at = s->growth_at_written,
    };
    if (mesh_receive_credit_wants_growth(&credit, st, s->receive_capacity))
        tunnel_grow_receive(s);
    (void)mesh_receive_credit_flush(&credit, st, s->receive_capacity,
                                    flush_remainder, mesh_stream_grant_retryable);
    s->target_window = credit.target;
    s->consumed_pending = credit.pending;
    s->growth_at_written = credit.growth_at;
}

void mesh_tunnel_write_ready(struct mesh_stream *st, struct mesh_tunnel_session *s)
{
    int n = tunnel_flush_output(s, MESH_TUNNEL_CHUNK);
    if (n < 0)
        mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
    if (n > 0) {
        s->consumed_pending += (uint32_t)n;
        mesh_tunnel_flush_credit(st, s, false);
    }
}

/* The stream mutex already serializes writes with the readiness visitor.
 * Try once on an empty queue, then preserve order by appending any remainder. */
void mesh_tunnel_service_data(struct mesh_stream *st, const uint8_t *payload,
                              size_t payload_len, void *ctx)
{
    (void)ctx;
    struct mesh_tunnel_session *s = st->service_state;
    if (!s)
        return;
    if (!payload || payload_len == 0) {
        mesh_tunnel_end(st, MESH_TUNNEL_REFUSED_MALFORMED);
        return;
    }
    if (payload_len > s->receive_capacity - s->pending_len) {
        mesh_tunnel_end(st, MESH_TUNNEL_REFUSED_CAP);
        return;
    }
    if (!s->connecting && !s->read_hangup && !tunnel_output_pending(s)) {
        int n = tunnel_write(s->sock, payload, payload_len);
        if (n < 0) {
            mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
            return;
        }
        if (n > 0) {
            tunnel_note_write(s, (uint32_t)n);
            s->consumed_pending += (uint32_t)n;
            payload += n;
            payload_len -= (size_t)n;
        }
    }
    if (payload_len) {
        uint32_t tail = (s->pending_off + s->pending_len) % s->receive_capacity;
        size_t span = s->receive_capacity - tail;
        if (span > payload_len)
            span = payload_len;
        memcpy(s->pending + tail, payload, span);
        memcpy(s->pending, payload + span, payload_len - span);
        s->pending_len += (uint32_t)payload_len;
        mesh_tcp_poll_wake();
    }
    mesh_tunnel_flush_credit(st, s, false);
}

/* The window bounds the work. Every successful send consumes queued bytes,
 * and an ended stream has no credit to return. */
static bool tunnel_drain_output(struct mesh_tunnel_session *s)
{
    while (tunnel_output_pending(s)) {
        int n = tunnel_flush_output(s, MESH_STREAM_EXTENDED_WINDOW);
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
    if (!s->connecting && !tunnel_drain_output(s))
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

int64_t mesh_tunnel_snapshot_drains(struct mesh_tcp_poll_set *set)
{
    int64_t now = platform_time_monotonic_ms();
    int64_t deadline_ms = -1;
    for (struct mesh_tunnel_session **link = &g_drains; *link;) {
        struct mesh_tunnel_session *s = *link;
        if (s->drain_deadline_ms <= now) {
            tunnel_remove_drain(link);
            continue;
        }
        if (deadline_ms < 0 || s->drain_deadline_ms < deadline_ms)
            deadline_ms = s->drain_deadline_ms;
        s->poll_index = mesh_tcp_poll_add(set, s->sock, PLATFORM_SOCKET_POLL_WRITE);
        link = &s->next_drain;
    }
    return deadline_ms;
}

static bool tunnel_drain_ready(struct mesh_tunnel_session *s, short events)
{
    if (events & (POLLERR | POLLHUP | POLLNVAL))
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

/* Socket reads run under the stream lane lock, including readiness visitors. */
static uint8_t g_tunnel_read_buffer[MESH_TUNNEL_READ_CHUNK];

void mesh_tunnel_drain_socket(struct mesh_stream *st,
                              struct mesh_tunnel_session *s)
{
    s->bulk_send_paused = mesh_stream_bulk_send_congested_locked(st);
    if (s->bulk_send_paused)
        return;
    size_t take = st->send_credit < MESH_TUNNEL_READ_CHUNK
                    ? st->send_credit : MESH_TUNNEL_READ_CHUNK;
    int n = platform_socket_receive(s->sock, g_tunnel_read_buffer, take);
    if (n <= 0) {
        if (n == 0 || !mesh_tcp_socket_retry_later())
            mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
        return;
    }
    bool sent = mesh_stream_send(st, g_tunnel_read_buffer, (size_t)n);
    memory_cleanse(g_tunnel_read_buffer, (size_t)n);
    if (!sent) {
        mesh_tunnel_end(st, MESH_TUNNEL_REFUSED_UNAVAILABLE);
        return;
    }
    s->bytes_to_peer += (uint64_t)n;
    s->last_byte_unix = mesh_tunnel_now_unix();
    if (st->send_credit == 0)
        mesh_stream_arm_credit_wake(st, 1u);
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
