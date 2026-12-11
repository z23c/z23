/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Nonblocking TCP output and bounded draining after peer CLOSE. */

#include "mesh_tunnel_internal.h"
#include "mesh_tcp_poll.h"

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
static bool g_receive_enabled;
static struct {
    uint8_t noise_static[32];
    size_t sessions;
} g_receive_peers[MESH_BUFFER_BUDGET_PEERS_MAX];

static_assert(MESH_STREAM_EXTENDED_WINDOW == MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX);

static void tunnel_budget_reclaim_locked(void)
{
    struct mesh_buffer_budget_stats stats = {0};
    if (!g_receive_enabled &&
        zcl_result_is_ok(mesh_buffer_budget_stats(&g_receive_budget, &stats)) &&
        stats.active_leases == 0)
        mesh_buffer_budget_destroy(&g_receive_budget);
}

bool mesh_tunnel_budget_start_locked(const struct mesh_buffer_budget_config *config)
{
    if (g_receive_enabled)
        return true;
    g_receive_enabled = zcl_result_is_ok(mesh_buffer_budget_init(&g_receive_budget,
                                                                 config));
    return g_receive_enabled;
}

void mesh_tunnel_budget_stop_locked(void)
{
    g_receive_enabled = false;
    tunnel_budget_reclaim_locked();
}

/* Slot IDs remain unique and stable until the last stream or drain releases
 * its lease. Match the entire authenticated public key before reusing an ID. */
static uint64_t tunnel_budget_peer_id(const uint8_t peer_static[32])
{
    uint64_t free_id = 0;
    for (size_t i = 0; i < MESH_BUFFER_BUDGET_PEERS_MAX; i++) {
        if (!g_receive_peers[i].sessions) {
            if (!free_id)
                free_id = i + 1u;
        } else if (memcmp(g_receive_peers[i].noise_static, peer_static, 32) == 0) {
            return i + 1u;
        }
    }
    return free_id;
}

static uint32_t tunnel_ring_span(const struct mesh_tunnel_session *s)
{
    uint32_t tail = s->receive_capacity - s->pending_off;
    return s->pending_len < tail ? s->pending_len : tail;
}

static bool tunnel_reserve_receive(struct mesh_tunnel_session *s,
                                   uint64_t peer_id, enum mesh_buffer_tier tier,
                                   uint32_t minimum, uint32_t desired)
{
    size_t granted = 0;
    if (!g_receive_enabled ||
        !zcl_result_is_ok(mesh_buffer_budget_reserve(
            &g_receive_budget, &s->receive_lease, peer_id, MESH_BUFFER_CLASS_BULK,
            tier, minimum, desired, &granted)))
        return false;
    uint32_t capacity = s->receive_capacity + (uint32_t)granted;
    uint8_t *ring = zcl_malloc(capacity, "mesh_tunnel_receive_ring");
    if (!ring) {
        (void)mesh_buffer_budget_release(&g_receive_budget, &s->receive_lease, granted);
        return false;
    }
    if (s->pending_len) {
        uint32_t span = tunnel_ring_span(s);
        memcpy(ring, s->pending + s->pending_off, span);
        memcpy(ring + span, s->pending, s->pending_len - span);
    }
    if (s->pending) {
        memory_cleanse(s->pending, s->receive_capacity);
        free(s->pending);
    }
    s->pending = ring;
    s->pending_off = 0;
    s->receive_capacity = capacity;
    return true;
}

bool mesh_tunnel_reserve_initial(struct mesh_tunnel_session *s,
                                 const uint8_t peer_static[32],
                                 enum mesh_buffer_tier tier)
{
    mesh_tunnel_lock();
    uint64_t id = tunnel_budget_peer_id(peer_static);
    bool ok = id && tunnel_reserve_receive(s, id, tier, MESH_TUNNEL_WINDOW,
                                          MESH_TUNNEL_WINDOW);
    if (ok) {
        memcpy(g_receive_peers[id - 1u].noise_static, peer_static, 32);
        g_receive_peers[id - 1u].sessions++;
        s->target_window = MESH_TUNNEL_WINDOW;
    }
    mesh_tunnel_unlock();
    return ok;
}

static void tunnel_grow_receive(struct mesh_tunnel_session *s)
{
    uint32_t desired = s->receive_capacity * 2u;
    if (desired > MESH_STREAM_EXTENDED_WINDOW)
        desired = MESH_STREAM_EXTENDED_WINDOW;
    uint32_t increment = desired - s->receive_capacity;
    uint32_t minimum = increment < MESH_TUNNEL_WINDOW_BATCH_MIN
                           ? increment : MESH_TUNNEL_WINDOW_BATCH_MIN;
    mesh_tunnel_lock();
    (void)tunnel_reserve_receive(s, s->receive_lease.peer_id,
                                 MESH_BUFFER_TIER_PAIRED, minimum, increment);
    mesh_tunnel_unlock();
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
        uint64_t id = lease->peer_id;
        if (zcl_result_is_ok(mesh_buffer_budget_release_all(&g_receive_budget, lease)))
            g_receive_peers[id - 1u].sessions--;
        else
            LOG_ERROR("net.mesh_tunnel", "receive lease could not be released");
        memory_cleanse(s->pending, s->receive_capacity);
        free(s->pending);
        tunnel_budget_reclaim_locked();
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
    /* Sustained socket progress supplies demand for each bounded growth step. */
    if (s->receive_capacity == s->target_window &&
        s->receive_capacity < MESH_STREAM_EXTENDED_WINDOW &&
        (st->negotiated_features & MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M) &&
        s->bytes_from_peer - s->growth_at_written >= s->target_window / 2u) {
        s->growth_at_written = s->bytes_from_peer;
        tunnel_grow_receive(s);
    }
    uint32_t growth = s->receive_capacity - s->target_window;
    uint32_t threshold = s->target_window / 8u;
    if (threshold < MESH_TUNNEL_WINDOW_BATCH_MIN)
        threshold = MESH_TUNNEL_WINDOW_BATCH_MIN;
    if (!growth && !flush_remainder && s->consumed_pending < threshold &&
        st->recv_credit > s->target_window / 4u)
        return;
    uint32_t credit = growth + s->consumed_pending;
    if (credit && mesh_stream_grant_retryable(st, credit)) {
        s->target_window += growth;
        s->consumed_pending = 0;
    }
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
    if (!zcl_result_is_ok(mesh_buffer_budget_transfer(
            &g_receive_budget, &s->receive_lease, &s->drain_lease,
            s->receive_lease.reserved_bytes)))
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

#ifdef ZCL_TESTING
static bool tunnel_budget_stats_locked(struct mesh_buffer_budget_stats *out)
{
    if (!g_receive_budget.self) {
        *out = (struct mesh_buffer_budget_stats){0};
        return true;
    }
    return zcl_result_is_ok(mesh_buffer_budget_stats(&g_receive_budget, out));
}

bool mesh_tunnel_test_budget_stats(struct mesh_buffer_budget_stats *out)
{
    mesh_tunnel_lock();
    bool ok = tunnel_budget_stats_locked(out);
    mesh_tunnel_unlock();
    return ok;
}

bool mesh_tunnel_test_budget_limit(size_t bulk_limit)
{
    const struct mesh_buffer_budget_config config = {
        .bulk_limit_bytes = bulk_limit,
        .interactive_limit_bytes = MESH_BUFFER_BUDGET_INTERACTIVE_RESERVE,
    };
    struct mesh_buffer_budget_stats stats = {0};
    mesh_tunnel_lock();
    bool ok = tunnel_budget_stats_locked(&stats) && stats.active_leases == 0;
    if (ok) {
        mesh_tunnel_budget_stop_locked();
        ok = mesh_tunnel_budget_start_locked(&config);
    }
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
