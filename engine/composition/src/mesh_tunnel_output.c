/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Nonblocking TCP output and bounded draining after peer CLOSE. */

#include "mesh_tunnel_internal.h"
#include "mesh_tcp_poll.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "platform/time_compat.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define TUNNEL_DRAIN_MS 5000

static _Atomic unsigned g_sessions;
static struct mesh_tunnel_session *g_drains;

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
    memory_cleanse(s->pending, s->pending_len);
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
    return s->prefix_off < s->prefix_len || s->pending_off < s->pending_len;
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
    uint32_t remaining = s->pending_len - s->pending_off;
    if (remaining == 0)
        return 0;
    int n = tunnel_write(s->sock, s->pending + s->pending_off,
                         remaining < limit ? remaining : limit);
    if (n > 0) {
        memory_cleanse(s->pending + s->pending_off, (size_t)n);
        s->pending_off += (uint32_t)n;
        if (s->pending_off == s->pending_len)
            s->pending_off = s->pending_len = 0;
        tunnel_note_write(s, (uint32_t)n);
    }
    return n;
}

void mesh_tunnel_write_ready(struct mesh_stream *st, struct mesh_tunnel_session *s)
{
    int n = tunnel_flush_output(s, MESH_TUNNEL_CHUNK);
    if (n < 0)
        mesh_tunnel_end(st, MESH_TUNNEL_ENDED_LOCAL_CLOSE);
    if (n > 0)
        (void)mesh_stream_grant(st, (uint32_t)n);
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
    uint32_t queued = s->pending_len - s->pending_off;
    if (payload_len > MESH_TUNNEL_WINDOW - queued) {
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
            (void)mesh_stream_grant(st, (uint32_t)n);
            payload += n;
            payload_len -= (size_t)n;
        }
    }
    if (payload_len == 0)
        return;
    if (s->pending_off) {
        memmove(s->pending, s->pending + s->pending_off, queued);
        memory_cleanse(s->pending + queued, s->pending_off);
        s->pending_off = 0;
    }
    memcpy(s->pending + queued, payload, payload_len);
    s->pending_len = queued + (uint32_t)payload_len;
    mesh_tcp_poll_wake();
}

/* The window bounds the work. Every successful send consumes queued bytes,
 * and an ended stream has no credit to return. */
static bool tunnel_drain_output(struct mesh_tunnel_session *s)
{
    while (tunnel_output_pending(s)) {
        int n = tunnel_flush_output(s, MESH_TUNNEL_WINDOW);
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
size_t mesh_tunnel_count_drains_locked(void)
{
    size_t count = 0;
    for (struct mesh_tunnel_session *s = g_drains; s; s = s->next_drain)
        count++;
    return count;
}
#endif
