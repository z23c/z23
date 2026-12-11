/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: interruptible socket readiness dispatch and descriptor retirement. */

// supervisor-ok:readiness-worker - registry worker waits for socket events and is woken and joined at shutdown

#include "mesh_tcp_poll.h"
#include "mesh_relay_internal.h"

#include "platform/socket_events.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/sync.h"
#include "util/thread_registry.h"

#include <limits.h>
#ifdef ZCL_TESTING
#include "mesh_stream_internal.h"
#include <stdatomic.h>
static atomic_bool g_test_wait_armed;
#endif

#define POLL_TAG "net.mesh_tunnel"

static zcl_once_t g_poll_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_poll_lock;
static struct mesh_tcp_poll_set *g_snapshot;
static zcl_socket_events *g_events;
static pthread_t g_thread;
static bool g_started;
static bool g_stopping;
static bool g_joining;
static bool g_relay_pending;

static void poll_lock_init(void) { zcl_mutex_init(&g_poll_lock); }

static void poll_lock(void)
{
    (void)zcl_once_call(&g_poll_once, poll_lock_init);
    zcl_mutex_lock(&g_poll_lock);
}

static void poll_unlock(void) { zcl_mutex_unlock(&g_poll_lock); }

void mesh_tcp_socket_close(platform_socket_t *fd)
{
    if (*fd != PLATFORM_SOCKET_INVALID) {
        (void)platform_socket_shutdown_both(*fd);
        (void)platform_socket_close(*fd);
        *fd = PLATFORM_SOCKET_INVALID;
    }
}

static void loopback_address(struct sockaddr_in *addr, uint16_t port)
{
    *addr = (struct sockaddr_in){
        .sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
}

platform_socket_t mesh_tcp_bind_loopback(uint16_t port, uint16_t *bound)
{
    platform_socket_t sock = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                  true, true);
    if (sock == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in addr;
    loopback_address(&addr, port);
    size_t addr_len = sizeof(addr);
    if (platform_socket_bind(sock, (struct sockaddr *)&addr, addr_len) != 0 ||
        platform_socket_listen(sock, (int)MESH_TUNNEL_LISTENERS_MAX) != 0 ||
        platform_socket_local_address(sock, (struct sockaddr *)&addr,
                                      &addr_len) != 0) {
        mesh_tcp_socket_close(&sock);
        return PLATFORM_SOCKET_INVALID;
    }
    *bound = ntohs(addr.sin_port);
    return sock;
}

platform_socket_t mesh_tcp_accept_loopback(platform_socket_t listener)
{
    struct sockaddr_in from = {0};
    size_t from_len = sizeof(from);
    platform_socket_t sock = platform_socket_accept(
        listener, (struct sockaddr *)&from, &from_len);
    if (sock == PLATFORM_SOCKET_INVALID)
        return sock;
    if (from.sin_family != AF_INET ||
        ntohl(from.sin_addr.s_addr) != INADDR_LOOPBACK ||
        !platform_socket_set_nonblocking(sock, true))
        mesh_tcp_socket_close(&sock);
    return sock;
}

enum mesh_tunnel_refusal mesh_tcp_connect_loopback(
    uint16_t port, platform_socket_t *fd, bool *connecting)
{
    *connecting = false;
    *fd = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (*fd == PLATFORM_SOCKET_INVALID)
        return MESH_TUNNEL_REFUSED_UNAVAILABLE;
    (void)platform_socket_set_no_delay(*fd, true);
    struct sockaddr_in addr;
    loopback_address(&addr, port);
    if (platform_socket_connect(*fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
        return MESH_TUNNEL_OK;
    if (platform_socket_error_in_progress(platform_socket_last_error())) {
        *connecting = true;
        return MESH_TUNNEL_OK;
    }
    mesh_tcp_socket_close(fd);
    return MESH_TUNNEL_REFUSED_DIAL_FAILED;
}

bool mesh_tcp_connect_ready(platform_socket_t fd, short events)
{
    int pending = 0;
    return !(events & (POLLERR | POLLHUP | POLLNVAL)) &&
           platform_socket_pending_error(fd, &pending) == 0 && pending == 0;
}

/* Interrupted or backpressured I/O retries on the next readiness turn. */
bool mesh_tcp_socket_retry_later(void)
{
    int error = platform_socket_last_error();
    return platform_socket_error_would_block(error) ||
           platform_socket_error_interrupted(error);
}

static void signal_locked(void)
{
    if (g_events && !zcl_socket_events_wake(g_events)) {
        LOG_ERROR(POLL_TAG, "could not signal tunnel readiness worker");
        g_stopping = true;
    }
}

void mesh_tcp_poll_wake(void)
{
    poll_lock();
    signal_locked();
    poll_unlock();
}

void mesh_tcp_poll_signal_relay_tick(void)
{
    poll_lock();
    g_relay_pending = true;
    signal_locked();
    poll_unlock();
}

size_t mesh_tcp_poll_add(struct mesh_tcp_poll_set *set,
                        platform_socket_t fd, short events)
{
    poll_lock();
    size_t index = set->count++;
    set->fds[index] = (platform_socket_pollfd){.fd = fd, .events = events};
    poll_unlock();
    return index;
}

short mesh_tcp_poll_events(const struct mesh_tcp_poll_set *set,
                           platform_socket_t fd, size_t index)
{
    if (index == 0 || index >= set->count || set->fds[index].fd != fd)
        return 0;
    return set->fds[index].revents;
}

void mesh_tcp_poll_retire(platform_socket_t *fd, size_t index)
{
    poll_lock();
    if (g_snapshot && index > 0 && index < g_snapshot->count &&
        g_snapshot->fds[index].fd == *fd) {
        g_snapshot->retired[index] = true;
        *fd = PLATFORM_SOCKET_INVALID;
    } else {
        mesh_tcp_socket_close(fd);
    }
    signal_locked();
    poll_unlock();
}

static bool release_snapshot(struct mesh_tcp_poll_set *set,
    zcl_socket_events *events, const zcl_socket_event_token *tokens)
{
    bool ok = true;
    for (size_t i = 1; tokens && i < set->count; ++i)
        if (tokens[i].value && !zcl_socket_events_remove(events, tokens[i]))
            ok = false;
    poll_lock();
    for (size_t i = 1; i < set->count; ++i)
        if (set->retired[i])
            mesh_tcp_socket_close(&set->fds[i].fd);
    g_snapshot = NULL;
    poll_unlock();
    return ok;
}

static bool process_wake(void)
{
    poll_lock();
    bool relay_pending = g_relay_pending;
    g_relay_pending = false;
    bool running = !g_stopping && !thread_registry_shutdown_requested();
    poll_unlock();
    if (relay_pending && running)
        (void)mesh_relay_dispatch_tick();
    return running;
}

static bool register_snapshot(const struct mesh_tcp_poll_set *set,
    zcl_socket_events *events, zcl_socket_event_token *tokens)
{
    for (size_t i = 1; i < set->count; ++i) {
        const platform_socket_pollfd *fd = &set->fds[i];
        unsigned interests = 0;
        if (fd->events & PLATFORM_SOCKET_POLL_READ) interests |= ZCL_SOCKET_EVENT_READ;
        if (fd->events & PLATFORM_SOCKET_POLL_WRITE) interests |= ZCL_SOCKET_EVENT_WRITE;
        tokens[i] = zcl_socket_events_add(events, i, fd->fd, interests);
        if (!tokens[i].value)
            return false;
    }
    return true;
}

static short mesh_poll_flags(unsigned flags)
{
    short ready = 0;
    if (flags & ZCL_SOCKET_EVENT_READ) ready |= PLATFORM_SOCKET_POLL_READ;
    if (flags & ZCL_SOCKET_EVENT_WRITE) ready |= PLATFORM_SOCKET_POLL_WRITE;
    /* A peer read-side EOF is readable in the legacy poll contract. */
    if ((flags & ZCL_SOCKET_EVENT_HUP) && !(flags & ZCL_SOCKET_EVENT_PEER_EOF))
        ready |= POLLHUP;
    if (flags & ZCL_SOCKET_EVENT_ERR) ready |= POLLERR;
    if (flags & ZCL_SOCKET_EVENT_INVALID) ready |= POLLNVAL;
    return ready;
}

static void apply_readiness(struct mesh_tcp_poll_set *set,
    const zcl_socket_event_token *tokens, const zcl_socket_event *ready, int count)
{
    for (int i = 0; i < count; ++i) {
        size_t slot = ready[i].slot;
        if (slot < set->count && ready[i].token.value == tokens[slot].value)
            set->fds[slot].revents |= mesh_poll_flags(ready[i].flags);
    }
}

static bool poll_turn(const struct mesh_tcp_poll_ops *ops, int timeout_ms,
    zcl_socket_events *events, bool manual)
{
    struct mesh_tcp_poll_set set = {.count = 1};
    poll_lock();
    g_snapshot = &set;
    poll_unlock();
    int64_t deadline_ms = ops->snapshot(&set);
    if (timeout_ms < 0 && deadline_ms >= 0) {
        int64_t remaining = deadline_ms - platform_time_monotonic_ms();
        if (remaining > INT_MAX)
            remaining = INT_MAX;
        timeout_ms = remaining > 0 ? (int)remaining : 0;
    }
    /* Registrations share the lifetime of the snapshot descriptor pins. */
    zcl_socket_event_token tokens[MESH_TCP_POLL_CAP] = {0};
    bool registered = register_snapshot(&set, events, tokens);
    zcl_socket_event ready[ZCL_SOCKET_EVENTS_MAX];
    bool woke = false;
    int error = 0;
#ifdef ZCL_TESTING
    atomic_store(&g_test_wait_armed, registered);
#endif
    int count = registered ? zcl_socket_events_wait(events, ready,
        ZCL_SOCKET_EVENTS_MAX, timeout_ms, &woke, &error) : 0;
#ifdef ZCL_TESTING
    atomic_store(&g_test_wait_armed, false);
#endif
    apply_readiness(&set, tokens, ready, count);
    bool running = manual || process_wake();
    if (running && (woke || count > 0))
        ops->dispatch(&set);
    if (!release_snapshot(&set, events, tokens) || !registered) {
        LOG_ERROR(POLL_TAG, "tunnel socket registration failed");
        return false;
    }
    if (count < 0 && !platform_socket_error_interrupted(error)) {
        LOG_ERROR(POLL_TAG, "tunnel socket wait failed: %d", error);
        return false;
    }
    return running;
}

static void *io_worker(void *arg)
{
    const struct mesh_tcp_poll_ops *ops = arg;
    while (poll_turn(ops, -1, g_events, false))
        ;
    poll_lock();
    g_stopping = true;
    poll_unlock();
    return NULL;
}

bool mesh_tcp_poll_start(const struct mesh_tcp_poll_ops *ops)
{
    poll_lock();
    if (g_started) {
        poll_unlock();
        return false;
    }
    g_stopping = false;
    /* Snapshot registrations live for one wait. Keep add/remove in userspace. */
    g_events = zcl_socket_events_create(MESH_TCP_POLL_CAP, true);
    bool ok = g_events != NULL;
    if (ok) {
        // thread-supervision-ok:single readiness worker stopped by the event wake and joined before service teardown
        ok = thread_registry_spawn("zcl_mesh_tunnel", io_worker, (void *)ops,
                                   &g_thread) == 0;
    }
    g_started = ok;
    if (!ok) {
        g_stopping = true;
        zcl_socket_events_destroy(g_events);
        g_events = NULL;
        LOG_ERROR(POLL_TAG, "could not start tunnel readiness worker");
    }
    poll_unlock();
    return ok;
}

bool mesh_tcp_poll_running(void)
{
    poll_lock();
    bool running = g_started && !g_stopping;
    poll_unlock();
    return running;
}

bool mesh_tcp_poll_stop(void)
{
    poll_lock();
    if (!g_started || g_joining) {
        bool stopped = !g_started;
        poll_unlock();
        return stopped;
    }
    g_joining = true;
    g_stopping = true;
    signal_locked();
    poll_unlock();
    int error = pthread_join(g_thread, NULL);
    poll_lock();
    g_joining = false;
    if (error != 0) {
        poll_unlock();
        LOG_ERROR(POLL_TAG, "tunnel readiness worker join failed: %d", error);
        return false;
    }
    g_started = false;
    zcl_socket_events_destroy(g_events);
    g_events = NULL;
    poll_unlock();
    return true;
}

#ifdef ZCL_TESTING
bool mesh_tcp_poll_test_uses_poll(void)
{
    poll_lock();
    bool ok = g_events && (zcl_socket_events_backend(g_events) == ZCL_SOCKET_EVENTS_POLL ||
                           zcl_socket_events_backend(g_events) == ZCL_SOCKET_EVENTS_WSAPOLL);
    poll_unlock();
    return ok;
}

bool mesh_tcp_poll_test_wait_armed(void)
{
    return atomic_load(&g_test_wait_armed);
}

bool mesh_tcp_poll_test_stopped(void)
{
    poll_lock();
    bool stopped = !g_started && !g_snapshot && !g_events;
    poll_unlock();
    return stopped;
}

void mesh_tcp_poll_test_turn(const struct mesh_tcp_poll_ops *ops)
{
    zcl_socket_events *events = zcl_socket_events_create(MESH_TCP_POLL_CAP, true);
    if (!events)
        return;
    (void)poll_turn(ops, 0, events, true);
    zcl_socket_events_destroy(events);
}

/* The manual fixture owns the only listener and has no running worker. */
void mesh_tcp_poll_test_first_event(const struct mesh_tcp_poll_ops *ops,
                                    short events)
{
    struct mesh_tcp_poll_set set = {.count = 1};
    poll_lock();
    g_snapshot = &set;
    poll_unlock();
    ops->snapshot(&set);
    if (set.count > 1) {
        set.fds[1].revents = events;
        ops->dispatch(&set);
    }
    (void)release_snapshot(&set, NULL, NULL);
}
#endif
