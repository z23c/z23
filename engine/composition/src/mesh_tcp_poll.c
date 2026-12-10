/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: interruptible socket readiness dispatch and descriptor retirement. */

// supervisor-ok:readiness-worker - registry worker blocks in poll and is woken and joined at service shutdown

#include "mesh_tcp_poll.h"
#include "mesh_relay_internal.h"

#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/sync.h"
#include "util/thread_registry.h"

#include <limits.h>

#define POLL_TAG "net.mesh_tunnel"

static zcl_once_t g_poll_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_poll_lock;
static struct mesh_tcp_poll_set *g_snapshot;
static platform_socket_t g_wake[2] = {
    PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID,
};
static pthread_t g_thread;
static bool g_started;
static bool g_stopping;
static bool g_joining;
static bool g_wake_pending;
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
    if (g_wake[1] == PLATFORM_SOCKET_INVALID || g_wake_pending)
        return;
    char byte = 0;
    int n;
    do {
        n = platform_socket_send(g_wake[1], &byte, sizeof(byte));
    } while (n < 0 &&
             platform_socket_error_interrupted(platform_socket_last_error()));
    if (n == 1) {
        g_wake_pending = true;
        return;
    }
    LOG_ERROR(POLL_TAG, "could not signal tunnel readiness worker");
    g_stopping = true;
    (void)platform_socket_shutdown_both(g_wake[1]);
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

static void release_snapshot(struct mesh_tcp_poll_set *set)
{
    poll_lock();
    for (size_t i = 1; i < set->count; i++)
        if (set->retired[i])
            mesh_tcp_socket_close(&set->fds[i].fd);
    g_snapshot = NULL;
    poll_unlock();
}

static bool process_wake(short events)
{
    poll_lock();
    if (events & PLATFORM_SOCKET_POLL_READ) {
        char byte;
        if (platform_socket_receive(g_wake[0], &byte, sizeof(byte)) == 1)
            g_wake_pending = false;
    }
    bool relay_pending = g_relay_pending;
    g_relay_pending = false;
    bool running = !g_stopping && !thread_registry_shutdown_requested() &&
                   !(events & (POLLERR | POLLHUP | POLLNVAL));
    poll_unlock();
    if (relay_pending && running)
        (void)mesh_relay_dispatch_tick();
    return running;
}

static bool poll_turn(const struct mesh_tcp_poll_ops *ops, int timeout_ms)
{
    struct mesh_tcp_poll_set set = {.count = 1};
    poll_lock();
    set.fds[0] = (platform_socket_pollfd){
        .fd = g_wake[0], .events = PLATFORM_SOCKET_POLL_READ,
    };
    g_snapshot = &set;
    poll_unlock();
    int64_t deadline_ms = ops->snapshot(&set);
    if (timeout_ms < 0 && deadline_ms >= 0) {
        int64_t remaining = deadline_ms - platform_time_monotonic_ms();
        if (remaining > INT_MAX)
            remaining = INT_MAX;
        timeout_ms = remaining > 0 ? (int)remaining : 0;
    }
    bool manual = set.fds[0].fd == PLATFORM_SOCKET_INVALID;
    size_t first = manual ? 1u : 0u;
    int count = set.count == first ? 0 :
        platform_socket_poll(set.fds + first, set.count - first, timeout_ms);
    int error = count < 0 ? platform_socket_last_error() : 0;
    bool running = manual || process_wake(set.fds[0].revents);
    if (running && count > 0)
        ops->dispatch(&set);
    release_snapshot(&set);
    if (count < 0 && !platform_socket_error_interrupted(error)) {
        LOG_ERROR(POLL_TAG, "tunnel socket poll failed: %d", error);
        return false;
    }
    return running;
}

static void *io_worker(void *arg)
{
    const struct mesh_tcp_poll_ops *ops = arg;
    while (poll_turn(ops, -1))
        ;
    poll_lock();
    g_stopping = true;
    poll_unlock();
    return NULL;
}

static bool prepare_wake_socket(platform_socket_t fd)
{
#ifdef _WIN32
    if (!platform_socket_set_no_delay(fd, true))
        return false;
#else
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0)
        return false;
#endif
    return platform_socket_set_nonblocking(fd, true);
}

bool mesh_tcp_poll_start(const struct mesh_tcp_poll_ops *ops)
{
    poll_lock();
    if (g_started) {
        poll_unlock();
        return false;
    }
    g_stopping = false;
    g_wake_pending = false;
    bool ok = platform_socket_pair(g_wake) &&
              prepare_wake_socket(g_wake[0]) &&
              prepare_wake_socket(g_wake[1]);
    if (ok) {
        // thread-supervision-ok:single readiness worker stopped by socket wake and joined before service teardown
        ok = thread_registry_spawn("zcl_mesh_tunnel", io_worker, (void *)ops,
                                   &g_thread) == 0;
    }
    g_started = ok;
    if (!ok) {
        g_stopping = true;
        mesh_tcp_socket_close(&g_wake[0]);
        mesh_tcp_socket_close(&g_wake[1]);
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
    mesh_tcp_socket_close(&g_wake[0]);
    mesh_tcp_socket_close(&g_wake[1]);
    poll_unlock();
    return true;
}

#ifdef ZCL_TESTING
bool mesh_tcp_poll_test_stopped(void)
{
    poll_lock();
    bool stopped = !g_started && !g_snapshot &&
                   g_wake[0] == PLATFORM_SOCKET_INVALID &&
                   g_wake[1] == PLATFORM_SOCKET_INVALID;
    poll_unlock();
    return stopped;
}

void mesh_tcp_poll_test_turn(const struct mesh_tcp_poll_ops *ops)
{
    (void)poll_turn(ops, 0);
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
    release_snapshot(&set);
}
#endif
