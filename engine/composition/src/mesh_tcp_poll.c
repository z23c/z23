/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: interruptible socket readiness dispatch and descriptor retirement. */

// supervisor-ok:readiness-worker - registry worker waits for socket events and is woken and joined at shutdown

#include "mesh_tcp_poll.h"
#include "mesh_relay_internal.h"

#include "base/safe_alloc.h"
#include "platform/socket_events.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/sync.h"
#include "util/thread_registry.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#ifdef ZCL_TESTING
#include "mesh_stream_internal.h"
#include <stdatomic.h>
static atomic_bool g_test_wait_armed;
#endif

#define POLL_TAG "net.mesh_tunnel"

static_assert(MESH_TCP_POLL_CAP <= ZCL_SOCKET_EVENTS_MAX);

struct mesh_tcp_poll_reg {
    zcl_socket_event_token token;
    platform_socket_t fd;
    unsigned interests;
    size_t snap_index;
};

struct mesh_tcp_poll_reg_table {
    zcl_socket_events *events;
    struct mesh_tcp_poll_reg slots[MESH_TCP_POLL_CAP];
    struct mesh_tcp_poll_set snapshot;
    bool matched[MESH_TCP_POLL_CAP];
    zcl_socket_event ready[MESH_TCP_POLL_CAP];
#ifdef ZCL_TESTING
    struct mesh_tcp_poll_test_counts calls;
#endif
};

static zcl_once_t g_poll_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_poll_lock;
static struct mesh_tcp_poll_set *g_snapshot;
/* Published and withdrawn under poll_lock by the worker or manual fixture. */
static struct mesh_tcp_poll_reg_table *g_reg_table;
static struct mesh_tcp_poll_reg_table *g_worker_table;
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
    if (g_worker_table && !zcl_socket_events_wake(g_worker_table->events)) {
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
    if (set->count >= MESH_TCP_POLL_CAP) {
        poll_unlock();
        LOG_ERROR(POLL_TAG, "tunnel readiness snapshot full");
        return 0;
    }
    size_t index = set->count++;
    set->fds[index] = (platform_socket_pollfd){.fd = fd, .events = events};
    set->retired[index] = false;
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

static size_t snapshot_index(const struct mesh_tcp_poll_set *set,
                             platform_socket_t fd, size_t hint)
{
    if (!set)
        return 0;
    if (hint > 0 && hint < set->count && set->fds[hint].fd == fd)
        return hint;
    for (size_t i = 1; i < set->count; ++i)
        if (set->fds[i].fd == fd)
            return i;
    return 0;
}

static struct mesh_tcp_poll_reg *find_registration(
    struct mesh_tcp_poll_reg_table *table, platform_socket_t fd)
{
    for (size_t slot = 1; table && slot < MESH_TCP_POLL_CAP; ++slot) {
        struct mesh_tcp_poll_reg *reg = &table->slots[slot];
        if (reg->token.value && reg->fd == fd)
            return reg;
    }
    return NULL;
}

static void remove_registration(struct mesh_tcp_poll_reg_table *table,
                                struct mesh_tcp_poll_reg *reg)
{
#ifdef ZCL_TESTING
    ++table->calls.removes;
    int size = 0;
    if (platform_socket_get_send_buffer(reg->fd, &size) != 0)
        ++table->calls.closed_removes;
#endif
    /* Forced poll removal can fail only if the token is already stale. */
    if (!zcl_socket_events_remove(table->events, reg->token)) {
        LOG_ERROR(POLL_TAG, "stale tunnel socket registration on removal");
        g_stopping = true;
    }
    *reg = (struct mesh_tcp_poll_reg){0};
}

/* Called under poll_lock. During wait, every registration is pinned by the
 * snapshot. An unpinned fd can be unregistered immediately, before reuse. */
static void close_unpinned(platform_socket_t *fd)
{
    struct mesh_tcp_poll_reg *reg = find_registration(g_reg_table, *fd);
    if (reg)
        remove_registration(g_reg_table, reg);
    mesh_tcp_socket_close(fd);
}

void mesh_tcp_poll_retire(platform_socket_t *fd, size_t index)
{
    poll_lock();
    index = snapshot_index(g_snapshot, *fd, index);
    if (index) {
        g_snapshot->retired[index] = true;
        *fd = PLATFORM_SOCKET_INVALID;
    } else {
        close_unpinned(fd);
    }
    signal_locked();
    poll_unlock();
}

static void release_snapshot(struct mesh_tcp_poll_set *set)
{
    poll_lock();
    for (size_t i = 1; i < set->count; ++i)
        if (set->retired[i])
            close_unpinned(&set->fds[i].fd);
    g_snapshot = NULL;
    poll_unlock();
}

static void clear_registrations(struct mesh_tcp_poll_reg_table *table)
{
    for (size_t slot = 1; slot < MESH_TCP_POLL_CAP; ++slot)
        if (table->slots[slot].token.value)
            remove_registration(table, &table->slots[slot]);
    g_reg_table = NULL;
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

static unsigned snapshot_interests(short events)
{
    unsigned interests = 0;
    if (events & PLATFORM_SOCKET_POLL_READ) interests |= ZCL_SOCKET_EVENT_READ;
    if (events & PLATFORM_SOCKET_POLL_WRITE) interests |= ZCL_SOCKET_EVENT_WRITE;
    return interests;
}

static bool update_registration(struct mesh_tcp_poll_reg_table *table,
                                struct mesh_tcp_poll_reg *reg, unsigned interests)
{
    if (reg->interests == interests)
        return true;
#ifdef ZCL_TESTING
    ++table->calls.modifies;
#endif
    if (!zcl_socket_events_modify(table->events, reg->token, interests))
        return false;
    reg->interests = interests;
    return true;
}

static bool reconcile_snapshot(const struct mesh_tcp_poll_set *set,
                               struct mesh_tcp_poll_reg_table *table)
{
    memset(table->matched, 0, set->count * sizeof(table->matched[0]));
    for (size_t slot = 1; slot < MESH_TCP_POLL_CAP; ++slot) {
        struct mesh_tcp_poll_reg *reg = &table->slots[slot];
        if (!reg->token.value)
            continue;
        size_t i = snapshot_index(set, reg->fd, reg->snap_index);
        if (!i) {
            remove_registration(table, reg);
            continue;
        }
        reg->snap_index = i;
        table->matched[i] = true;
        if (!update_registration(table, reg, snapshot_interests(set->fds[i].events)))
            return false;
    }

    size_t slot = 1;
    for (size_t i = 1; i < set->count; ++i) {
        if (table->matched[i])
            continue;
        while (table->slots[slot].token.value)
            ++slot;
        unsigned interests = snapshot_interests(set->fds[i].events);
#ifdef ZCL_TESTING
        ++table->calls.adds;
#endif
        zcl_socket_event_token token =
            zcl_socket_events_add(table->events, slot, set->fds[i].fd, interests);
        if (!token.value)
            return false;
        table->slots[slot++] = (struct mesh_tcp_poll_reg){
            .token = token, .fd = set->fds[i].fd, .interests = interests,
            .snap_index = i,
        };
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
    const struct mesh_tcp_poll_reg_table *table, const zcl_socket_event *ready, int count)
{
    for (int i = 0; i < count; ++i) {
        size_t slot = ready[i].slot;
        if (slot >= MESH_TCP_POLL_CAP)
            continue;
        const struct mesh_tcp_poll_reg *reg = &table->slots[slot];
        if (ready[i].token.value == reg->token.value)
            set->fds[reg->snap_index].revents |= mesh_poll_flags(ready[i].flags);
    }
}

static bool poll_turn(const struct mesh_tcp_poll_ops *ops, int timeout_ms,
    struct mesh_tcp_poll_reg_table *table, bool manual)
{
    struct mesh_tcp_poll_set *set = &table->snapshot;
    set->count = 1;
    poll_lock();
    g_reg_table = table;
    g_snapshot = set;
    poll_unlock();
    int64_t deadline_ms = ops->snapshot(set);
    if (timeout_ms < 0 && deadline_ms >= 0) {
        int64_t remaining = deadline_ms - platform_time_monotonic_ms();
        if (remaining > INT_MAX)
            remaining = INT_MAX;
        timeout_ms = remaining > 0 ? (int)remaining : 0;
    }
    poll_lock();
    bool registered = reconcile_snapshot(set, table);
    poll_unlock();
    bool woke = false;
    int error = 0;
#ifdef ZCL_TESTING
    atomic_store(&g_test_wait_armed, registered);
#endif
    int count = registered ? zcl_socket_events_wait(table->events, table->ready,
        MESH_TCP_POLL_CAP, timeout_ms, &woke, &error) : 0;
#ifdef ZCL_TESTING
    atomic_store(&g_test_wait_armed, false);
#endif
    apply_readiness(set, table, table->ready, count);
    bool running = manual || process_wake();
    if (running && (woke || count > 0))
        ops->dispatch(set);
    release_snapshot(set);
    if (!registered) {
        LOG_ERROR(POLL_TAG, "tunnel socket registration failed");
        return false;
    }
    if (count < 0 && !platform_socket_error_interrupted(error)) {
        LOG_ERROR(POLL_TAG, "tunnel socket wait failed: %d", error);
        return false;
    }
    return running;
}

static struct mesh_tcp_poll_reg_table *create_reg_table(void)
{
    struct mesh_tcp_poll_reg_table *table =
        zcl_calloc(1, sizeof(*table), "mesh-tcp-poll-table");
    if (!table)
        return NULL;
    table->events = zcl_socket_events_create(MESH_TCP_POLL_CAP, true);
    if (table->events)
        return table;
    free(table);
    return NULL;
}

static void destroy_reg_table(struct mesh_tcp_poll_reg_table *table)
{
    if (table) {
        zcl_socket_events_destroy(table->events);
        free(table);
    }
}

static void *io_worker(void *arg)
{
    const struct mesh_tcp_poll_ops *ops = arg;
    struct mesh_tcp_poll_reg_table *table = g_worker_table;
    while (poll_turn(ops, -1, table, false))
        ;
    poll_lock();
    clear_registrations(table);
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
    g_worker_table = create_reg_table();
    bool ok = g_worker_table != NULL;
    if (ok) {
        // thread-supervision-ok:single readiness worker stopped by the event wake and joined before service teardown
        ok = thread_registry_spawn("zcl_mesh_tunnel", io_worker, (void *)ops,
                                   &g_thread) == 0;
    }
    g_started = ok;
    if (!ok) {
        g_stopping = true;
        destroy_reg_table(g_worker_table);
        g_worker_table = NULL;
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
    destroy_reg_table(g_worker_table);
    g_worker_table = NULL;
    poll_unlock();
    return true;
}

#ifdef ZCL_TESTING
bool mesh_tcp_poll_test_uses_poll(void)
{
    poll_lock();
    zcl_socket_events *events = g_worker_table ? g_worker_table->events : NULL;
    bool ok = events && (zcl_socket_events_backend(events) == ZCL_SOCKET_EVENTS_POLL ||
                         zcl_socket_events_backend(events) == ZCL_SOCKET_EVENTS_WSAPOLL);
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
    bool stopped = !g_started && !g_snapshot && !g_reg_table && !g_worker_table;
    poll_unlock();
    return stopped;
}

uint64_t mesh_tcp_poll_test_registration(platform_socket_t fd,
                                         struct mesh_tcp_poll_test_counts *calls)
{
    poll_lock();
    struct mesh_tcp_poll_reg *reg = find_registration(g_reg_table, fd);
    if (calls)
        *calls = g_reg_table ? g_reg_table->calls : (struct mesh_tcp_poll_test_counts){0};
    uint64_t token = reg ? reg->token.value : 0;
    poll_unlock();
    return token;
}

bool mesh_tcp_poll_test_turns(const struct mesh_tcp_poll_ops *ops, unsigned turns,
                             void (*between)(unsigned))
{
    struct mesh_tcp_poll_reg_table *table = create_reg_table();
    if (!table)
        return false;
    bool ok = true;
    for (unsigned turn = 0; ok && turn < turns; ++turn) {
        ok = poll_turn(ops, 0, table, true);
        if (ok && between)
            between(turn);
    }
    poll_lock();
    clear_registrations(table);
    destroy_reg_table(table);
    poll_unlock();
    return ok;
}

void mesh_tcp_poll_test_turn(const struct mesh_tcp_poll_ops *ops)
{
    (void)mesh_tcp_poll_test_turns(ops, 1, NULL);
}

/* The manual fixture owns the only listener and has no running worker. */
void mesh_tcp_poll_test_first_event(const struct mesh_tcp_poll_ops *ops,
                                    short events)
{
    struct mesh_tcp_poll_set *set = zcl_calloc(1, sizeof(*set), "mesh-tcp-poll-snapshot");
    if (!set)
        return;
    set->count = 1;
    poll_lock();
    g_snapshot = set;
    poll_unlock();
    ops->snapshot(set);
    if (set->count > 1) {
        set->fds[1].revents = events;
        ops->dispatch(set);
    }
    release_snapshot(set);
    free(set);
}
#endif
