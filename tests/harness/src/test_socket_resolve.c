/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: proves platform_socket_resolve_ip() returns IPv4-mapped IPv6
 * bytes for a dotted quad, native bytes for ::1, resolves localhost, and
 * refuses a malformed hostname.
 *
 * Rehomed from tools/tests/test_socket_resolve.c, which only ever ran when a
 * human invoked tools/scripts/winacceptance.sh by hand. As a registered
 * group it executes on every suite run. The probe body below is the original
 * program verbatim; its distinct non-zero returns still name the step that
 * broke. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef Z23_SOCKET_SIGPIPE_STANDALONE
#include "test/test_core.h"

#include "net/netbase.h"
#include "platform/socket_events.h"
#include "platform/time_compat.h"

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#endif
#include "platform/socket_compat.h"

#include <string.h>

#if !defined(_WIN32)
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__APPLE__)
static int socket_nosigpipe_enabled(platform_socket_t socket)
{
    int enabled = 0;
    socklen_t size = sizeof(enabled);
    return getsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &enabled, &size) == 0 &&
           size == sizeof(enabled) && enabled == 1;
}

static int socket_nosigpipe_open_probe(void)
{
    platform_socket_t tcp = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    platform_socket_t udp = platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, false);
    int ok = tcp != PLATFORM_SOCKET_INVALID && udp != PLATFORM_SOCKET_INVALID &&
             socket_nosigpipe_enabled(tcp) && socket_nosigpipe_enabled(udp);
    if (tcp != PLATFORM_SOCKET_INVALID) platform_socket_close(tcp);
    if (udp != PLATFORM_SOCKET_INVALID) platform_socket_close(udp);
    return ok;
}

static void socket_close_if_valid(platform_socket_t socket)
{
    if (socket != PLATFORM_SOCKET_INVALID) platform_socket_close(socket);
}

static int socket_nosigpipe_accept_probe(void)
{
    platform_socket_t listener = PLATFORM_SOCKET_INVALID;
    platform_socket_t client = PLATFORM_SOCKET_INVALID;
    platform_socket_t accepted = PLATFORM_SOCKET_INVALID;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) return 0;
    size_t size = sizeof(address);
    int ok = 0;
    listener = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (listener == PLATFORM_SOCKET_INVALID || !socket_nosigpipe_enabled(listener) ||
        platform_socket_bind(listener, (struct sockaddr *)&address, size) != 0 ||
        platform_socket_local_address(listener, (struct sockaddr *)&address, &size) != 0 ||
        platform_socket_listen(listener, 1) != 0) goto done;
    client = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (client == PLATFORM_SOCKET_INVALID || !socket_nosigpipe_enabled(client) ||
        connect(client, (struct sockaddr *)&address, (socklen_t)size) != 0) goto done;
    size = sizeof(address);
    accepted = platform_socket_accept(listener, (struct sockaddr *)&address, &size);
    ok = accepted != PLATFORM_SOCKET_INVALID && socket_nosigpipe_enabled(accepted);
done:
    socket_close_if_valid(accepted);
    socket_close_if_valid(client);
    socket_close_if_valid(listener);
    return ok;
}
#endif

static int socket_sigpipe_setup(void)
{
    sigset_t signals;
    return signal(SIGPIPE, SIG_DFL) != SIG_ERR && sigemptyset(&signals) == 0 &&
           sigaddset(&signals, SIGPIPE) == 0 &&
           sigprocmask(SIG_UNBLOCK, &signals, NULL) == 0;
}

static int socket_sigpipe_sends(platform_socket_t socket)
{
#if defined(__APPLE__)
    /* Modern Darwin SDKs also expose MSG_NOSIGNAL. A flags-zero send proves
     * the socket option itself protects callers that cannot use that flag. */
    errno = 0;
    if (send(socket, "x", 1, 0) != -1 || errno != EPIPE) return 11;
#endif
    errno = 0;
    if (platform_socket_send(socket, "x", 1) != -1 || errno != EPIPE) return 6;
    errno = 0;
    if (platform_socket_send_nonblocking(socket, "x", 1) != -1 || errno != EPIPE) return 7;
    errno = 0;
    if (platform_socket_send_all(socket, "x", 1) || errno != EPIPE) return 8;
    return 0;
}

static int socket_sigpipe_child(void)
{
    platform_socket_t pair[2];
    if (!socket_sigpipe_setup()) return 1;
    alarm(5);
#if defined(__APPLE__)
    if (!socket_nosigpipe_open_probe() || !socket_nosigpipe_accept_probe()) return 2;
#endif
    if (!platform_socket_pair(pair)) return 3;
#if defined(__APPLE__)
    if (!socket_nosigpipe_enabled(pair[0]) || !socket_nosigpipe_enabled(pair[1]))
        return 4;
#endif
    if (platform_socket_close(pair[1]) != 0) return 5;
    int result = socket_sigpipe_sends(pair[0]);
    if (platform_socket_close(pair[0]) != 0 && result == 0) return 9;
    return result;
}

static int socket_sigpipe_probe(void)
{
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) _exit(socket_sigpipe_child());
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return 2;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 10;
}
#endif

#ifdef Z23_SOCKET_SIGPIPE_STANDALONE
int main(void)
{
#if !defined(_WIN32)
    return socket_sigpipe_probe();
#else
    return 0;
#endif
}
#else

static int socket_resolve_probe(void)
{
    uint8_t address[16];
    static const uint8_t mapped_prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (!platform_socket_resolve_ip("127.0.0.1", address) ||
        memcmp(address, mapped_prefix, sizeof(mapped_prefix)) != 0 ||
        address[12] != 127 || address[13] != 0 || address[14] != 0 ||
        address[15] != 1)
        return 1;
    if (!platform_socket_resolve_ip("::1", address) || address[15] != 1)
        return 2;
    for (size_t i = 0; i < 15; i++)
        if (address[i] != 0)
            return 3;
    if (!platform_socket_resolve_ip("localhost", address))
        return 4;
    if (platform_socket_resolve_ip("invalid host name []", address))
        return 5;
    return 0;
}

static int socket_resolve_addresses_test(void)
{
    int failures = 0;
    TEST("socket resolver: bounded numeric results preserve mapped and native addresses") {
        uint8_t addresses[2][16];
        static const uint8_t mapped[16] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1};
        static const uint8_t loopback[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        size_t count = 99;
        memset(addresses, 0xa5, sizeof(addresses));
        ASSERT(platform_socket_resolve_addresses("127.0.0.1", false, addresses, 1, &count));
        ASSERT_EQ(count, 1);
        ASSERT(memcmp(addresses[0], mapped, sizeof(mapped)) == 0);
        ASSERT_EQ(addresses[1][0], 0xa5);
        ASSERT(platform_socket_resolve_addresses("::1", false, addresses, 1, &count));
        ASSERT_EQ(count, 1);
        ASSERT(memcmp(addresses[0], loopback, sizeof(loopback)) == 0);
        count = 99;
        ASSERT(!platform_socket_resolve_addresses("127.0.0.1", false, addresses, 0, &count));
        ASSERT_EQ(count, 0);
        count = 99;
        ASSERT(!platform_socket_resolve_addresses("invalid host name []", false, addresses, 2, &count));
        ASSERT_EQ(count, 0);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int socket_sigpipe_test(void)
{
    int failures = 0;
    TEST("socket sends survive a closed peer with SIGPIPE enabled") {
        ASSERT_EQ(socket_sigpipe_probe(), 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static void test_socket_close(platform_socket_t sock)
{
    if (sock != PLATFORM_SOCKET_INVALID)
        platform_socket_close(sock);
}

static platform_socket_t bind_test_socket(int type, bool nonblocking,
                                          zcl_socket_endpoint *endpoint)
{
    platform_socket_t sock = platform_socket_open(AF_INET, type, 0, true, nonblocking);
    if (sock == PLATFORM_SOCKET_INVALID)
        return sock;
    struct sockaddr_in address = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    endpoint->len = sizeof(endpoint->address);
    if (platform_socket_bind(sock, (const struct sockaddr *)&address, sizeof(address)) == 0 &&
        platform_socket_local_address(sock, (struct sockaddr *)&endpoint->address,
                                      &endpoint->len) == 0)
        return sock;
    test_socket_close(sock);
    return PLATFORM_SOCKET_INVALID;
}

static bool loopback_tcp_pair(platform_socket_t pair[2])
{
    zcl_socket_endpoint endpoint;
    platform_socket_t listener = bind_test_socket(SOCK_STREAM, false, &endpoint);
    if (listener == PLATFORM_SOCKET_INVALID)
        return false;
    bool ok = false;
    if (platform_socket_listen(listener, 1) == 0) {
        pair[0] = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
        if (pair[0] != PLATFORM_SOCKET_INVALID &&
            platform_socket_connect(pair[0], (const struct sockaddr *)&endpoint.address,
                                    endpoint.len) == 0) {
            struct sockaddr_storage peer;
            size_t peer_len = sizeof(peer);
            pair[1] = platform_socket_accept(listener, (struct sockaddr *)&peer, &peer_len);
            ok = pair[1] != PLATFORM_SOCKET_INVALID &&
                 platform_socket_set_nonblocking(pair[0], true) &&
                 platform_socket_set_nonblocking(pair[1], true);
        }
    }
    test_socket_close(listener);
    return ok;
}

static int socket_vector_test(void)
{
    int failures = 0;
    platform_socket_t pair[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    static unsigned char first[1u << 19], second[1u << 19];
    static unsigned char output[sizeof(first) + sizeof(second) + 2];
    TEST("socket vectors: TCP partial progress, scatter integrity and EOF") {
        ASSERT(loopback_tcp_pair(pair));
        ASSERT_EQ(platform_socket_set_send_buffer(pair[0], 4096), 0);
        for (size_t i = 0; i < sizeof(first); ++i) {
            first[i] = (unsigned char)(i ^ (i >> 8));
            second[i] = (unsigned char)~first[i];
        }
        memset(output, 0xa5, sizeof(output));
        const zcl_iovec_ro send[] = {{first, sizeof(first)}, {NULL, 0}, {second, sizeof(second)}};
        const zcl_iovec_rw recv[] = {{output + 1, 13}, {output + 14, sizeof(output) - 15}};
        zcl_iov_cursor tx = {0}, rx = {0};
        zcl_sock_io_result io = zcl_sock_recvv(pair[1], recv, 2, &rx);
        ASSERT_EQ(io.status, ZCL_SOCK_WOULD_BLOCK);
        ASSERT_EQ(rx.index, 0);
        ASSERT_EQ(rx.offset, 0);
        const zcl_iovec_ro overflow[] = {{first, INT_MAX}, {second, 1}};
        ASSERT_EQ(zcl_sock_sendv(pair[0], overflow, 2, &tx).status, ZCL_SOCK_ERR);
        io = zcl_sock_sendv(pair[0], send, 3, &tx);
        ASSERT_EQ(io.status, ZCL_SOCK_OK);
        ASSERT(io.count > 0 && io.count < sizeof(first) + sizeof(second));
        ASSERT_EQ(tx.index, 0);
        ASSERT_EQ(tx.offset, io.count);
        int64_t deadline = platform_time_monotonic_ms() + 5000;
        while (rx.index < 2) {
            ASSERT(platform_time_monotonic_ms() < deadline);
            if (tx.index < 3) {
                io = zcl_sock_sendv(pair[0], send, 3, &tx);
                ASSERT(io.status == ZCL_SOCK_OK || io.status == ZCL_SOCK_WOULD_BLOCK);
            }
            io = zcl_sock_recvv(pair[1], recv, 2, &rx);
            ASSERT(io.status == ZCL_SOCK_OK || io.status == ZCL_SOCK_WOULD_BLOCK);
            if (io.status == ZCL_SOCK_WOULD_BLOCK)
                ASSERT(platform_socket_wait_readable(pair[1], 20) >= 0);
        }
        ASSERT_EQ(tx.index, 3);
        ASSERT_EQ(output[0], 0xa5);
        ASSERT_EQ(output[sizeof(output) - 1], 0xa5);
        ASSERT(memcmp(output + 1, first, sizeof(first)) == 0);
        ASSERT(memcmp(output + 1 + sizeof(first), second, sizeof(second)) == 0);
        test_socket_close(pair[0]);
        pair[0] = PLATFORM_SOCKET_INVALID;
        ASSERT(platform_socket_wait_readable(pair[1], 1000) > 0);
        rx = (zcl_iov_cursor){0};
        ASSERT_EQ(zcl_sock_recvv(pair[1], recv, 2, &rx).status, ZCL_SOCK_CLOSED);
        ASSERT_EQ(rx.index, 0);
        ASSERT_EQ(rx.offset, 0);
        PASS();
    } _test_next:;
    test_socket_close(pair[0]);
    test_socket_close(pair[1]);
    return failures;
}

static int socket_batch_test(void)
{
    int failures = 0;
    platform_socket_t sender = PLATFORM_SOCKET_INVALID, receiver = PLATFORM_SOCKET_INVALID;
    TEST("socket batches: UDP 1/4/8/16, empty, truncated and exact prefix") {
        zcl_socket_endpoint source, destination;
        sender = bind_test_socket(SOCK_DGRAM, true, &source);
        receiver = bind_test_socket(SOCK_DGRAM, true, &destination);
        ASSERT(sender != PLATFORM_SOCKET_INVALID && receiver != PLATFORM_SOCKET_INVALID);
        const size_t sizes[] = {1, 4, 8, 16};
        for (size_t j = 0; j < sizeof(sizes) / sizeof(sizes[0]); ++j) {
            size_t count = sizes[j];
            unsigned char payload[ZCL_SOCKET_BATCH_MAX], received[ZCL_SOCKET_BATCH_MAX];
            zcl_iovec_ro send_spans[ZCL_SOCKET_BATCH_MAX];
            zcl_iovec_rw recv_spans[ZCL_SOCKET_BATCH_MAX];
            zcl_socket_send_datagram sends[ZCL_SOCKET_BATCH_MAX];
            zcl_socket_recv_datagram recvs[ZCL_SOCKET_BATCH_MAX];
            for (size_t i = 0; i < count; ++i) {
                payload[i] = (unsigned char)(i + 17);
                send_spans[i] = (zcl_iovec_ro){&payload[i], 1};
                recv_spans[i] = (zcl_iovec_rw){&received[i], 1};
                sends[i] = (zcl_socket_send_datagram){
                    .iov = &send_spans[i], .iov_count = i != 0, .endpoint = destination,
                };
                recvs[i] = (zcl_socket_recv_datagram){.iov = &recv_spans[i], .iov_count = 1};
            }
            zcl_sock_io_result io = zcl_sock_sendmmsg(sender, sends, count);
            ASSERT_EQ(io.status, ZCL_SOCK_OK);
            ASSERT_EQ(io.count, count);
            ASSERT(platform_socket_wait_readable(receiver, 1000) > 0);
            io = zcl_sock_recvmmsg(receiver, recvs, count);
            ASSERT_EQ(io.status, ZCL_SOCK_OK);
            ASSERT_EQ(io.count, count);
            for (size_t i = 0; i < count; ++i) {
                ASSERT_EQ(sends[i].result.bytes, i != 0);
                ASSERT_EQ(sends[i].result.status, ZCL_SOCK_OK);
                ASSERT_EQ(recvs[i].result.status, ZCL_SOCK_OK);
                ASSERT_EQ(recvs[i].result.bytes, i != 0);
                ASSERT_EQ(recvs[i].result.flags, 0);
                ASSERT_EQ(recvs[i].endpoint.len, source.len);
                const struct sockaddr_in *from = (const struct sockaddr_in *)&recvs[i].endpoint.address;
                const struct sockaddr_in *expected = (const struct sockaddr_in *)&source.address;
                ASSERT_EQ(from->sin_family, AF_INET);
                ASSERT_EQ(from->sin_port, expected->sin_port);
                ASSERT_EQ(from->sin_addr.s_addr, expected->sin_addr.s_addr);
                if (i != 0) ASSERT_EQ(received[i], payload[i]);
            }
        }
        char tiny = 0;
        const zcl_iovec_ro payload[] = {{"a", 1}, {"bc", 2}};
        const zcl_iovec_rw buffer = {&tiny, 1};
        zcl_socket_send_datagram packet = {.iov = payload, .iov_count = 2, .endpoint = destination};
        zcl_socket_recv_datagram inbox[2] = {{.iov = &buffer, .iov_count = 1}, {0}};
        ASSERT_EQ(zcl_sock_sendmmsg(sender, &packet, 1).count, 1);
        ASSERT(platform_socket_wait_readable(receiver, 1000) > 0);
        zcl_sock_io_result io = zcl_sock_recvmmsg(receiver, inbox, 2);
        ASSERT_EQ(io.count, 1);
#if defined(__linux__)
        ASSERT_EQ(io.status, ZCL_SOCK_SHORT_BATCH);
        ASSERT_EQ(inbox[1].result.status, ZCL_SOCK_NOT_ATTEMPTED);
#else
        ASSERT_EQ(io.status, ZCL_SOCK_WOULD_BLOCK);
        ASSERT_EQ(inbox[1].result.status, ZCL_SOCK_WOULD_BLOCK);
#endif
        ASSERT_EQ(inbox[0].result.status, ZCL_SOCK_TRUNCATED);
        ASSERT_EQ(inbox[0].result.flags, ZCL_SOCK_DGRAM_TRUNCATED);
        ASSERT_EQ(inbox[0].result.bytes, 1);
        ASSERT_EQ(tiny, 'a');
        io = zcl_sock_recvmmsg(receiver, inbox, 1);
        ASSERT_EQ(io.count, 0);
        ASSERT_EQ(io.status, ZCL_SOCK_WOULD_BLOCK);
        ASSERT(platform_socket_error_would_block(io.native_error));

        static char oversized[65536];
        const zcl_iovec_ro too_large = {oversized, sizeof(oversized)};
        zcl_socket_send_datagram prefix[] = {
            {.endpoint = destination},
            {.iov = &too_large, .iov_count = 1, .endpoint = destination},
            {.endpoint = destination},
        };
        io = zcl_sock_sendmmsg(sender, prefix, 3);
        ASSERT_EQ(io.count, 1);
#if defined(__linux__)
        ASSERT_EQ(io.status, ZCL_SOCK_SHORT_BATCH);
#else
        ASSERT_EQ(io.status, ZCL_SOCK_ERR);
#endif
        ASSERT_EQ(prefix[0].result.status, ZCL_SOCK_OK);
        ASSERT_EQ(prefix[2].result.status, ZCL_SOCK_NOT_ATTEMPTED);
        ASSERT(platform_socket_wait_readable(receiver, 1000) > 0);
        ASSERT_EQ(zcl_sock_recvmmsg(receiver, inbox, 1).count, 1);
        ASSERT_EQ(inbox[0].result.status, ZCL_SOCK_OK);
        ASSERT_EQ(inbox[0].result.bytes, 0);
        ASSERT_EQ(zcl_sock_recvmmsg(receiver, inbox, 1).status, ZCL_SOCK_WOULD_BLOCK);
        PASS();
    } _test_next:;
    test_socket_close(sender);
    test_socket_close(receiver);
    return failures;
}

struct socket_waker {
    zcl_socket_events *events;
    atomic_bool *start;
    atomic_uint completed;
    atomic_bool failed;
};

static void *socket_test_waker(void *arg)
{
    struct socket_waker *waker = arg;
    while (!atomic_load_explicit(waker->start, memory_order_acquire))
        ;
    for (unsigned i = 1; i <= 500; ++i) {
        atomic_store_explicit(&waker->completed, i, memory_order_release);
        if (!zcl_socket_events_wake(waker->events)) {
            atomic_store(&waker->failed, true);
            break;
        }
    }
    return NULL;
}

#if defined(__APPLE__)
static int socket_kqueue_batch_test(void)
{
    int failures = 0;
    zcl_socket_events *events = NULL;
    platform_socket_t pair[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    TEST("kqueue: a failed change preserves adjacent filters and a queued wake") {
        events = zcl_socket_events_create(3, false);
        ASSERT(events && zcl_socket_events_backend(events) == ZCL_SOCKET_EVENTS_KQUEUE);
        ASSERT(platform_socket_pair(pair));
        unsigned both = ZCL_SOCKET_EVENT_READ | ZCL_SOCKET_EVENT_WRITE;
        zcl_socket_event_token first = zcl_socket_events_add(events, 0, pair[0], both);
        zcl_socket_event_token bad = zcl_socket_events_add(events, 1, INT_MAX, both);
        zcl_socket_event_token last = zcl_socket_events_add(events, 2, pair[1], ZCL_SOCKET_EVENT_WRITE);
        ASSERT(first.value && bad.value && last.value);
        ASSERT_EQ(platform_socket_send(pair[1], "x", 1), 1);
        ASSERT(zcl_socket_events_wake(events));
        zcl_socket_event ready[4];
        bool woke;
        int error;
        ASSERT_EQ(zcl_socket_events_wait(events, ready, 4, 0, &woke, &error), -1);
        ASSERT(error == EBADF && !woke);
        ASSERT(!zcl_socket_events_current(events, bad));
        ASSERT(zcl_socket_events_current(events, first));
        ASSERT(zcl_socket_events_current(events, last));
        ASSERT_EQ(zcl_socket_events_wait(events, ready, 4, 1000, &woke, &error), 3);
        ASSERT(woke && !error);
        unsigned flags[3] = {0};
        for (size_t i = 0; i < 3; ++i) {
            ASSERT(ready[i].slot < 3 && zcl_socket_events_current(events, ready[i].token));
            flags[ready[i].slot] |= ready[i].flags;
        }
        ASSERT_EQ(flags[0], both);
        ASSERT_EQ(flags[2], ZCL_SOCKET_EVENT_WRITE);
        ASSERT(zcl_socket_events_remove(events, first));
        ASSERT(zcl_socket_events_remove(events, last));
        zcl_socket_event_token next = zcl_socket_events_add(events, 1, pair[0], ZCL_SOCKET_EVENT_READ);
        ASSERT(next.value);
        ASSERT_EQ(zcl_socket_events_wait(events, ready, 4, 0, &woke, &error), 1);
        ASSERT(ready[0].token.value == next.value && ready[0].flags == ZCL_SOCKET_EVENT_READ);
        PASS();
    } _test_next:;
    zcl_socket_events_destroy(events);
    test_socket_close(pair[0]);
    test_socket_close(pair[1]);
    return failures;
}
#endif

static int socket_events_test(bool force_poll)
{
    int failures = 0;
    zcl_socket_events *events = NULL;
    platform_socket_t pair[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    platform_socket_t extra[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    TEST("socket events: duplicate refusal, bounded readiness, final bytes and generations") {
        events = zcl_socket_events_create(2, force_poll);
        ASSERT(events);
#if defined(__linux__)
        ASSERT_EQ(zcl_socket_events_backend(events),
                  force_poll ? ZCL_SOCKET_EVENTS_POLL : ZCL_SOCKET_EVENTS_EPOLL);
#elif defined(__APPLE__)
        ASSERT_EQ(zcl_socket_events_backend(events),
                  force_poll ? ZCL_SOCKET_EVENTS_POLL : ZCL_SOCKET_EVENTS_KQUEUE);
#endif
        ASSERT(loopback_tcp_pair(pair));
        ASSERT(loopback_tcp_pair(extra));
        zcl_socket_event_token first = zcl_socket_events_add(events, 0, pair[1],
            ZCL_SOCKET_EVENT_READ | ZCL_SOCKET_EVENT_WRITE);
        ASSERT(first.value);
        ASSERT_EQ(zcl_socket_events_add(events, 1, pair[1], ZCL_SOCKET_EVENT_WRITE).value, 0);
        zcl_socket_event_token second = zcl_socket_events_add(events, 1, extra[1],
            ZCL_SOCKET_EVENT_WRITE);
        ASSERT(second.value);
        bool woke;
        int error;
        zcl_socket_event ready[2];
        unsigned seen = 0;
        for (unsigned i = 0; i < 4 && seen != 3; ++i) {
            ASSERT_EQ(zcl_socket_events_wait(events, ready, 1, 1000, &woke, &error), 1);
            ASSERT(!woke && !error);
            ASSERT(ready[0].flags & ZCL_SOCKET_EVENT_WRITE);
            ASSERT(zcl_socket_events_current(events, ready[0].token));
            ASSERT(ready[0].slot < 2);
            seen |= 1u << ready[0].slot;
        }
        ASSERT_EQ(seen, 3);
        ASSERT(zcl_socket_events_remove(events, first));
        ASSERT(zcl_socket_events_remove(events, second));
        zcl_socket_event_token next = zcl_socket_events_add(events, 0, pair[1], ZCL_SOCKET_EVENT_READ);
        ASSERT(next.value && next.value != first.value);
        ASSERT(!zcl_socket_events_current(events, first));
        ASSERT(!zcl_socket_events_remove(events, first));
        ASSERT_EQ(zcl_socket_events_wait(events, ready, 2, 0, &woke, &error), 0);
        ASSERT(!woke && !error);
        ASSERT_EQ(platform_socket_send(pair[0], "end", 3), 3);
#ifdef _WIN32
        ASSERT_EQ(shutdown(pair[0], SD_SEND), 0);
#else
        ASSERT_EQ(shutdown(pair[0], SHUT_WR), 0);
#endif
        unsigned flags = 0;
        int64_t deadline = platform_time_monotonic_ms() + 1000;
        do {
            ASSERT_EQ(zcl_socket_events_wait(events, ready, 2, 1000, &woke, &error), 1);
            ASSERT_EQ(ready[0].token.value, next.value);
            flags = ready[0].flags;
            if (flags & ZCL_SOCKET_EVENT_HUP) break;
#if !defined(__linux__)
            if (zcl_socket_events_backend(events) != ZCL_SOCKET_EVENTS_KQUEUE) break;
#endif
        } while (platform_time_monotonic_ms() < deadline);
#if defined(__linux__)
        ASSERT(flags & ZCL_SOCKET_EVENT_HUP);
#else
        if (zcl_socket_events_backend(events) == ZCL_SOCKET_EVENTS_KQUEUE)
            ASSERT(flags & ZCL_SOCKET_EVENT_HUP);
#endif
        ASSERT(flags & ZCL_SOCKET_EVENT_READ);
        char tail[3];
        ASSERT_EQ(platform_socket_receive(pair[1], tail, sizeof(tail)), 3);
        ASSERT(memcmp(tail, "end", 3) == 0);
        ASSERT(zcl_socket_events_remove(events, next));
        PASS();
    } _test_next:;
    zcl_socket_events_destroy(events);
    for (size_t i = 0; i < 2; ++i) {
        test_socket_close(pair[i]);
        test_socket_close(extra[i]);
    }
    return failures;
}

static int socket_wake_test(bool force_poll)
{
    int failures = 0;
    zcl_socket_events *events = NULL;
    atomic_bool start = false;
    struct socket_waker wakers[2] = {0};
    pthread_t threads[2];
    size_t started = 0;
    TEST("socket events: coalesced and concurrent wake") {
        events = zcl_socket_events_create(2, force_poll);
        ASSERT(events);
        bool woke;
        int error;
        zcl_socket_event ready[2];
        for (size_t i = 0; i < 100; ++i)
            ASSERT(zcl_socket_events_wake(events));
        ASSERT_EQ(zcl_socket_events_wait(events, ready, 2, 1000, &woke, &error), 0);
        ASSERT(woke);
        ASSERT_EQ(zcl_socket_events_wait(events, ready, 2, 0, &woke, &error), 0);
        ASSERT(!woke);
        for (size_t i = 0; i < 2; ++i) {
            wakers[i].events = events;
            wakers[i].start = &start;
            // thread-supervision-ok: test fixture joins both producers before teardown
            ASSERT_EQ(pthread_create(&threads[i], NULL, socket_test_waker, &wakers[i]), 0);
            ++started;
        }
        atomic_store_explicit(&start, true, memory_order_release);
        int64_t deadline = platform_time_monotonic_ms() + 5000;
        do {
            ASSERT(platform_time_monotonic_ms() < deadline);
            ASSERT_EQ(zcl_socket_events_wait(events, ready, 2, 1000, &woke, &error), 0);
            ASSERT(woke);
        } while (atomic_load_explicit(&wakers[0].completed, memory_order_acquire) != 500 ||
                 atomic_load_explicit(&wakers[1].completed, memory_order_acquire) != 500);
        PASS();
    } _test_next:;
    atomic_store_explicit(&start, true, memory_order_release);
    for (size_t i = 0; i < started; ++i) {
        if (pthread_join(threads[i], NULL) != 0 || atomic_load(&wakers[i].failed))
            ++failures;
    }
    zcl_socket_events_destroy(events);
    return failures;
}

#ifndef _WIN32
struct live_waker {
    zcl_socket_events *events;
    atomic_int consumed;
    atomic_bool paused;
};

enum { live_burst = 128, live_end = live_burst + 64 };

static void *socket_live_waker(void *arg)
{
    struct live_waker *w = arg;
    int n;
    while ((n = atomic_load(&w->consumed)) >= 0 && n < live_burst) {
        if (!zcl_socket_events_wake(w->events))
            return arg;
    }
    atomic_store(&w->paused, true);
    /* After the burst, issue exactly one wake per consumer acknowledgement. */
    for (int i = live_burst + 1; i <= live_end; ++i) {
        while (atomic_load(&w->consumed) < i) {
            if (atomic_load(&w->consumed) < 0)
                return arg;
        }
        if (!zcl_socket_events_wake(w->events))
            return arg;
    }
    return NULL;
}

static int socket_live_wake_test(bool force_poll)
{
    int failures = 0;
    struct live_waker w = {.events = zcl_socket_events_create(1, force_poll)};
    pthread_t thread;
    bool started = false;
    TEST("socket events: consume live burst then acknowledge individual wakes") {
        ASSERT(w.events);
        // thread-supervision-ok: negative acknowledgement stops the producer on failure
        ASSERT_EQ(pthread_create(&thread, NULL, socket_live_waker, &w), 0);
        started = true;
        zcl_socket_event ready;
        bool woke;
        int error;
        for (int i = 1; i <= live_burst; ++i) {
            ASSERT_EQ(zcl_socket_events_wait(w.events, &ready, 1, 1000, &woke, &error), 0);
            ASSERT(woke && !error);
            atomic_store(&w.consumed, i);
        }
        int64_t deadline = platform_time_monotonic_ms() + 1000;
        while (!atomic_load(&w.paused))
            ASSERT(platform_time_monotonic_ms() < deadline);
        /* Drain any last coalesced wake so it cannot mask a lost follow-up. */
        ASSERT_EQ(zcl_socket_events_wait(w.events, &ready, 1, 0, &woke, &error), 0);
        ASSERT(!error);
        for (int i = live_burst + 1; i <= live_end; ++i) {
            atomic_store(&w.consumed, i);
            ASSERT_EQ(zcl_socket_events_wait(w.events, &ready, 1, 1000, &woke, &error), 0);
            ASSERT(woke && !error);
        }
        ASSERT_EQ(zcl_socket_events_wait(w.events, &ready, 1, 0, &woke, &error), 0);
        ASSERT(!woke && !error);
        PASS();
    } _test_next:;
    atomic_store(&w.consumed, -1);
    void *result = NULL;
    if (started && (pthread_join(thread, &result) != 0 || result))
        ++failures;
    zcl_socket_events_destroy(w.events);
    return failures;
}

static volatile sig_atomic_t socket_signal_seen;

static void socket_wait_signal(int signo)
{
    socket_signal_seen = signo;
}

enum { wait_budget_ms = 240 };

static int socket_retry_deadline_test(bool force_poll)
{
    int failures = 0;
    zcl_socket_events *events = zcl_socket_events_create(1, force_poll);
    TEST("socket events: EINTR retry uses remaining budget and polls at expiry") {
        ASSERT(events);
        const int elapsed_ms[] = {100, wait_budget_ms, wait_budget_ms + 1};
        const int expected_ms[] = {wait_budget_ms - 100, 0, 0};
        for (size_t i = 0; i < sizeof(elapsed_ms) / sizeof(elapsed_ms[0]); ++i) {
            zcl_socket_event ready;
            bool woke;
            int error;
            ASSERT(zcl_socket_events_wake(events));
            zcl_socket_events_test_inject_eintr(events, elapsed_ms[i]);
            ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, wait_budget_ms, &woke, &error), 0);
            ASSERT(woke && !error);
            ASSERT_EQ(zcl_socket_events_last_wait_ms(events), expected_ms[i]);
            ASSERT_EQ(zcl_socket_events_eintr_retries(events), i + 1);
        }
        PASS();
    } _test_next:;
    zcl_socket_events_destroy(events);
    return failures;
}

struct socket_interrupt {
    pthread_t waiter;
    zcl_socket_events *events;
    platform_socket_t sender;
    int timeout;
};

static void *socket_interrupt_wait(void *arg)
{
    struct socket_interrupt *job = arg;
    bool ok = true;
    int interval = job->timeout == wait_budget_ms ? wait_budget_ms / 4 : 10;
    for (int i = 0; i < 3; ++i) {
        platform_sleep_ms(interval); /* real-clock: space signals across the kernel wait */
        if (pthread_kill(job->waiter, SIGUSR1) != 0)
            ok = false;
    }
    platform_sleep_ms(10);
    if (job->timeout < 0)
        ok = zcl_socket_events_wake(job->events) && ok;
    else if (job->timeout != wait_budget_ms)
        ok = platform_socket_send(job->sender, "x", 1) == 1 && ok;
    return ok ? NULL : arg;
}

static int socket_wait_under_signals(struct socket_interrupt *job, zcl_socket_event *ready,
                                     bool *woke, int *error)
{
    int64_t deadline = platform_time_monotonic_ms() + 1000;
    int count = zcl_socket_events_wait(job->events, ready, 1, job->timeout, woke, error);
    if (job->timeout)
        return count;
    /* A zero timeout must return empty before the sender makes the socket readable. */
    if (count || *woke || *error)
        return -1;
    do {
        count = zcl_socket_events_wait(job->events, ready, 1, 0, woke, error);
    } while (!count && !*woke && !*error && platform_time_monotonic_ms() < deadline);
    return count;
}

static int socket_interrupted_wait_test(bool force_poll, int timeout)
{
    int failures = 0;
    platform_socket_t pair[2] = {-1, -1};
    zcl_socket_events *events = zcl_socket_events_create(1, force_poll);
    TEST("socket events: interrupted wait preserves deadline, readiness and wake") {
        ASSERT(events && platform_socket_pair(pair));
        zcl_socket_event_token token = zcl_socket_events_add(events, 0, pair[0],
                                                             ZCL_SOCKET_EVENT_READ);
        ASSERT(token.value);
#if defined(__linux__)
        ASSERT_EQ(zcl_socket_events_backend(events),
                  force_poll ? ZCL_SOCKET_EVENTS_POLL : ZCL_SOCKET_EVENTS_EPOLL);
#endif
        zcl_socket_event ready;
        bool woke;
        int error;
        ASSERT_EQ(zcl_socket_events_eintr_retries(events), 0);
        if (!timeout) {
            /* Isolate one retry from signals that can land between nonblocking calls.
             * The queued wake proves the retry actually polled the backend. */
            ASSERT(zcl_socket_events_wake(events));
            zcl_socket_events_test_inject_eintr(events, 0);
            ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 0);
            ASSERT(woke && !error);
            ASSERT_EQ(zcl_socket_events_eintr_retries(events), 1);
        }
        struct socket_interrupt job = {pthread_self(), events, pair[1], timeout};
        pthread_t thread;
        socket_signal_seen = 0;
        // thread-supervision-ok: join before assertions or fixture teardown
        ASSERT_EQ(pthread_create(&thread, NULL, socket_interrupt_wait, &job), 0);
        int64_t start = platform_time_monotonic_ms();
        if (timeout)
            zcl_socket_events_test_inject_eintr(events, 0);
        int count = socket_wait_under_signals(&job, &ready, &woke, &error);
        int64_t elapsed = platform_time_monotonic_ms() - start;
        void *result = NULL;
        ASSERT_EQ(pthread_join(thread, &result), 0);
        sig_atomic_t seen = socket_signal_seen;
        ASSERT(!result && seen == SIGUSR1 && !error);
        if (timeout)
            ASSERT(zcl_socket_events_eintr_retries(events) >= 1);
        ASSERT_EQ(woke, timeout < 0);
        if (timeout == wait_budget_ms) {
            ASSERT_EQ(count, 0);
            ASSERT(elapsed >= wait_budget_ms - 1);
        } else if (timeout < 0) {
            ASSERT_EQ(count, 0);
        } else {
            ASSERT_EQ(count, 1);
            ASSERT_EQ(ready.token.value, token.value);
            ASSERT(ready.flags & ZCL_SOCKET_EVENT_READ);
        }
        PASS();
    } _test_next:;
    zcl_socket_events_destroy(events);
    test_socket_close(pair[0]);
    test_socket_close(pair[1]);
    return failures;
}

static int socket_interrupt_tests(void)
{
    struct sigaction action = {.sa_handler = socket_wait_signal}, previous;
    sigset_t signals, original;
    sigemptyset(&action.sa_mask);
    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);
    if (sigaction(SIGUSR1, &action, &previous) != 0)
        return 1;
    int failures = 0;
    if (pthread_sigmask(SIG_UNBLOCK, &signals, &original) == 0) {
        for (int poll = 0; poll <= 1; ++poll) {
            failures += socket_retry_deadline_test(poll);
            failures += socket_interrupted_wait_test(poll, wait_budget_ms);
            failures += socket_interrupted_wait_test(poll, 1000);
            failures += socket_interrupted_wait_test(poll, 0);
            failures += socket_interrupted_wait_test(poll, -1);
        }
        if (pthread_sigmask(SIG_SETMASK, &original, NULL) != 0)
            ++failures;
    } else {
        ++failures;
    }
    if (sigaction(SIGUSR1, &previous, NULL) != 0)
        ++failures;
    return failures;
}
#endif

static int socket_modify_test(bool force_poll)
{
    int failures = 0;
    zcl_socket_events *events = NULL;
    platform_socket_t pair[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    TEST("socket events: stable interests, writable transitions and stale updates") {
        unsigned read_mask = ZCL_SOCKET_EVENT_READ;
        unsigned both = read_mask | ZCL_SOCKET_EVENT_WRITE;
        events = zcl_socket_events_create(1, force_poll);
        ASSERT(events && platform_socket_pair(pair));
        ASSERT(!zcl_socket_events_add(events, 1, pair[0], read_mask).value);
        zcl_socket_event_token token = zcl_socket_events_add(events, 0, pair[0], read_mask);
        ASSERT(token.value);
        ASSERT(!zcl_socket_events_modify(events, token, 0));
        ASSERT(!zcl_socket_events_modify(events, token, both | ZCL_SOCKET_EVENT_ERR));
        zcl_socket_event ready;
        bool woke;
        int error;
        for (unsigned i = 0; i < 64; ++i)
            ASSERT(zcl_socket_events_modify(events, token, read_mask));
        ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 0);
        ASSERT(zcl_socket_events_modify(events, token, both));
        ASSERT(zcl_socket_events_modify(events, token, both));
        ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 1000, &woke, &error), 1);
        ASSERT_EQ(ready.token.value, token.value);
        ASSERT_EQ(ready.flags, (unsigned)ZCL_SOCKET_EVENT_WRITE);
        ASSERT(zcl_socket_events_modify(events, token, read_mask));
        ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 0);
        ASSERT(zcl_socket_events_remove(events, token));
        ASSERT(zcl_socket_events_add(events, 0, pair[0], read_mask).value);
        ASSERT(!zcl_socket_events_modify(events, token, both));
        PASS();
    } _test_next:;
    zcl_socket_events_destroy(events);
    test_socket_close(pair[0]);
    test_socket_close(pair[1]);
    return failures;
}

#if defined(__linux__)
static int socket_close_churn_test(bool force_poll)
{
    int failures = 0;
    zcl_socket_events *events = NULL;
    platform_socket_t pair[2] = {-1, -1};
    TEST("socket events: distinguish peer EOF, full close and unread reset on slot reuse") {
        events = zcl_socket_events_create(1, force_poll);
        ASSERT(events);
        zcl_socket_event_token previous = {0};
        for (unsigned i = 0; i < 32; ++i) {
            ASSERT(platform_socket_pair(pair));
            zcl_socket_event_token token = zcl_socket_events_add(events, 0, pair[0],
                                                                  ZCL_SOCKET_EVENT_READ);
            ASSERT(token.value && !zcl_socket_events_current(events, previous));
            zcl_socket_event ready;
            bool woke;
            int error;
            ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 0);
            ASSERT_EQ(shutdown(pair[1], SHUT_WR), 0);
            ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 1);
            unsigned closed = ZCL_SOCKET_EVENT_HUP | ZCL_SOCKET_EVENT_READ;
            ASSERT_EQ(ready.flags, closed | ZCL_SOCKET_EVENT_PEER_EOF);
            /* Closing with unread AF_UNIX data sets ECONNRESET at the sender. */
            if (i & 1u)
                ASSERT_EQ(platform_socket_send(pair[0], "x", 1), 1);
            test_socket_close(pair[1]);
            pair[1] = -1;
            ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 1);
            ASSERT_EQ(ready.token.value, token.value);
            ASSERT_EQ(ready.flags, closed | ((i & 1u) ? ZCL_SOCKET_EVENT_ERR : 0u));
            ASSERT(zcl_socket_events_remove(events, token));
            previous = token;
            test_socket_close(pair[0]);
            pair[0] = -1;
        }
        PASS();
    } _test_next:;
    zcl_socket_events_destroy(events);
    test_socket_close(pair[0]);
    test_socket_close(pair[1]);
    return failures;
}

static int socket_wake_batch_test(bool force_poll)
{
    int failures = 0;
    zcl_socket_events *events = NULL;
    platform_socket_t pair[2] = {-1, -1};
    atomic_bool start = false;
    struct socket_waker wakers[2] = {0};
    pthread_t threads[2];
    size_t started = 0;
    TEST("socket events: simultaneous wake bursts share a full readiness batch") {
        events = zcl_socket_events_create(1, force_poll);
        ASSERT(events && platform_socket_pair(pair));
        zcl_socket_event_token token = zcl_socket_events_add(events, 0, pair[0],
                                                              ZCL_SOCKET_EVENT_WRITE);
        ASSERT(token.value);
        for (size_t i = 0; i < 2; ++i) {
            wakers[i].events = events;
            wakers[i].start = &start;
            // thread-supervision-ok: join both producers before consuming the burst
            ASSERT_EQ(pthread_create(&threads[i], NULL, socket_test_waker, &wakers[i]), 0);
            ++started;
        }
        atomic_store(&start, true);
        while (started) {
            size_t i = --started;
            ASSERT_EQ(pthread_join(threads[i], NULL), 0);
            ASSERT(!atomic_load(&wakers[i].failed));
            ASSERT_EQ(atomic_load(&wakers[i].completed), 500u);
        }
        zcl_socket_event ready;
        bool woke;
        int error;
        ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 1);
        ASSERT(woke && !error && ready.token.value == token.value);
        ASSERT(zcl_socket_events_remove(events, token));
        ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 0);
        ASSERT(!woke && !error);
        ASSERT(zcl_socket_events_wake(events));
        ASSERT_EQ(zcl_socket_events_wait(events, &ready, 1, 0, &woke, &error), 0);
        ASSERT(woke && !error);
        PASS();
    } _test_next:;
    atomic_store(&start, true);
    while (started)
        if (pthread_join(threads[--started], NULL) != 0)
            ++failures;
    zcl_socket_events_destroy(events);
    test_socket_close(pair[0]);
    test_socket_close(pair[1]);
    return failures;
}

static void socket_event_rate(const char *label, int64_t start, unsigned count)
{
    int64_t ns = clock_now_monotonic_ns() - start;
    if (ns > 0)
        printf("epoll %s (%u events) %.0f events/s %.2f ns/event\n",
               label, count, 1e9 * count / (double)ns, (double)ns / count);
}

static int socket_epoll_benchmark(void)
{
    enum { batch = 32, rounds = 2048, burst = 16 };
    int failures = 0;
    zcl_socket_events *events = NULL;
    platform_socket_t pairs[batch][2];
    zcl_socket_event_token tokens[batch];
    zcl_socket_event ready[batch];
    unsigned opened = 0;
    TEST("socket events: epoll batch dispatch, repeated interests and wake bursts") {
        events = zcl_socket_events_create(batch, false);
        ASSERT(events && zcl_socket_events_backend(events) == ZCL_SOCKET_EVENTS_EPOLL);
        for (unsigned i = 0; i < batch; ++i) {
            ASSERT(platform_socket_pair(pairs[i]));
            ++opened;
            tokens[i] = zcl_socket_events_add(events, i, pairs[i][0], ZCL_SOCKET_EVENT_WRITE);
            ASSERT(tokens[i].value);
        }
        bool woke;
        int error;
        for (unsigned update = 0; update < 2; ++update) {
            int64_t start = clock_now_monotonic_ns();
            for (unsigned r = 0; r < rounds; ++r) {
                if (update) {
                    for (unsigned i = 0; i < batch; ++i)
                        ASSERT(zcl_socket_events_modify(events, tokens[i], ZCL_SOCKET_EVENT_WRITE));
                }
                ASSERT_EQ(zcl_socket_events_wait(events, ready, batch, 0, &woke, &error), batch);
                ASSERT(!woke && !error);
            }
            socket_event_rate(update ? "refresh+dispatch" : "dispatch", start, rounds * batch);
        }
        for (unsigned i = 0; i < batch; ++i)
            ASSERT(zcl_socket_events_remove(events, tokens[i]));
        int64_t start = clock_now_monotonic_ns();
        for (unsigned r = 0; r < rounds; ++r) {
            for (unsigned i = 0; i < burst; ++i)
                ASSERT(zcl_socket_events_wake(events));
            ASSERT_EQ(zcl_socket_events_wait(events, ready, batch, 0, &woke, &error), 0);
            ASSERT(woke && !error);
        }
        socket_event_rate("16 wakes per delivery", start, rounds);
        ASSERT_EQ(zcl_socket_events_wait(events, ready, batch, 0, &woke, &error), 0);
        ASSERT(!woke && !error);
        PASS();
    } _test_next:;
    zcl_socket_events_destroy(events);
    for (unsigned i = 0; i < opened; ++i) {
        test_socket_close(pairs[i][0]);
        test_socket_close(pairs[i][1]);
    }
    return failures;
}
#endif

int test_socket_resolve(void)
{
    int failures = 0;
    int rc = socket_resolve_probe();
    printf("socket_resolve: resolve_ip mapped/native/localhost/refusal... ");
    if (rc == 0) {
        printf("OK\n");
    } else {
        printf("FAIL (step %d)\n", rc);
        failures++;
    }

    failures += socket_resolve_addresses_test();
    failures += socket_vector_test();
    failures += socket_batch_test();
    failures += socket_modify_test(false);
#if defined(__linux__)
    failures += socket_modify_test(true);
    failures += socket_close_churn_test(false);
    failures += socket_close_churn_test(true);
    failures += socket_wake_batch_test(false);
    failures += socket_wake_batch_test(true);
    failures += socket_epoll_benchmark();
#endif
    failures += socket_events_test(false);
#if defined(__APPLE__)
    failures += socket_kqueue_batch_test();
#endif
    failures += socket_wake_test(false);
#if defined(__linux__) || defined(__APPLE__)
    failures += socket_events_test(true);
    failures += socket_wake_test(true);
#endif
#if !defined(_WIN32)
    failures += socket_live_wake_test(false);
    failures += socket_live_wake_test(true);
    failures += socket_interrupt_tests();
    failures += socket_sigpipe_test();
#endif

    TEST("socket buffers: report the kernel grant after P2P configuration") {
        platform_socket_t pair[2];
        struct net_p2p_socket_buffer_stats before = {0};
        struct net_p2p_socket_buffer_stats after = {0};
        ASSERT(platform_socket_pair(pair));
        net_get_p2p_socket_buffer_stats(&before);
        ASSERT(net_configure_p2p_socket_buffers(pair[0]));
        net_get_p2p_socket_buffer_stats(&after);
        ASSERT_EQ(after.attempts_total, before.attempts_total + 1);
        ASSERT_EQ(after.fully_observed_total,
                  before.fully_observed_total + 1);
        ASSERT_EQ(after.degraded_total, before.degraded_total);
        ASSERT(after.minimum_actual_receive_bytes > 0);
        ASSERT(after.minimum_actual_send_bytes > 0);
#if defined(__linux__)
        ASSERT_EQ(after.requested_receive_bytes, 0);
        ASSERT_EQ(after.requested_send_bytes, 0);
#else
        ASSERT_EQ(after.requested_receive_bytes,
                  PLATFORM_P2P_SOCKET_BUFFER_SIZE);
        ASSERT_EQ(after.requested_send_bytes,
                  PLATFORM_P2P_SOCKET_BUFFER_SIZE);
#endif
        ASSERT_EQ(platform_socket_close(pair[0]), 0);
        ASSERT_EQ(platform_socket_close(pair[1]), 0);
        printf("request=%d actual_rx_min=%d actual_tx_min=%d ",
               after.requested_receive_bytes,
               after.minimum_actual_receive_bytes,
               after.minimum_actual_send_bytes);
        PASS();
    } _test_next:;
    return failures;
}

#endif /* Z23_SOCKET_SIGPIPE_STANDALONE */
