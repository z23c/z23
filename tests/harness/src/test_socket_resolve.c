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
#if !defined(_WIN32)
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
