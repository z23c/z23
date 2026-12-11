/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: socket lifecycle, error, nonblocking, and timeout portability. */

#ifndef ZCLASSIC_PLATFORM_SOCKET_COMPAT_H
#define ZCLASSIC_PLATFORM_SOCKET_COMPAT_H

#include <limits.h>
#include <stdbool.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h> /* SIO_TCP_INITIAL_RTO */
typedef SOCKET platform_socket_t;
typedef WSAPOLLFD platform_socket_pollfd;
#define PLATFORM_SOCKET_INVALID INVALID_SOCKET
#define PLATFORM_SOCKET_POLL_READ POLLRDNORM
#define PLATFORM_SOCKET_POLL_WRITE POLLWRNORM
#define PLATFORM_SOCKET_POLL_HANGUP POLLHUP
#define PLATFORM_SOCKET_POLL_ERROR POLLERR
/* Peer finished writing while unread data remains (FIN before the last byte
 * was read). Where the OS reports it, hang-up probes treat it exactly like
 * POLLHUP; where it is unavailable the macro is 0 and probes keep their old
 * behavior (0 is a no-op inside poll events/revents masks). */
#ifdef POLLRDHUP
#define PLATFORM_SOCKET_POLL_PEER_HALF_CLOSE POLLRDHUP
#else
#define PLATFORM_SOCKET_POLL_PEER_HALF_CLOSE 0
#endif

static INIT_ONCE platform_winsock_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK platform_winsock_start(PINIT_ONCE once, PVOID parameter,
                                             PVOID *context)
{
    (void)once;
    (void)parameter;
    (void)context;
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
}

static inline bool platform_socket_runtime_init(void)
{
    return InitOnceExecuteOnce(&platform_winsock_once, platform_winsock_start,
                               NULL, NULL) != 0;
}
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h> /* struct sockaddr_in, htons/htonl, INADDR_LOOPBACK —
                         * winsock2.h supplies these to the _WIN32 branch */
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>
/* Darwin hides this socket option with strict POSIX feature selection.
 * Its stable kernel ABI is still available to standalone portable callers. */
#if defined(__APPLE__) && !defined(SO_NOSIGPIPE)
#define SO_NOSIGPIPE 0x1022
#endif
typedef int platform_socket_t;
typedef struct pollfd platform_socket_pollfd;
#define PLATFORM_SOCKET_INVALID (-1)
#define PLATFORM_SOCKET_POLL_READ POLLIN
#define PLATFORM_SOCKET_POLL_WRITE POLLOUT
#define PLATFORM_SOCKET_POLL_HANGUP POLLHUP
#define PLATFORM_SOCKET_POLL_ERROR POLLERR
/* glibc only names POLLRDHUP under _GNU_SOURCE, which this tree does not set
 * globally; the value itself is stable Linux kernel ABI (asm-generic/poll.h),
 * so pin it directly when the headers hide it. It must be REQUESTED in events
 * (the kernel does not report it otherwise) and then read from revents. */
#if !defined(POLLRDHUP) && defined(__linux__)
#define POLLRDHUP 0x2000
#endif
#ifdef POLLRDHUP
#define PLATFORM_SOCKET_POLL_PEER_HALF_CLOSE POLLRDHUP
#else
/* macOS/BSD poll has no read-hangup signal: a FIN behind unread data looks
 * like plain POLLIN until the bytes are drained. Probes there keep the old
 * behavior (0 is a no-op inside poll events/revents masks). */
#define PLATFORM_SOCKET_POLL_PEER_HALF_CLOSE 0
#endif

static inline bool platform_socket_runtime_init(void)
{
    return true;
}
#endif

struct platform_socket_poll_entry {
    platform_socket_t socket;
    bool writable;
    bool error;
};

static inline int platform_socket_wait_writable_many(
    struct platform_socket_poll_entry *entries, size_t count, int timeout_ms)
{
    if ((!entries && count != 0) || count > INT32_MAX)
        return -1;
#if defined(_WIN32)
    WSAPOLLFD descriptors[64];
#else
    struct pollfd descriptors[64];
#endif
    if (count > sizeof(descriptors) / sizeof(descriptors[0]))
        return -1;
    for (size_t i = 0; i < count; i++) {
        descriptors[i].fd = entries[i].socket;
        descriptors[i].events = POLLOUT;
        descriptors[i].revents = 0;
        entries[i].writable = false;
        entries[i].error = false;
    }
#if defined(_WIN32)
    int result = WSAPoll(descriptors, (ULONG)count, timeout_ms);
#else
    int result = poll(descriptors, count, timeout_ms);
#endif
    if (result <= 0) return result;
    for (size_t i = 0; i < count; i++) {
        short revents = descriptors[i].revents;
        entries[i].writable = (revents & POLLOUT) != 0;
        entries[i].error = (revents & (POLLERR | POLLHUP | POLLNVAL)) != 0;
    }
    return result;
}

/* Includes space for the terminating NUL.  Keep address text sizing in the
 * platform boundary so application code does not depend on which socket
 * headers expose the POSIX INET_* constants. */
#define PLATFORM_IPV4_ADDRESS_TEXT_SIZE 16U
#define PLATFORM_IPV6_ADDRESS_TEXT_SIZE 46U

/* Protect Darwin sends even when MSG_NOSIGNAL is unavailable or not used.
 * Establish this invariant before publishing accepted and wake sockets too.
 * Failure closes the descriptor and preserves the option error. */
static inline platform_socket_t platform_socket_prepare(platform_socket_t sock)
{
#if defined(SO_NOSIGPIPE) && !defined(_WIN32)
    if (sock < 0) return PLATFORM_SOCKET_INVALID;
    int enabled = 1;
    if (setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &enabled,
                   sizeof(enabled)) != 0) {
        int saved_errno = errno;
        close(sock);
        errno = saved_errno;
        return PLATFORM_SOCKET_INVALID;
    }
#endif
    return sock;
}

#if !defined(_WIN32) && !defined(__linux__)
static inline platform_socket_t platform_socket_open_posix(int domain, int type,
    int protocol, bool close_on_exec, bool nonblocking)
{
    int fd = platform_socket_prepare(socket(domain, type, protocol));
    if (fd < 0) return PLATFORM_SOCKET_INVALID;
    int descriptor_flags = fcntl(fd, F_GETFD);
    int status_flags = fcntl(fd, F_GETFL);
    if (descriptor_flags >= 0 && status_flags >= 0 &&
        (!close_on_exec ||
         fcntl(fd, F_SETFD, descriptor_flags | FD_CLOEXEC) == 0) &&
        (!nonblocking ||
         fcntl(fd, F_SETFL, status_flags | O_NONBLOCK) == 0))
        return fd;
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return PLATFORM_SOCKET_INVALID;
}
#endif

static inline platform_socket_t platform_socket_open(int domain, int type,
                                                      int protocol,
                                                      bool close_on_exec,
                                                      bool nonblocking)
{
#if defined(_WIN32)
    if (!platform_socket_runtime_init())
        return PLATFORM_SOCKET_INVALID;
    DWORD flags = close_on_exec ? WSA_FLAG_NO_HANDLE_INHERIT : 0;
    SOCKET sock = WSASocketW(domain, type, protocol, NULL, 0, flags);
    if (sock == INVALID_SOCKET)
        return PLATFORM_SOCKET_INVALID;
    if (nonblocking) {
        u_long enabled = 1;
        if (ioctlsocket(sock, FIONBIO, &enabled) != 0) {
            closesocket(sock);
            return PLATFORM_SOCKET_INVALID;
        }
    }
    return sock;
#elif defined(__linux__)
    int flags = type;
    if (close_on_exec) flags |= SOCK_CLOEXEC;
    if (nonblocking) flags |= SOCK_NONBLOCK;
    return socket(domain, flags, protocol);
#else
    return platform_socket_open_posix(domain, type, protocol,
                                      close_on_exec, nonblocking);
#endif
}

static inline int platform_socket_close(platform_socket_t sock)
{
#if defined(_WIN32)
    return closesocket(sock);
#else
    return close(sock);
#endif
}

static inline int platform_socket_set_reuse_address(platform_socket_t sock,
                                                     bool enabled)
{
    int value = enabled ? 1 : 0;
#if defined(_WIN32)
    return setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&value,
                      (int)sizeof(value));
#else
    return setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &value, sizeof(value));
#endif
}

static inline int platform_socket_bind(platform_socket_t sock,
                                       const struct sockaddr *address,
                                       size_t address_size)
{
#if defined(_WIN32)
    if (address_size > INT32_MAX) return SOCKET_ERROR;
    return bind(sock, address, (int)address_size);
#else
    return bind(sock, address, (socklen_t)address_size);
#endif
}

static inline int platform_socket_listen(platform_socket_t sock, int backlog)
{ return listen(sock, backlog); }

/* Read back the socket's actual IPv6-only policy; a requested setsockopt is
 * not evidence that the kernel accepted it. Failure leaves *enabled zero. */
static inline bool platform_socket_get_ipv6_only(platform_socket_t sock,
                                                int *enabled)
{
    if (!enabled) return false;
    *enabled = 0;
    int value = 0;
#if defined(_WIN32)
    int size = (int)sizeof(value);
    int result = getsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&value, &size);
#else
    socklen_t size = (socklen_t)sizeof(value);
    int result = getsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &value, &size);
#endif
    if (result != 0 || (size_t)size != sizeof(value) || (value != 0 && value != 1))
        return false;
    *enabled = value;
    return true;
}

static inline int platform_socket_local_address(platform_socket_t sock,
                                                 struct sockaddr *address,
                                                 size_t *address_size)
{
    if (!address_size) return -1;
#if defined(_WIN32)
    if (*address_size > INT32_MAX) return SOCKET_ERROR;
    int size = (int)*address_size;
    int result = getsockname(sock, address, &size);
    if (result == 0) *address_size = (size_t)size;
    return result;
#else
    socklen_t size = (socklen_t)*address_size;
    int result = getsockname(sock, address, &size);
    if (result == 0) *address_size = (size_t)size;
    return result;
#endif
}

static inline platform_socket_t platform_socket_accept(
    platform_socket_t sock, struct sockaddr *address, size_t *address_size)
{
    if (!address_size) return PLATFORM_SOCKET_INVALID;
#if defined(_WIN32)
    if (*address_size > INT32_MAX) return PLATFORM_SOCKET_INVALID;
    int size = (int)*address_size;
    SOCKET accepted = accept(sock, address, &size);
    if (accepted != INVALID_SOCKET) *address_size = (size_t)size;
    return accepted;
#else
    socklen_t size = (socklen_t)*address_size;
    int accepted = platform_socket_prepare(accept(sock, address, &size));
    if (accepted >= 0) *address_size = (size_t)size;
    return accepted;
#endif
}

#if defined(_WIN32)
static inline bool platform_socket_pair_peer_matches(platform_socket_t client,
                                                      platform_socket_t accepted)
{
    struct sockaddr_in client_local = {0};
    struct sockaddr_in accepted_peer = {0};
    int client_size = (int)sizeof(client_local);
    int peer_size = (int)sizeof(accepted_peer);
    return getsockname(client, (struct sockaddr *)&client_local, &client_size) == 0 &&
        getpeername(accepted, (struct sockaddr *)&accepted_peer, &peer_size) == 0 &&
        client_local.sin_family == accepted_peer.sin_family &&
        client_local.sin_port == accepted_peer.sin_port &&
        client_local.sin_addr.s_addr == accepted_peer.sin_addr.s_addr;
}
#endif

#if !defined(_WIN32)
static inline bool platform_socket_pair_posix(platform_socket_t pair[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return false;
    for (size_t i = 0; i < 2; ++i) {
        pair[i] = platform_socket_prepare(pair[i]);
        if (pair[i] >= 0) continue;
        int saved_errno = errno;
        close(pair[1 - i]);
        pair[0] = pair[1] = PLATFORM_SOCKET_INVALID;
        errno = saved_errno;
        return false;
    }
    return true;
}
#endif

/* Connected, process-local stream pair. Windows has no socketpair(); build
 * the equivalent over the IPv4 loopback and verify that accept returned the
 * exact client endpoint we created, so another local process cannot splice
 * itself into the pair. */
#if defined(_WIN32)
static inline bool platform_socket_pair_windows(platform_socket_t pair[2])
{
    platform_socket_t listener = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                       true, false);
    platform_socket_t client = PLATFORM_SOCKET_INVALID;
    platform_socket_t accepted = PLATFORM_SOCKET_INVALID;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int address_size = (int)sizeof(address);
    if (listener == PLATFORM_SOCKET_INVALID ||
        platform_socket_bind(listener, (const struct sockaddr *)&address,
                             sizeof(address)) != 0 ||
        getsockname(listener, (struct sockaddr *)&address, &address_size) != 0 ||
        platform_socket_listen(listener, 1) != 0)
        goto fail;
    client = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (client == PLATFORM_SOCKET_INVALID ||
        connect(client, (const struct sockaddr *)&address,
                (int)sizeof(address)) != 0)
        goto fail;
    size_t accepted_size = sizeof(address);
    accepted = platform_socket_accept(listener, (struct sockaddr *)&address,
                                      &accepted_size);
    if (accepted == PLATFORM_SOCKET_INVALID) goto fail;
    if (!platform_socket_pair_peer_matches(client, accepted)) goto fail;
    platform_socket_close(listener);
    pair[0] = client;
    pair[1] = accepted;
    return true;
fail:
    if (listener != PLATFORM_SOCKET_INVALID) platform_socket_close(listener);
    if (client != PLATFORM_SOCKET_INVALID) platform_socket_close(client);
    if (accepted != PLATFORM_SOCKET_INVALID) platform_socket_close(accepted);
    return false;
}
#endif

static inline bool platform_socket_pair(platform_socket_t pair[2])
{
    if (!pair) return false;
    pair[0] = PLATFORM_SOCKET_INVALID;
    pair[1] = PLATFORM_SOCKET_INVALID;
#if defined(_WIN32)
    return platform_socket_pair_windows(pair);
#else
    return platform_socket_pair_posix(pair);
#endif
}

static inline int platform_socket_shutdown_both(platform_socket_t sock)
{
#if defined(_WIN32)
    return shutdown(sock, SD_BOTH);
#else
    return shutdown(sock, SHUT_RDWR);
#endif
}

static inline bool platform_socket_set_nonblocking(platform_socket_t sock,
                                                    bool enabled)
{
#if defined(_WIN32)
    u_long value = enabled ? 1UL : 0UL;
    return ioctlsocket(sock, FIONBIO, &value) == 0;
#else
    int flags = fcntl(sock, F_GETFL);
    if (flags < 0) return false;
    int updated = enabled ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return fcntl(sock, F_SETFL, updated) == 0;
#endif
}

static inline int platform_socket_last_error(void)
{
#if defined(_WIN32)
    return WSAGetLastError();
#else
    return errno;
#endif
}

static inline bool platform_socket_error_in_progress(int error)
{
#if defined(_WIN32)
    return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS;
#else
    return error == EINPROGRESS;
#endif
}

static inline bool platform_socket_error_refused(int error)
{
#if defined(_WIN32)
    return error == WSAECONNREFUSED;
#else
    return error == ECONNREFUSED;
#endif
}

static inline bool platform_socket_error_timed_out(int error)
{
#if defined(_WIN32)
    return error == WSAETIMEDOUT;
#else
    return error == ETIMEDOUT;
#endif
}

static inline bool platform_socket_error_would_block(int error)
{
#if defined(_WIN32)
    return error == WSAEWOULDBLOCK;
#else
    return error == EAGAIN || error == EWOULDBLOCK;
#endif
}

static inline bool platform_socket_error_interrupted(int error)
{
#if defined(_WIN32)
    return error == WSAEINTR;
#else
    return error == EINTR;
#endif
}

static inline int platform_socket_connect(platform_socket_t sock,
                                           const struct sockaddr *address,
                                           size_t address_size)
{
#if defined(_WIN32)
    if (address_size > INT32_MAX) return SOCKET_ERROR;
    return connect(sock, address, (int)address_size);
#else
    return connect(sock, address, (socklen_t)address_size);
#endif
}

/* Windows retries a SYN after the RST of a closed loopback port for about 2 s before it
 * reports a refusal. Without SYN retransmissions a refused connect fails at once.
 * Call before platform_socket_connect; inert on POSIX, where a refusal is already immediate.
 * Best effort: a stack that rejects the option keeps its default timing. */
static inline void platform_socket_connect_fail_fast(platform_socket_t sock)
{
#if defined(_WIN32)
    TCP_INITIAL_RTO_PARAMETERS rto = {
        .Rtt = TCP_INITIAL_RTO_UNSPECIFIED_RTT,
        .MaxSynRetransmissions = TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS,
    };
    DWORD returned = 0;
    (void)WSAIoctl(sock, SIO_TCP_INITIAL_RTO, &rto, sizeof(rto), NULL, 0, &returned, NULL, NULL);
#else
    (void)sock;
#endif
}

static inline const char *platform_socket_error_string(int error, char *out,
                                                       size_t out_size)
{
#if defined(_WIN32)
    if (!out || out_size == 0)
        return "Winsock error";
    int written = snprintf(out, out_size, "Winsock error %d", error);
    return written >= 0 && (size_t)written < out_size ? out : "Winsock error";
#else
    (void)out;
    (void)out_size;
    return strerror(error);
#endif
}

static inline int platform_socket_pending_error(platform_socket_t sock,
                                                 int *error)
{
#if defined(_WIN32)
    int length = (int)sizeof(*error);
    return getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)error, &length);
#else
    socklen_t length = sizeof(*error);
    return getsockopt(sock, SOL_SOCKET, SO_ERROR, error, &length);
#endif
}

static inline int platform_socket_wait_writable(platform_socket_t sock,
                                                 int timeout_ms)
{
#if defined(_WIN32)
    if (timeout_ms < 0) return SOCKET_ERROR;
    fd_set writable;
    FD_ZERO(&writable);
    FD_SET(sock, &writable);
    struct timeval timeout = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };
    return select(0, NULL, &writable, NULL, &timeout);
#else
    if (sock < 0 || timeout_ms < 0) {
        errno = EINVAL;
        return -1;
    }
    struct pollfd descriptor = {.fd = sock, .events = POLLOUT};
    return poll(&descriptor, 1, timeout_ms);
#endif
}

/* Waits for a non-blocking connect to finish, one way or the other. Winsock reports a
 * refused connect in the exception set, so Windows selects on it too; on POSIX a failed
 * connect already makes the socket writable. Only for a socket whose connect is pending:
 * on a connected socket the exception set also flags out-of-band data, which is why
 * platform_socket_wait_writable does not watch it. Then read SO_ERROR with
 * platform_socket_pending_error. */
static inline int platform_socket_wait_connected(platform_socket_t sock,
                                                  int timeout_ms)
{
#if defined(_WIN32)
    if (timeout_ms < 0) return SOCKET_ERROR;
    fd_set writable;
    fd_set failed;
    FD_ZERO(&writable);
    FD_SET(sock, &writable);
    FD_ZERO(&failed);
    FD_SET(sock, &failed);
    struct timeval timeout = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };
    return select(0, NULL, &writable, &failed, &timeout);
#else
    return platform_socket_wait_writable(sock, timeout_ms);
#endif
}

static inline int platform_socket_wait_readable(platform_socket_t sock,
                                                 int timeout_ms)
{
#if defined(_WIN32)
    if (timeout_ms < 0) return SOCKET_ERROR;
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(sock, &readable);
    struct timeval timeout = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };
    return select(0, &readable, NULL, NULL, &timeout);
#else
    if (sock < 0 || timeout_ms < 0) {
        errno = EINVAL;
        return -1;
    }
    struct pollfd descriptor = {.fd = sock, .events = POLLIN};
    return poll(&descriptor, 1, timeout_ms);
#endif
}

static inline int platform_socket_set_receive_timeout(platform_socket_t sock,
                                                       int timeout_ms)
{
#if defined(_WIN32)
    DWORD timeout = (DWORD)timeout_ms;
    return setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
                      (int)sizeof(timeout));
#else
    struct timeval timeout = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };
    return setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                      sizeof(timeout));
#endif
}

static inline int platform_socket_set_send_timeout(platform_socket_t sock,
                                                    int timeout_ms)
{
#if defined(_WIN32)
    DWORD timeout = (DWORD)timeout_ms;
    return setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout,
                      (int)sizeof(timeout));
#else
    struct timeval timeout = {
        .tv_sec = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };
    return setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                      sizeof(timeout));
#endif
}

static inline int platform_socket_get_send_timeout(platform_socket_t sock,
                                                    int *timeout_ms)
{
    if (!timeout_ms)
        return -1;
#if defined(_WIN32)
    DWORD timeout = 0;
    int size = (int)sizeof(timeout);
    int result = getsockopt(sock, SOL_SOCKET, SO_SNDTIMEO,
                            (char *)&timeout, &size);
    if (result == 0)
        *timeout_ms = timeout > INT_MAX ? INT_MAX : (int)timeout;
    return result;
#else
    struct timeval timeout = {0};
    socklen_t size = sizeof(timeout);
    int result = getsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &timeout, &size);
    if (result == 0) {
        uint64_t milliseconds = (uint64_t)timeout.tv_sec * 1000u +
            ((uint64_t)timeout.tv_usec + 999u) / 1000u;
        *timeout_ms = milliseconds > INT_MAX ? INT_MAX : (int)milliseconds;
    }
    return result;
#endif
}

static inline int platform_socket_set_no_delay(platform_socket_t sock,
                                                bool enabled)
{
    int value = enabled ? 1 : 0;
#if defined(_WIN32)
    return setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&value,
                      (int)sizeof(value));
#else
    return setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value));
#endif
}

/* Default P2P stream buffer size for platforms whose TCP stack does not
 * auto-tune socket buffers (macOS, Windows, BSD).  Linux is left to the
 * kernel auto-tuner, so this constant is intentionally not applied there. */
#define PLATFORM_P2P_SOCKET_BUFFER_SIZE (1 * 1024 * 1024)

/* Exact result of one P2P socket-buffer configuration attempt.  Darwin and
 * Windows may clamp a requested size to a platform ceiling; the value passed
 * to setsockopt is therefore only intent.  getsockopt readback is the fact
 * operators and adaptive policy may safely report.  Linux requests zero
 * because its TCP auto-tuner remains authoritative, but still reports the
 * live kernel grants. */
struct platform_socket_buffer_observation {
    int requested_receive_bytes;
    int requested_send_bytes;
    int actual_receive_bytes;
    int actual_send_bytes;
    bool receive_configured;
    bool send_configured;
    bool receive_observed;
    bool send_observed;
};

static inline int platform_socket_set_receive_buffer(platform_socket_t sock,
                                                      int size)
{
#if defined(_WIN32)
    return setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&size,
                      (int)sizeof(size));
#else
    return setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
#endif
}

static inline int platform_socket_set_send_buffer(platform_socket_t sock,
                                                   int size)
{
#if defined(_WIN32)
    return setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (const char *)&size,
                      (int)sizeof(size));
#else
    return setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
#endif
}

static inline int platform_socket_get_receive_buffer(platform_socket_t sock,
                                                      int *size_out)
{
    if (!size_out) return -1;
#if defined(_WIN32)
    int size_len = (int)sizeof(*size_out);
    return getsockopt(sock, SOL_SOCKET, SO_RCVBUF, (char *)size_out,
                      &size_len);
#else
    socklen_t size_len = (socklen_t)sizeof(*size_out);
    return getsockopt(sock, SOL_SOCKET, SO_RCVBUF, size_out, &size_len);
#endif
}

static inline int platform_socket_get_send_buffer(platform_socket_t sock,
                                                   int *size_out)
{
    if (!size_out) return -1;
#if defined(_WIN32)
    int size_len = (int)sizeof(*size_out);
    return getsockopt(sock, SOL_SOCKET, SO_SNDBUF, (char *)size_out,
                      &size_len);
#else
    socklen_t size_len = (socklen_t)sizeof(*size_out);
    return getsockopt(sock, SOL_SOCKET, SO_SNDBUF, size_out, &size_len);
#endif
}

/* Configure and then read back both directions.  Both sets are attempted so
 * one denied direction cannot hide the independent result of the other. */
static inline bool platform_socket_configure_p2p_buffers(
    platform_socket_t sock, struct platform_socket_buffer_observation *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
#if defined(__linux__)
    out->receive_configured = true;
    out->send_configured = true;
#else
    out->requested_receive_bytes = PLATFORM_P2P_SOCKET_BUFFER_SIZE;
    out->requested_send_bytes = PLATFORM_P2P_SOCKET_BUFFER_SIZE;
    out->receive_configured = platform_socket_set_receive_buffer(
        sock, out->requested_receive_bytes) == 0;
    out->send_configured = platform_socket_set_send_buffer(
        sock, out->requested_send_bytes) == 0;
#endif
    out->receive_observed =
        platform_socket_get_receive_buffer(sock, &out->actual_receive_bytes) == 0;
    out->send_observed =
        platform_socket_get_send_buffer(sock, &out->actual_send_bytes) == 0;
    return out->receive_configured && out->send_configured &&
           out->receive_observed && out->send_observed;
}

/* Compatibility wrapper for callers that need only success/degrade.  Linux
 * preserves dynamic auto-tuning and reads back its current grants; everywhere
 * else requests PLATFORM_P2P_SOCKET_BUFFER_SIZE before the same readback. */
static inline int platform_socket_set_p2p_buffers(platform_socket_t sock)
{
    struct platform_socket_buffer_observation observation;
    return platform_socket_configure_p2p_buffers(sock, &observation) ? 0 : -1;
}

static inline bool platform_socket_send_all(platform_socket_t sock,
                                             const void *data, size_t size)
{
    const unsigned char *bytes = data;
    size_t sent = 0;
    while (sent < size) {
        size_t remaining = size - sent;
        int part = remaining > INT32_MAX ? INT32_MAX : (int)remaining;
#if defined(_WIN32)
        int result = send(sock, (const char *)bytes + sent, part, 0);
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        int result = (int)send(sock, bytes + sent, (size_t)part, flags);
#endif
        if (result < 0) {
#if defined(_WIN32)
            if (WSAGetLastError() == WSAEINTR) continue;
#else
            if (errno == EINTR) continue;
#endif
            return false;
        }
        if (result == 0) return false;
        sent += (size_t)result;
    }
    return true;
}

static inline int platform_socket_send(platform_socket_t sock,
                                       const void *data, size_t size)
{
    int part = size > INT32_MAX ? INT32_MAX : (int)size;
#if defined(_WIN32)
    return send(sock, (const char *)data, part, 0);
#else
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    return (int)send(sock, data, (size_t)part, flags);
#endif
}

#if defined(_WIN32)
typedef WSABUF platform_socket_send_buffer;
#else
typedef struct iovec platform_socket_send_buffer;
#endif

static inline platform_socket_send_buffer platform_socket_send_buffer_make(
    const void *data, size_t size)
{
#if defined(_WIN32)
    return (WSABUF){.buf = (char *)data, .len = (ULONG)size};
#else
    return (struct iovec){.iov_base = (void *)data, .iov_len = size};
#endif
}

/* One scatter/gather send on a reactor's nonblocking stream socket.
 * The caller bounds the vector count and total bytes to fit in int. */
static inline int platform_socket_send_vector(platform_socket_t sock,
                                              platform_socket_send_buffer *buffers,
                                              size_t count)
{
#if defined(_WIN32)
    DWORD sent = 0;
    if (WSASend(sock, buffers, (DWORD)count, &sent, 0, NULL, NULL) == SOCKET_ERROR)
        return -1;
    return (int)sent;
#else
    struct msghdr message = {.msg_iov = buffers, .msg_iovlen = (int)count};
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
#ifdef MSG_DONTWAIT
    flags |= MSG_DONTWAIT;
#endif
    return (int)sendmsg(sock, &message, flags);
#endif
}

static inline int platform_socket_receive(platform_socket_t sock, void *data,
                                           size_t size)
{
    int part = size > INT32_MAX ? INT32_MAX : (int)size;
#if defined(_WIN32)
    int result;
    do {
        result = recv(sock, (char *)data, part, 0);
    } while (result < 0 && WSAGetLastError() == WSAEINTR);
    return result;
#else
    int result;
    do {
        result = (int)recv(sock, data, (size_t)part, 0);
    } while (result < 0 && errno == EINTR);
    return result;
#endif
}

static inline int platform_socket_send_to(platform_socket_t sock,
                                          const void *data, size_t size,
                                          const struct sockaddr *address,
                                          size_t address_size)
{
    if (!address || address_size > INT32_MAX)
        return -1;
    int part = size > INT32_MAX ? INT32_MAX : (int)size;
#if defined(_WIN32)
    return sendto(sock, (const char *)data, part, 0, address,
                  (int)address_size);
#else
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    return (int)sendto(sock, data, (size_t)part, flags, address,
                       (socklen_t)address_size);
#endif
}

#if defined(_WIN32)
static inline int platform_socket_recvfrom_once(platform_socket_t sock,
                                                void *data, int part,
                                                struct sockaddr *address,
                                                size_t *address_size)
{
    int addr_len = (address && address_size && *address_size <= INT32_MAX)
                       ? (int)*address_size : 0;
    int *len_ptr = (address && address_size) ? &addr_len : NULL;
    int result = recvfrom(sock, (char *)data, part, 0, address, len_ptr);
    if (result >= 0 && len_ptr)
        *address_size = (size_t)addr_len;
    return result;
}
#else
static inline int platform_socket_recvfrom_once(platform_socket_t sock,
                                                void *data, int part,
                                                struct sockaddr *address,
                                                size_t *address_size)
{
    socklen_t addr_len = (address && address_size) ? (socklen_t)*address_size : 0;
    socklen_t *len_ptr = (address && address_size) ? &addr_len : NULL;
    int result = (int)recvfrom(sock, data, (size_t)part, 0, address, len_ptr);
    if (result >= 0 && len_ptr)
        *address_size = (size_t)addr_len;
    return result;
}
#endif

static inline int platform_socket_receive_from(platform_socket_t sock,
                                               void *data, size_t size,
                                               struct sockaddr *address,
                                               size_t *address_size)
{
    int part = size > INT32_MAX ? INT32_MAX : (int)size;
    int result;
    do {
        size_t cap = address_size ? *address_size : 0;
        result = platform_socket_recvfrom_once(sock, data, part, address,
                                               address_size ? &cap : NULL);
        if (result >= 0 && address_size)
            *address_size = cap;
    } while (result < 0 &&
             platform_socket_error_interrupted(platform_socket_last_error()));
    return result;
}

static inline int platform_socket_peek(platform_socket_t sock, void *data,
                                       size_t size)
{
    int part = size > INT32_MAX ? INT32_MAX : (int)size;
#if defined(_WIN32)
    return recv(sock, (char *)data, part, MSG_PEEK);
#else
    return (int)recv(sock, data, (size_t)part, MSG_PEEK);
#endif
}

/* One nonblocking operation without leaking a socket-mode change to callers.
 * Windows has no MSG_DONTWAIT, so temporarily toggle FIONBIO and restore the
 * blocking mode expected by the framing layer. */
static inline int platform_socket_send_nonblocking(platform_socket_t sock,
                                                    const void *data,
                                                    size_t size)
{
    int part = size > INT32_MAX ? INT32_MAX : (int)size;
#if defined(_WIN32) || !defined(MSG_DONTWAIT)
    /* Windows and BSD-family systems (including Darwin) have no MSG_DONTWAIT.
     * Temporarily flip the socket to non-blocking and restore the caller's
     * mode, mirroring the Windows arm. */
    if (!platform_socket_set_nonblocking(sock, true)) return -1;
    int result = (int)send(sock, data, (size_t)part, 0);
    int error = result < 0 ? platform_socket_last_error() : 0;
    if (!platform_socket_set_nonblocking(sock, false) && result >= 0)
        return -1;
    if (result < 0) {
#if defined(_WIN32)
        WSASetLastError(error);
#else
        errno = error;
#endif
    }
    return result;
#else
    int flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    return (int)send(sock, data, (size_t)part, flags);
#endif
}

static inline int platform_socket_receive_nonblocking(platform_socket_t sock,
                                                       void *data, size_t size)
{
    int part = size > INT32_MAX ? INT32_MAX : (int)size;
#if defined(_WIN32) || !defined(MSG_DONTWAIT)
    if (!platform_socket_set_nonblocking(sock, true)) return -1;
    int result = (int)recv(sock, data, (size_t)part, 0);
    int error = result < 0 ? platform_socket_last_error() : 0;
    if (!platform_socket_set_nonblocking(sock, false) && result >= 0)
        return -1;
    if (result < 0) {
#if defined(_WIN32)
        WSASetLastError(error);
#else
        errno = error;
#endif
    }
    return result;
#else
    return (int)recv(sock, data, (size_t)part, MSG_DONTWAIT);
#endif
}

static inline int platform_socket_poll(platform_socket_pollfd *sockets,
                                       size_t count, int timeout_ms)
{
#if defined(_WIN32)
    if (count > ULONG_MAX || !platform_socket_runtime_init())
        return SOCKET_ERROR;
    return WSAPoll(sockets, (ULONG)count, timeout_ms);
#else
    return poll(sockets, (nfds_t)count, timeout_ms);
#endif
}

/* Parse one numeric network address without exposing the platform-specific
 * inet_pton declaration or its Windows startup requirement to callers. */
static inline int platform_socket_parse_address(int family, const char *text,
                                                 void *address)
{
    if (!text || !address || !platform_socket_runtime_init())
        return 0;
#if defined(_WIN32)
    return InetPtonA(family, text, address);
#else
    return inet_pton(family, text, address);
#endif
}

static inline bool platform_socket_format_address(int family,
                                                   const void *address,
                                                   char *text,
                                                   size_t text_size)
{
    if (!address || !text || text_size == 0 || text_size > INT32_MAX ||
        !platform_socket_runtime_init())
        return false;
#if defined(_WIN32)
    return InetNtopA(family, (void *)address, text, (DWORD)text_size) != NULL;
#else
    return inet_ntop(family, address, text, (socklen_t)text_size) != NULL;
#endif
}

/* Copy one resolver address into the canonical 16-byte form. */
static inline bool platform_socket_copy_resolved(int family, size_t length,
    const struct sockaddr *address, uint8_t out[16], bool clear_v4)
{
    if (family == AF_INET && length >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)address;
        if (clear_v4) memset(out, 0, 10);
        out[10] = 0xff;
        out[11] = 0xff;
        memcpy(out + 12, &v4->sin_addr, 4);
        return true;
    }
    if (family == AF_INET6 && length >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)address;
        memcpy(out, &v6->sin6_addr, 16);
        return true;
    }
    return false;
}
static inline bool platform_socket_resolve_inputs(const char *host,
    uint8_t (*addresses)[16], size_t capacity, const size_t *count)
{
    return host && host[0] && addresses && capacity != 0 && count &&
        platform_socket_runtime_init();
}
static inline bool platform_socket_resolve_addresses(
    const char *host, bool allow_lookup, uint8_t (*addresses)[16],
    size_t capacity, size_t *count)
{
    if (count) *count = 0;
    if (!platform_socket_resolve_inputs(host, addresses, capacity, count))
        return false;
#if defined(_WIN32)
    wchar_t wide[256];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, host, -1, wide,
                            (int)(sizeof(wide) / sizeof(*wide))) <= 0)
        return false;
    ADDRINFOW hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = allow_lookup ? 0 : AI_NUMERICHOST;
    PADDRINFOW results = NULL;
    if (GetAddrInfoW(wide, NULL, &hints, &results) != 0)
        return false;
    for (PADDRINFOW it = results; it && *count < capacity; it = it->ai_next) {
#else
    struct addrinfo hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = allow_lookup ? AI_ADDRCONFIG : AI_NUMERICHOST;
    struct addrinfo *results = NULL;
    if (getaddrinfo(host, NULL, &hints, &results) != 0)
        return false;
    for (struct addrinfo *it = results; it && *count < capacity;
         it = it->ai_next) {
#endif
        if (platform_socket_copy_resolved(it->ai_family, it->ai_addrlen,
                                          it->ai_addr, addresses[*count], true))
            (*count)++;
    }
#if defined(_WIN32)
    FreeAddrInfoW(results);
#else
    freeaddrinfo(results);
#endif
    return *count > 0;
}

/* Resolve one UTF-8 host name to the node's canonical 16-byte address form.
 * IPv4 is returned as an IPv4-mapped IPv6 address. Windows uses the wide
 * resolver so non-ASCII UTF-8 host names are never interpreted in the active
 * ANSI code page. */
static inline bool platform_socket_resolve_ip(const char *host,
                                               uint8_t address[16])
{
    if (!host || !host[0] || !address || !platform_socket_runtime_init())
        return false;
    memset(address, 0, 16);
#if defined(_WIN32)
    wchar_t wide[256];
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, host, -1,
                                    wide, (int)(sizeof(wide) / sizeof(*wide)));
    if (count <= 0)
        return false;
    ADDRINFOW hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    PADDRINFOW results = NULL;
    if (GetAddrInfoW(wide, NULL, &hints, &results) != 0)
        return false;
    bool found = false;
    for (PADDRINFOW it = results; it && !found; it = it->ai_next) {
        found = platform_socket_copy_resolved(it->ai_family, it->ai_addrlen,
                                               it->ai_addr, address, false);
    }
    FreeAddrInfoW(results);
#else
    struct addrinfo hints = {0};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *results = NULL;
    if (getaddrinfo(host, NULL, &hints, &results) != 0)
        return false;
    bool found = false;
    for (struct addrinfo *it = results; it && !found; it = it->ai_next) {
        found = platform_socket_copy_resolved(it->ai_family, it->ai_addrlen,
                                               it->ai_addr, address, false);
    }
    freeaddrinfo(results);
#endif
    return found;
}


/* Fills a listen address for one literal bind address. NULL or empty selects
 * the wildcard (INADDR_ANY, or in6addr_any when dual_stack). A literal IPv4
 * address with dual_stack becomes its IPv4-mapped IPv6 form, so a dual-stack
 * socket listens on that address only. Hostnames, zones and IPv4-mapped IPv6
 * text are refused. The socket family to open is ss->ss_family. */
static inline bool platform_socket_listen_address(
    const char *text, uint16_t port, bool dual_stack,
    struct sockaddr_storage *ss, socklen_t *length)
{
    if (!ss || !length)
        return false;
    memset(ss, 0, sizeof(*ss));
    const bool wildcard = text == NULL || text[0] == '\0';
    unsigned char v4[4] = {0};
    unsigned char v6[16] = {0};
    bool is_v4 = !dual_stack;
    if (!wildcard) {
        if (strlen(text) >= PLATFORM_IPV6_ADDRESS_TEXT_SIZE || strchr(text, '%'))
            return false;
        is_v4 = platform_socket_parse_address(AF_INET, text, v4) == 1;
        if (!is_v4) {
            static const unsigned char mapped[12] = {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
            if (platform_socket_parse_address(AF_INET6, text, v6) != 1 ||
                memcmp(v6, mapped, sizeof(mapped)) == 0)
                return false;
        } else if (dual_stack) {
            v6[10] = 0xff;
            v6[11] = 0xff;
            memcpy(v6 + 12, v4, 4);
            is_v4 = false;
        }
    }
    if (is_v4) {
        struct sockaddr_in *a = (struct sockaddr_in *)ss;
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        memcpy(&a->sin_addr, v4, 4);
        *length = sizeof(*a);
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)ss;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        memcpy(&a->sin6_addr, v6, 16);
        *length = sizeof(*a);
    }
    return true;
}

/* Writes the numeric address and port a bound socket listens on. */
static inline bool platform_socket_local_name(platform_socket_t sock,
                                              char *text, size_t text_size,
                                              uint16_t *port)
{
    struct sockaddr_storage ss;
    socklen_t length = sizeof(ss);
    if (sock == PLATFORM_SOCKET_INVALID || !text || text_size == 0 || !port ||
        getsockname(sock, (struct sockaddr *)&ss, &length) != 0)
        return false;
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&ss;
        *port = ntohs(a->sin_port);
        return platform_socket_format_address(AF_INET, &a->sin_addr, text, text_size);
    }
    if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&ss;
        *port = ntohs(a->sin6_port);
        return platform_socket_format_address(AF_INET6, &a->sin6_addr, text, text_size);
    }
    return false;
}

#define ZCL_SOCKET_IOV_MAX 16u
#define ZCL_SOCKET_BATCH_MAX 16u

typedef struct { const void *base; size_t len; } zcl_iovec_ro;
typedef struct { void *base; size_t len; } zcl_iovec_rw;

enum zcl_sock_io_status {
    ZCL_SOCK_OK, ZCL_SOCK_WOULD_BLOCK, ZCL_SOCK_INTR, ZCL_SOCK_CLOSED,
    ZCL_SOCK_ERR, ZCL_SOCK_TRUNCATED, ZCL_SOCK_NOT_ATTEMPTED,
    ZCL_SOCK_SHORT_BATCH, /* Kernel did not report why the prefix stopped. */
};

typedef struct { size_t index, offset; } zcl_iov_cursor;
typedef struct {
    size_t count; /* Bytes for stream operations, datagrams for batches. */
    enum zcl_sock_io_status status;
    int native_error; /* Zero when no native error was reported. */
} zcl_sock_io_result;

typedef struct {
    struct sockaddr_storage address;
    size_t len;
} zcl_socket_endpoint;

enum { ZCL_SOCK_DGRAM_TRUNCATED = 1u };
typedef struct {
    size_t bytes; /* Bytes copied or sent. Discard truncated payloads. */
    unsigned flags;
    enum zcl_sock_io_status status;
} zcl_socket_datagram_result;

typedef struct {
    const zcl_iovec_ro *iov;
    size_t iov_count;
    zcl_socket_endpoint endpoint; /* len == 0 for connected UDP. */
    zcl_socket_datagram_result result;
} zcl_socket_send_datagram;

typedef struct {
    const zcl_iovec_rw *iov;
    size_t iov_count;
    zcl_socket_endpoint endpoint; /* Output source address. */
    zcl_socket_datagram_result result;
} zcl_socket_recv_datagram;

/* Use nonblocking sockets. On platforms with SO_NOSIGPIPE, use sockets
 * prepared by socket_compat. Start a cursor at {0} and keep the vectors
 * unchanged while resuming. A successful zero-byte request performs no I/O.
 * Each vector list is bounded by ZCL_SOCKET_IOV_MAX and INT_MAX total bytes. */
zcl_sock_io_result zcl_sock_sendv(platform_socket_t sock,
    const zcl_iovec_ro *iov, size_t count, zcl_iov_cursor *cursor);
zcl_sock_io_result zcl_sock_recvv(platform_socket_t sock,
    const zcl_iovec_rw *iov, size_t count, zcl_iov_cursor *cursor);

/* UDP only. Each slot in the returned committed prefix has a result,
 * including empty and truncated datagrams. On a native failure with a known
 * reason, the first uncommitted slot also records that status. A Linux short
 * batch can hide the stop reason. Retry only the uncommitted suffix.
 * Validation errors reject the request before performing any I/O. */
zcl_sock_io_result zcl_sock_sendmmsg(platform_socket_t sock,
    zcl_socket_send_datagram *messages, size_t count);
zcl_sock_io_result zcl_sock_recvmmsg(platform_socket_t sock,
    zcl_socket_recv_datagram *messages, size_t count);

#endif
