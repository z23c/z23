/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: Windows IOCP + WSABUF and POSIX poll/readv/writev implementation
 * of platform/socket_io.h. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "platform/socket_io.h"
#include "base/safe_alloc.h"

#include <stdlib.h>

#if !defined(_WIN32)
#include "platform/pipe_compat.h"
#endif

struct zcl_sock_io_loop {
    size_t capacity;
    size_t pending;
    size_t sockets;
    zcl_sock_io_op *head;
    zcl_sock_io_op **tail;
#if defined(_WIN32)
    HANDLE port;
    bool woken;
#else
    int wake_pipe[2];
    struct pollfd *poll_fds;
    zcl_sock_io_op **poll_ops;
#endif
};

static void queue_op(zcl_sock_io_loop *loop, zcl_sock_io_op *op)
{
    op->next = NULL;
    op->previous_link = loop->tail;
    *loop->tail = op;
    loop->tail = &op->next;
}

static void unqueue_op(zcl_sock_io_loop *loop, zcl_sock_io_op *op)
{
    *op->previous_link = op->next;
    if (op->next)
        op->next->previous_link = op->previous_link;
    else
        loop->tail = op->previous_link;
    op->next = NULL;
    op->previous_link = NULL;
}

static void retire_op(zcl_sock_io_op *op)
{
    op->socket->pending--;
    op->socket->loop->pending--;
    op->socket = NULL;
}

#if defined(_WIN32)

#define IO_INVALID WSAEINVAL
#define IO_BUSY WSAEALREADY
#define IO_FULL WSAENOBUFS
#define IO_BATCH 64

static bool open_loop(zcl_sock_io_loop *loop)
{
    loop->port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    return loop->port != NULL;
}

static void close_loop(zcl_sock_io_loop *loop)
{
    CloseHandle(loop->port);
}

static platform_socket_t open_tcp_overlapped_arm(int domain)
{
    if (!platform_socket_runtime_init()) return PLATFORM_SOCKET_INVALID;
    return WSASocketW(domain, SOCK_STREAM, IPPROTO_TCP, NULL, 0,
                      WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
}

static bool associate_socket(zcl_sock_io_loop *loop, platform_socket_t sock,
                             uintptr_t key)
{
    return CreateIoCompletionPort((HANDLE)sock, loop->port, key, 0)
           == loop->port;
}

static int submit_vectors(zcl_sock_io_socket *sock, zcl_sock_io_op *op,
                          const zcl_sock_io_vec *vectors, size_t count,
                          bool sending)
{
    WSABUF buffers[ZCL_SOCK_IO_MAX_VECTORS];
    for (size_t i = 0; i < count; i++)
        buffers[i] = (WSABUF){.len = (ULONG)vectors[i].len,
                             .buf = vectors[i].base};
    op->overlapped = (OVERLAPPED){0};
    op->recv_flags = 0;
    int rc;
    if (sending)
        rc = WSASend(sock->handle, buffers, (DWORD)count, NULL, 0,
                     &op->overlapped, NULL);
    else
        rc = WSARecv(sock->handle, buffers, (DWORD)count, NULL, &op->recv_flags,
                     &op->overlapped, NULL);
    if (rc == 0) return 0;
    int error = WSAGetLastError();
    return error == WSA_IO_PENDING ? 0 : error;
}

static int read_packets(zcl_sock_io_loop *loop, OVERLAPPED_ENTRY *packets,
                        ULONG limit, int timeout_ms)
{
    ULONG received = 0;
    DWORD timeout = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
    if (GetQueuedCompletionStatusEx(loop->port, packets, limit, &received,
                                    timeout, FALSE))
        return (int)received;
    return GetLastError() == WAIT_TIMEOUT ? 0 : -1;
}

static zcl_sock_io_completion decode_packet(const OVERLAPPED_ENTRY *packet)
{
    if (!packet->lpOverlapped) return (zcl_sock_io_completion){0};
    zcl_sock_io_op *op = (zcl_sock_io_op *)packet->lpOverlapped;
    int error = 0;
    DWORD bytes = packet->dwNumberOfBytesTransferred;
    if (op->overlapped.Internal != 0) {
        DWORD flags = 0;
        DWORD transferred = 0;
        if (WSAGetOverlappedResult(op->socket->handle, &op->overlapped,
                                   &transferred, FALSE, &flags))
            bytes = transferred;
        else
            error = WSAGetLastError();
    }
    return (zcl_sock_io_completion){op, packet->lpCompletionKey, bytes, error};
}

static int deliver_queued(zcl_sock_io_loop *loop, zcl_sock_io_completion *out,
                          size_t limit)
{
    size_t count = 0;
    while (loop->head && count < limit) {
        zcl_sock_io_op *op = loop->head;
        out[count++] = op->completion;
        unqueue_op(loop, op);
        retire_op(op);
    }
    if (loop->woken && count < limit) {
        out[count++] = (zcl_sock_io_completion){0};
        loop->woken = false;
    }
    return (int)count;
}

static int wait_io(zcl_sock_io_loop *loop, zcl_sock_io_completion *out,
                   size_t limit, int timeout_ms)
{
    if (loop->head || loop->woken) return deliver_queued(loop, out, limit);

    OVERLAPPED_ENTRY packets[IO_BATCH];
    ULONG batch = limit < IO_BATCH ? (ULONG)limit : IO_BATCH;
    int count = read_packets(loop, packets, batch, timeout_ms);
    for (int i = 0; i < count; i++) {
        out[i] = decode_packet(&packets[i]);
        if (out[i].op) retire_op(out[i].op);
    }
    return count;
}

static bool wake_arm(zcl_sock_io_loop *loop)
{
    return loop && PostQueuedCompletionStatus(loop->port, 0, 0, NULL) != 0;
}

static bool request_cancel(zcl_sock_io_op *op, size_t *waiting)
{
    if (!op->socket || op->cancelling) return true;
    if (op->previous_link) {
        unqueue_op(op->socket->loop, op);
        retire_op(op);
        return true;
    }
    if (!CancelIoEx((HANDLE)op->socket->handle, &op->overlapped) &&
        GetLastError() != ERROR_NOT_FOUND)
        return false;
    /* ERROR_NOT_FOUND can mean the completion packet is already queued. */
    op->cancelling = true;
    (*waiting)++;
    return true;
}

static bool drain_batch(zcl_sock_io_loop *loop, size_t *waiting)
{
    OVERLAPPED_ENTRY packets[IO_BATCH];
    int count = read_packets(loop, packets, IO_BATCH, -1);
    if (count <= 0) return false;
    for (int i = 0; i < count; i++) {
        if (!packets[i].lpOverlapped) {
            loop->woken = true;
            continue;
        }
        zcl_sock_io_op *op = (zcl_sock_io_op *)packets[i].lpOverlapped;
        if (op->cancelling) {
            retire_op(op);
            (*waiting)--;
        } else {
            op->completion = decode_packet(&packets[i]);
            queue_op(loop, op);
        }
    }
    return true;
}

static bool cancel_ops(zcl_sock_io_loop *loop, zcl_sock_io_op *const *ops,
                       size_t count)
{
    size_t waiting = 0;
    bool ok = true;
    for (size_t i = 0; i < count; i++) {
        if (!request_cancel(ops[i], &waiting)) {
            ok = false;
            break;
        }
    }
    while (waiting > 0) {
        if (!drain_batch(loop, &waiting)) {
            ok = false;
            break;
        }
    }
    for (size_t i = 0; i < count; i++)
        ops[i]->cancelling = false;
    return ok;
}

/* Older MinGW headers omit the named IOCTL. Keep the Winsock ABI encoding. */
#ifndef SIO_IDEAL_SEND_BACKLOG_QUERY
#define SIO_IDEAL_SEND_BACKLOG_QUERY _IOR('t', 123, u_long)
#endif

static void query_ideal_backlog(platform_socket_t sock,
                                zcl_sock_io_tcp_tuning *out)
{
    ULONG bytes = 0;
    DWORD returned = 0;
    if (WSAIoctl(sock, SIO_IDEAL_SEND_BACKLOG_QUERY, NULL, 0,
                 &bytes, sizeof(bytes), &returned, NULL, NULL) == 0 &&
        returned == sizeof(bytes)) {
        out->ideal_send_backlog_bytes = bytes;
        out->ideal_send_backlog_known = true;
    }
}

#else

#define IO_INVALID EINVAL
#define IO_BUSY EALREADY
#define IO_FULL ENOBUFS

static bool open_loop(zcl_sock_io_loop *loop)
{
    loop->poll_fds = zcl_calloc(loop->capacity + 1, sizeof(*loop->poll_fds), "socket_io_poll_fds");
    loop->poll_ops = zcl_calloc(loop->capacity, sizeof(*loop->poll_ops), "socket_io_poll_ops");
    if (loop->poll_fds && loop->poll_ops &&
        platform_pipe_cloexec_nonblock(loop->wake_pipe) == 0)
        return true;
    free(loop->poll_ops);
    free(loop->poll_fds);
    return false;
}

static void close_loop(zcl_sock_io_loop *loop)
{
    close(loop->wake_pipe[0]);
    close(loop->wake_pipe[1]);
    free(loop->poll_ops);
    free(loop->poll_fds);
}

static platform_socket_t open_tcp_overlapped_arm(int domain)
{
    return platform_socket_open(domain, SOCK_STREAM, IPPROTO_TCP, true, true);
}

static bool associate_socket(zcl_sock_io_loop *loop, platform_socket_t sock,
                             uintptr_t key)
{
    (void)loop;
    (void)key;
#ifdef SO_NOSIGPIPE
    int enabled = 1;
    if (setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)))
        return false;
#endif
    return platform_socket_set_nonblocking(sock, true);
}

static int submit_vectors(zcl_sock_io_socket *sock, zcl_sock_io_op *op,
                          const zcl_sock_io_vec *vectors, size_t count,
                          bool sending)
{
    for (size_t i = 0; i < count; i++)
        op->vectors[i] = (struct iovec){vectors[i].base, vectors[i].len};
    op->vector_count = (int)count;
    op->events = sending ? POLLOUT : POLLIN;
    queue_op(sock->loop, op);
    return 0;
}

static ssize_t write_vectors(zcl_sock_io_op *op)
{
    int fd = op->socket->handle;
#if defined(__linux__)
    sigset_t blocked, previous, pending;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    int error = pthread_sigmask(SIG_BLOCK, &blocked, &previous);
    if (error) return platform_pipe_write_error(error);

    ssize_t bytes = -1;
    int saved = 0;
    if (sigpending(&pending) == 0) {
        bytes = writev(fd, op->vectors, op->vector_count);
        saved = bytes < 0 ? errno : 0;
        if (bytes < 0 && saved == EPIPE &&
            sigismember(&pending, SIGPIPE) == 0 &&
            !platform_pipe_drain_sigpipe(&blocked)) {
            bytes = -1;
            saved = EIO;
        }
    } else {
        saved = errno;
    }
    if (pthread_sigmask(SIG_SETMASK, &previous, NULL) != 0)
        return platform_pipe_write_error(EIO);
    errno = saved;
    return bytes;
#else
    return writev(fd, op->vectors, op->vector_count);
#endif
}

static bool process_ready(zcl_sock_io_loop *loop, zcl_sock_io_op *op,
                          zcl_sock_io_completion *out)
{
    ssize_t bytes = op->events == POLLOUT ? write_vectors(op) :
        readv(op->socket->handle, op->vectors, op->vector_count);
    int error = bytes < 0 ? errno : 0;
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) return false;
    *out = (zcl_sock_io_completion){op, op->socket->key,
                                    bytes < 0 ? 0 : (size_t)bytes, error};
    unqueue_op(loop, op);
    retire_op(op);
    return true;
}

static size_t prepare_poll(zcl_sock_io_loop *loop)
{
    loop->poll_fds[0] = (struct pollfd){.fd = loop->wake_pipe[0],
                                      .events = POLLIN};
    for (zcl_sock_io_op *op = loop->head; op; op = op->next)
        op->socket->poll_events = 0;

    /* Only the oldest op for a socket/direction may run this turn. */
    size_t nfds = 1;
    for (zcl_sock_io_op *op = loop->head; op; op = op->next) {
        if (op->socket->poll_events & op->events) continue;
        op->socket->poll_events |= op->events;
        loop->poll_ops[nfds - 1] = op;
        loop->poll_fds[nfds++] = (struct pollfd){.fd = op->socket->handle,
                                               .events = op->events};
    }
    return nfds;
}

static bool take_wake(zcl_sock_io_loop *loop)
{
    char bytes[256];
    ssize_t received;
    do {
        received = read(loop->wake_pipe[0], bytes, sizeof(bytes));
    } while (received < 0 && errno == EINTR);
    return received > 0;
}

static int wait_io(zcl_sock_io_loop *loop, zcl_sock_io_completion *out,
                   size_t limit, int timeout_ms)
{
    size_t nfds = prepare_poll(loop);
    int ready = poll(loop->poll_fds, (nfds_t)nfds, timeout_ms);
    if (ready <= 0) return ready;

    size_t count = 0;
    if (loop->poll_fds[0].revents && take_wake(loop))
        out[count++] = (zcl_sock_io_completion){0};
    for (size_t i = 1; i < nfds && count < limit; i++)
        if (loop->poll_fds[i].revents &&
            process_ready(loop, loop->poll_ops[i - 1], &out[count]))
            count++;
    return (int)count;
}

static bool wake_arm(zcl_sock_io_loop *loop)
{
    if (!loop) return false;
    const char byte = 1;
    ssize_t result;
    do {
        result = write(loop->wake_pipe[1], &byte, sizeof(byte));
    } while (result < 0 && errno == EINTR);
    return result == 1 || (result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
}

static bool cancel_ops(zcl_sock_io_loop *loop, zcl_sock_io_op *const *ops,
                       size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (!ops[i]->socket) continue;
        unqueue_op(loop, ops[i]);
        retire_op(ops[i]);
    }
    return true;
}

#endif

platform_socket_t zcl_sock_io_open_tcp_overlapped(int domain)
{
    return open_tcp_overlapped_arm(domain);
}

bool zcl_sock_io_wake(zcl_sock_io_loop *loop)
{
    return wake_arm(loop);
}

zcl_sock_io_loop *zcl_sock_io_loop_create(size_t capacity)
{
    if (!capacity || capacity >= INT_MAX) return NULL;
    zcl_sock_io_loop *loop = zcl_calloc(1, sizeof(*loop), "socket_io_loop");
    if (!loop) return NULL;
    loop->capacity = capacity;
    loop->tail = &loop->head;
    if (open_loop(loop)) return loop;
    free(loop);
    return NULL;
}

bool zcl_sock_io_loop_destroy(zcl_sock_io_loop *loop)
{
    if (!loop || loop->sockets) return false;
    close_loop(loop);
    free(loop);
    return true;
}

bool zcl_sock_io_associate(zcl_sock_io_loop *loop, zcl_sock_io_socket *sock,
                           uintptr_t key)
{
    if (!loop || !sock || sock->loop || sock->handle == PLATFORM_SOCKET_INVALID)
        return false;
    if (!associate_socket(loop, sock->handle, key)) return false;
    sock->loop = loop;
    sock->key = key;
    loop->sockets++;
    return true;
}

bool zcl_sock_io_close(zcl_sock_io_socket *sock)
{
    if (!sock || !sock->loop || sock->pending) return false;
    int result = platform_socket_close(sock->handle);
#if !defined(__linux__)
    if (result != 0) return false;
#endif
    /* Linux can release the fd even when close reports an error. */
    sock->loop->sockets--;
    *sock = (zcl_sock_io_socket){.handle = PLATFORM_SOCKET_INVALID};
    return result == 0;
}

static bool valid_vectors(const zcl_sock_io_vec *vectors, size_t count)
{
    if (!vectors || !count || count > ZCL_SOCK_IO_MAX_VECTORS) return false;
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        size_t len = vectors[i].len;
        if (len > INT_MAX - total || (len && !vectors[i].base)) return false;
        total += len;
    }
    return total > 0;
}

static int submit(zcl_sock_io_socket *sock, zcl_sock_io_op *op,
                  const zcl_sock_io_vec *vectors, size_t count, bool sending)
{
    if (!sock || !sock->loop || !op || !valid_vectors(vectors, count))
        return IO_INVALID;
    if (op->socket) return IO_BUSY;
    if (sock->loop->pending == sock->loop->capacity) return IO_FULL;
    int error = submit_vectors(sock, op, vectors, count, sending);
    if (error) return error;
    op->socket = sock;
    sock->pending++;
    sock->loop->pending++;
    return 0;
}

int zcl_sock_io_sendv(zcl_sock_io_socket *sock, zcl_sock_io_op *op,
                      const zcl_sock_io_vec *vectors, size_t count)
{
    return submit(sock, op, vectors, count, true);
}

int zcl_sock_io_recvv(zcl_sock_io_socket *sock, zcl_sock_io_op *op,
                      const zcl_sock_io_vec *vectors, size_t count)
{
    return submit(sock, op, vectors, count, false);
}

int zcl_sock_io_wait(zcl_sock_io_loop *loop, zcl_sock_io_completion *completions,
                     size_t max_completions, int timeout_ms)
{
    if (!loop || !completions || !max_completions || max_completions > INT_MAX ||
        timeout_ms < -1)
        return -1;
    return wait_io(loop, completions, max_completions, timeout_ms);
}

bool zcl_sock_io_cancel_and_drain(zcl_sock_io_socket *sock,
                                 zcl_sock_io_op *const *ops, size_t count)
{
    if (!sock || !sock->loop || (!ops && count)) return false;
    for (size_t i = 0; i < count; i++)
        if (!ops[i] || (ops[i]->socket && ops[i]->socket != sock)) return false;
    return cancel_ops(sock->loop, ops, count);
}

bool zcl_sock_io_query_tcp_tuning(platform_socket_t sock,
                                 zcl_sock_io_tcp_tuning *out)
{
    if (!out) return false;
    *out = (zcl_sock_io_tcp_tuning){0};
    int receive = platform_socket_get_receive_buffer(sock, &out->receive_bytes);
    int send = platform_socket_get_send_buffer(sock, &out->send_bytes);
    if (receive || send) return false;
#if defined(_WIN32)
    query_ideal_backlog(sock, out);
#endif
    return true;
}
