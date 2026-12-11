/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: portable scatter/gather and bounded UDP batch I/O. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "platform/socket_compat.h"

#ifdef _WIN32
typedef WSABUF native_iov;
#else
#include <sys/uio.h>
typedef struct iovec native_iov;
#endif

typedef struct {
    native_iov spans[ZCL_SOCKET_IOV_MAX];
    size_t count;
    size_t bytes;
} socket_vector;

/* Native send and receive share a mutable pointer field. Sends only read it. */
static void vector_append(socket_vector *out, const char *base, size_t len)
{
#ifdef _WIN32
    out->spans[out->count++] = (WSABUF){.buf = (char *)base, .len = (ULONG)len};
#else
    out->spans[out->count++] = (struct iovec){.iov_base = (void *)base, .iov_len = len};
#endif
    out->bytes += len;
}

static bool vector_request_valid(size_t count, zcl_iov_cursor cursor, bool has_vectors)
{
    return count <= ZCL_SOCKET_IOV_MAX && cursor.index <= count &&
           (!count || has_vectors) && (cursor.index < count || !cursor.offset);
}

static bool vector_prepare(socket_vector *out, const zcl_iovec_ro *ro,
                           const zcl_iovec_rw *rw, size_t count,
                           zcl_iov_cursor cursor)
{
    if (!vector_request_valid(count, cursor, ro || rw))
        return false;
    *out = (socket_vector){0};
    size_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        zcl_iovec_ro span = ro ? ro[i] : (zcl_iovec_ro){rw[i].base, rw[i].len};
        if (span.len > (size_t)INT_MAX - total || (span.len && !span.base))
            return false;
        total += span.len;
        if (i < cursor.index)
            continue;
        size_t skip = i == cursor.index ? cursor.offset : 0;
        if (skip > span.len)
            return false;
        if (skip < span.len)
            vector_append(out, (const char *)span.base + skip, span.len - skip);
    }
    return true;
}

static enum zcl_sock_io_status status_for_error(int error)
{
    if (platform_socket_error_would_block(error))
        return ZCL_SOCK_WOULD_BLOCK;
    if (platform_socket_error_interrupted(error))
        return ZCL_SOCK_INTR;
    return ZCL_SOCK_ERR;
}

#ifndef _WIN32
static int send_flags(void)
{
#ifdef MSG_NOSIGNAL
    return MSG_DONTWAIT | MSG_NOSIGNAL;
#else
    return MSG_DONTWAIT; /* SO_NOSIGPIPE is set by socket_compat. */
#endif
}

static struct msghdr message_header(socket_vector *vector,
                                     zcl_socket_endpoint *endpoint,
                                     size_t address_len)
{
    return (struct msghdr){
        .msg_name = address_len ? &endpoint->address : NULL,
        .msg_namelen = (socklen_t)address_len,
        .msg_iov = vector->spans, .msg_iovlen = (int)vector->count,
    };
}
#endif

static zcl_sock_io_result vector_result(size_t bytes, int error,
                                       bool truncated, bool stream_receive)
{
    if (truncated)
        return (zcl_sock_io_result){bytes, ZCL_SOCK_TRUNCATED, error};
    if (error)
        return (zcl_sock_io_result){0, status_for_error(error), error};
    return (zcl_sock_io_result){bytes,
        stream_receive && !bytes ? ZCL_SOCK_CLOSED : ZCL_SOCK_OK, 0};
}

#ifdef _WIN32
static zcl_sock_io_result winsock_receive(platform_socket_t sock,
    socket_vector *vector, zcl_socket_endpoint *endpoint)
{
    DWORD bytes = 0, flags = 0;
    DWORD n = (DWORD)vector->count;
    if (!endpoint) {
        int rc = WSARecv(sock, vector->spans, n, &bytes, &flags, NULL, NULL);
        int error = rc != 0 ? WSAGetLastError() : 0;
        return vector_result(bytes, error, false, true);
    }
    int len = sizeof(endpoint->address);
    int rc = WSARecvFrom(sock, vector->spans, n, &bytes, &flags,
                        (struct sockaddr *)&endpoint->address, &len, NULL, NULL);
    int error = rc != 0 ? WSAGetLastError() : 0;
    bool truncated = error == WSAEMSGSIZE || (rc == 0 && (flags & MSG_PARTIAL));
    if (rc == 0 || truncated)
        endpoint->len = (size_t)len;
    return vector_result(error == WSAEMSGSIZE ? vector->bytes : bytes,
                         error, truncated, false);
}

static zcl_sock_io_result vector_io(platform_socket_t sock, socket_vector *vector,
                                   zcl_socket_endpoint *endpoint, bool receive)
{
    char empty = 0;
    if (!vector->count) {
        vector->spans[0] = (WSABUF){.buf = &empty};
        vector->count = 1;
    }
    if (receive)
        return winsock_receive(sock, vector, endpoint);
    DWORD bytes = 0;
    DWORD n = (DWORD)vector->count;
    int rc = endpoint && endpoint->len ?
        WSASendTo(sock, vector->spans, n, &bytes, 0,
                  (struct sockaddr *)&endpoint->address, (int)endpoint->len, NULL, NULL) :
        WSASend(sock, vector->spans, n, &bytes, 0, NULL, NULL);
    int error = rc != 0 ? WSAGetLastError() : 0;
    return vector_result(bytes, error, false, false);
}
#else
static zcl_sock_io_result vector_io_finish(ssize_t rc, const struct msghdr *msg,
    zcl_socket_endpoint *endpoint, bool receive, bool zero_capacity)
{
    if (rc < 0)
        return vector_result(0, errno, false, false);
    if (receive && endpoint)
        endpoint->len = msg->msg_namelen;
    bool truncated = receive &&
        ((msg->msg_flags & MSG_TRUNC) || (zero_capacity && rc > 0));
    return vector_result(zero_capacity ? 0 : (size_t)rc, 0, truncated,
                         receive && !endpoint);
}

static zcl_sock_io_result vector_io(platform_socket_t sock, socket_vector *vector,
                                   zcl_socket_endpoint *endpoint, bool receive)
{
    size_t len = endpoint ? (receive ? sizeof(endpoint->address) : endpoint->len) : 0;
    struct msghdr msg = message_header(vector, endpoint, len);
    char scratch;
    struct iovec empty = {.iov_base = &scratch, .iov_len = receive ? 1 : 0};
    bool zero_capacity = receive && !vector->count;
    if (!vector->count) {
        /* Darwin rejects sends with no iovec and can report success on a
         * zero-capacity receive even when the UDP queue is empty. */
        msg.msg_iov = &empty;
        msg.msg_iovlen = 1;
    }
    ssize_t rc = receive ? recvmsg(sock, &msg, MSG_DONTWAIT)
                         : sendmsg(sock, &msg, send_flags());
    return vector_io_finish(rc, &msg, endpoint, receive, zero_capacity);
}
#endif

static zcl_sock_io_result stream_io(platform_socket_t sock,
    const zcl_iovec_ro *ro, const zcl_iovec_rw *rw, size_t count,
    zcl_iov_cursor *cursor, bool receive)
{
    socket_vector vector;
    if (!cursor || !vector_prepare(&vector, ro, rw, count, *cursor))
        return (zcl_sock_io_result){0, ZCL_SOCK_ERR, 0};

    zcl_sock_io_result result = {0, ZCL_SOCK_OK, 0};
    if (vector.bytes)
        result = vector_io(sock, &vector, NULL, receive);
    if (result.status != ZCL_SOCK_OK)
        return result;
    size_t advanced = result.count;
    while (cursor->index < count) {
        size_t len = ro ? ro[cursor->index].len : rw[cursor->index].len;
        size_t remaining = len - cursor->offset;
        if (advanced < remaining) {
            cursor->offset += advanced;
            break;
        }
        advanced -= remaining;
        ++cursor->index;
        cursor->offset = 0;
    }
    return result;
}

zcl_sock_io_result zcl_sock_sendv(platform_socket_t sock,
    const zcl_iovec_ro *iov, size_t count, zcl_iov_cursor *cursor)
{
    return stream_io(sock, iov, NULL, count, cursor, false);
}

zcl_sock_io_result zcl_sock_recvv(platform_socket_t sock,
    const zcl_iovec_rw *iov, size_t count, zcl_iov_cursor *cursor)
{
    return stream_io(sock, NULL, iov, count, cursor, true);
}

static zcl_socket_datagram_result datagram_result(size_t bytes,
                                                 enum zcl_sock_io_status status)
{
    return (zcl_socket_datagram_result){bytes,
        status == ZCL_SOCK_TRUNCATED ? ZCL_SOCK_DGRAM_TRUNCATED : 0, status};
}

struct datagram_slot {
    socket_vector vector;
    zcl_socket_endpoint *endpoint;
    zcl_socket_datagram_result *result;
};

static bool prepare_datagrams(struct datagram_slot *slots,
    zcl_socket_send_datagram *send, zcl_socket_recv_datagram *recv, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        slots[i].endpoint = recv ? &recv[i].endpoint : &send[i].endpoint;
        slots[i].result = recv ? &recv[i].result : &send[i].result;
        *slots[i].result = datagram_result(0, ZCL_SOCK_NOT_ATTEMPTED);
        if (recv)
            slots[i].endpoint->len = 0;
    }
    for (size_t i = 0; i < count; ++i) {
        struct datagram_slot *slot = &slots[i];
        if (slot->endpoint->len > sizeof(slot->endpoint->address) ||
            !vector_prepare(&slot->vector, send ? send[i].iov : NULL,
                            recv ? recv[i].iov : NULL,
                            recv ? recv[i].iov_count : send[i].iov_count,
                            (zcl_iov_cursor){0})) {
            *slot->result = datagram_result(0, ZCL_SOCK_ERR);
            return false;
        }
    }
    return true;
}

#ifdef __linux__
static zcl_sock_io_result linux_datagram_batch(platform_socket_t sock,
    struct datagram_slot *slots, size_t count, bool receive)
{
    struct mmsghdr native[ZCL_SOCKET_BATCH_MAX] = {0};
    for (size_t i = 0; i < count; ++i) {
        struct datagram_slot *slot = &slots[i];
        size_t len = receive ? sizeof(slot->endpoint->address) : slot->endpoint->len;
        native[i].msg_hdr = message_header(&slot->vector, slot->endpoint, len);
    }
    int n = receive ? recvmmsg(sock, native, (unsigned)count, MSG_DONTWAIT, NULL)
                    : sendmmsg(sock, native, (unsigned)count, send_flags());
    int error = n < 0 ? errno : 0;
    if (n < 0) {
        enum zcl_sock_io_status status = status_for_error(error);
        if (error != ENOSYS)
            *slots[0].result = datagram_result(0, status);
        return (zcl_sock_io_result){0, status, error};
    }
    for (int i = 0; i < n; ++i) {
        if (receive)
            slots[i].endpoint->len = native[i].msg_hdr.msg_namelen;
        bool truncated = receive && (native[i].msg_hdr.msg_flags & MSG_TRUNC);
        *slots[i].result = datagram_result(native[i].msg_len,
            truncated ? ZCL_SOCK_TRUNCATED : ZCL_SOCK_OK);
    }
    return (zcl_sock_io_result){(size_t)n,
        (size_t)n == count ? ZCL_SOCK_OK : ZCL_SOCK_SHORT_BATCH, 0};
}
#endif

static zcl_sock_io_result datagram_batch(platform_socket_t sock,
    zcl_socket_send_datagram *send, zcl_socket_recv_datagram *recv, size_t count)
{
    if (count > ZCL_SOCKET_BATCH_MAX || (count && !send && !recv))
        return (zcl_sock_io_result){0, ZCL_SOCK_ERR, 0};
    if (!count)
        return (zcl_sock_io_result){0, ZCL_SOCK_OK, 0};

    struct datagram_slot slots[ZCL_SOCKET_BATCH_MAX];
    if (!prepare_datagrams(slots, send, recv, count))
        return (zcl_sock_io_result){0, ZCL_SOCK_ERR, 0};
#ifdef __linux__
    zcl_sock_io_result native = linux_datagram_batch(sock, slots, count, recv != NULL);
    if (native.native_error != ENOSYS)
        return native;
#endif
    for (size_t i = 0; i < count; ++i) {
        struct datagram_slot *slot = &slots[i];
        zcl_sock_io_result result = vector_io(sock, &slot->vector, slot->endpoint, recv != NULL);
        *slot->result = datagram_result(result.count, result.status);
        if (result.status != ZCL_SOCK_OK && result.status != ZCL_SOCK_TRUNCATED)
            return (zcl_sock_io_result){i, result.status, result.native_error};
    }
    return (zcl_sock_io_result){count, ZCL_SOCK_OK, 0};
}

zcl_sock_io_result zcl_sock_sendmmsg(platform_socket_t sock,
    zcl_socket_send_datagram *messages, size_t count)
{
    return datagram_batch(sock, messages, NULL, count);
}

zcl_sock_io_result zcl_sock_recvmmsg(platform_socket_t sock,
    zcl_socket_recv_datagram *messages, size_t count)
{
    return datagram_batch(sock, NULL, messages, count);
}
