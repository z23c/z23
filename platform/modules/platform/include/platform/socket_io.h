/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: cross-platform completion/batch scatter-gather socket I/O interface
 * backed by Windows IOCP and POSIX poll/sendmsg/recvmsg. */
#ifndef ZCLASSIC_PLATFORM_SOCKET_IO_H
#define ZCLASSIC_PLATFORM_SOCKET_IO_H

#include "platform/socket_compat.h"

#if !defined(_WIN32)
#include <sys/uio.h>
#endif

#define ZCL_SOCK_IO_MAX_VECTORS 8

typedef struct zcl_sock_io_loop zcl_sock_io_loop;
typedef struct zcl_sock_io_op zcl_sock_io_op;

typedef struct {
    /* Initialize with {.handle = connected_socket}. Other fields are private. */
    platform_socket_t handle;
    zcl_sock_io_loop *loop;
    uintptr_t key;
    size_t pending;
#if !defined(_WIN32)
    short poll_events;
#if defined(__linux__)
    bool datagram;
#endif
#endif
} zcl_sock_io_socket;

typedef struct {
    void *base;
    size_t len;
} zcl_sock_io_vec;

typedef struct {
    zcl_sock_io_op *op; /* NULL for a wake notification */
    uintptr_t key;
    size_t bytes;
    int error; /* 0 on success, otherwise a Winsock error or errno */
} zcl_sock_io_completion;

/* Zero-initialize once. Treat fields as private and keep the address stable
 * from submission until wait delivers it or cancel_and_drain retires it. */
struct zcl_sock_io_op {
#if defined(_WIN32)
    OVERLAPPED overlapped;
    DWORD recv_flags;
    zcl_sock_io_completion completion;
    bool cancelling;
#else
    struct iovec vectors[ZCL_SOCK_IO_MAX_VECTORS];
    int vector_count;
    short events;
#endif
    zcl_sock_io_socket *socket;
    zcl_sock_io_op *next;
    zcl_sock_io_op **previous_link;
};

typedef struct {
    int receive_bytes;
    int send_bytes;
    uint32_t ideal_send_backlog_bytes;
    bool ideal_send_backlog_known;
} zcl_sock_io_tcp_tuning;

/* One owner serializes calls on a loop. Other threads may wake it while its
 * lifetime is guaranteed by the caller. Capacity bounds outstanding I/O. */
zcl_sock_io_loop *zcl_sock_io_loop_create(size_t capacity);
bool zcl_sock_io_loop_destroy(zcl_sock_io_loop *loop);

/* Socket setup (including connect/accept) is managed by the caller. Windows
 * sockets must support overlapped I/O and use normal IOCP notification mode.
 * Give each handle exactly one wrapper and keep it at a stable address. */
platform_socket_t zcl_sock_io_open_tcp_overlapped(int domain);
bool zcl_sock_io_associate(zcl_sock_io_loop *loop, zcl_sock_io_socket *sock,
                           uintptr_t key);
/* Close an associated socket only through this call. Refuses pending I/O.
 * Close all associated sockets before destroying their loop. On Linux a
 * native close error still consumes the descriptor and clears the wrapper. */
bool zcl_sock_io_close(zcl_sock_io_socket *sock);

/* 0 means accepted and exactly one completion is due, including immediate
 * success. Failure returns a native error and leaves the op reusable.
 * Vector descriptors are copied during submission. Their referenced storage
 * must stay live and unmodified by the caller until the op is retired.
 * Aggregate vector size must be in [1, INT_MAX]. Short transfers are
 * reported as-is. A successful zero-byte stream receive means EOF.
 * On POSIX a truncated datagram completes with EMSGSIZE and the number
 * of bytes copied. Discard that payload. */
int zcl_sock_io_sendv(zcl_sock_io_socket *sock, zcl_sock_io_op *op,
                      const zcl_sock_io_vec *vectors, size_t count);
int zcl_sock_io_recvv(zcl_sock_io_socket *sock, zcl_sock_io_op *op,
                      const zcl_sock_io_vec *vectors, size_t count);

/* Number of completions, 0 if none, or -1 on wait failure. -1 timeout means
 * infinite. Wake notifications may coalesce. Reuse ops after wait returns. */
int zcl_sock_io_wait(zcl_sock_io_loop *loop, zcl_sock_io_completion *completions,
                     size_t max_completions, int timeout_ms);
bool zcl_sock_io_wake(zcl_sock_io_loop *loop);

/* Retire the listed ops, including any that raced cancellation and finished.
 * Idle ops are allowed. Other completions remain available through wait.
 * If false, the caller must retain op/buffer storage and retry or keep
 * collecting completions. A successful return permits immediate reuse. */
bool zcl_sock_io_cancel_and_drain(zcl_sock_io_socket *sock,
                                 zcl_sock_io_op *const *ops, size_t count);

/* Buffer sizes are getsockopt observations. The ideal backlog is optional and
 * available only on supported connected Windows TCP sockets. */
bool zcl_sock_io_query_tcp_tuning(platform_socket_t sock,
                                 zcl_sock_io_tcp_tuning *out);

#endif
