/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: public contract for socket readiness, registration lifetimes, and wakes. */
#ifndef ZCL_PLATFORM_SOCKET_EVENTS_H
#define ZCL_PLATFORM_SOCKET_EVENTS_H

#include "platform/socket_compat.h"

#define ZCL_SOCKET_EVENTS_MAX 2048u

typedef struct zcl_socket_events zcl_socket_events;
typedef struct { uint64_t value; } zcl_socket_event_token;

enum zcl_socket_event_flags {
    ZCL_SOCKET_EVENT_READ = 1u,
    ZCL_SOCKET_EVENT_WRITE = 2u,
    ZCL_SOCKET_EVENT_HUP = 4u,
    ZCL_SOCKET_EVENT_ERR = 8u,
    ZCL_SOCKET_EVENT_PEER_EOF = 16u, /* HUP is a read-side EOF only. */
    ZCL_SOCKET_EVENT_INVALID = 32u, /* ERR is an invalid descriptor. */
};

enum zcl_socket_event_backend {
    ZCL_SOCKET_EVENTS_POLL,
    ZCL_SOCKET_EVENTS_WSAPOLL,
    ZCL_SOCKET_EVENTS_EPOLL,
    ZCL_SOCKET_EVENTS_KQUEUE,
};

typedef struct {
    zcl_socket_event_token token;
    size_t slot;
    unsigned flags;
} zcl_socket_event;

typedef struct {
    enum zcl_socket_event_backend readiness;
    bool io_uring_available;
    bool iocp_available;
} zcl_socket_event_capabilities;

/* One owner registers, waits, and destroys. Any thread may wake while the
 * instance is alive. Join wake producers before destroying the instance.
 * Sockets are borrowed and must remain open until removed. */
zcl_socket_events *zcl_socket_events_create(size_t capacity, bool force_poll);
void zcl_socket_events_destroy(zcl_socket_events *events);
enum zcl_socket_event_backend zcl_socket_events_backend(const zcl_socket_events *events);
/* Runtime probes create and close an empty completion queue. */
zcl_socket_event_capabilities zcl_socket_events_probe(const zcl_socket_events *events);

/* The owner chooses a vacant slot below capacity. Each socket descriptor may
 * have at most one active registration per set. Token value zero indicates failure.
 * Only READ and WRITE are valid interests. After removal, a token cannot
 * validate against a new registration in the same slot. */
zcl_socket_event_token zcl_socket_events_add(zcl_socket_events *events,
    size_t slot, platform_socket_t sock, unsigned interests);
/* Preserve the token and replace READ/WRITE interests for subsequent waits.
 * An unchanged mask succeeds without a kernel update. As for add, batched
 * kqueue errors surface at wait and may invalidate the registration. */
bool zcl_socket_events_modify(zcl_socket_events *events, zcl_socket_event_token token,
    unsigned interests);
bool zcl_socket_events_remove(zcl_socket_events *events, zcl_socket_event_token token);
bool zcl_socket_events_current(const zcl_socket_events *events, zcl_socket_event_token token);

/* Level-triggered. A negative timeout waits indefinitely. Return up to capacity
 * socket events, or -1 with native_error set. A coalesced wake is returned
 * separately even when no sockets are ready. Revalidate tokens before use
 * if the owner changed registrations after wait. */
int zcl_socket_events_wait(zcl_socket_events *events, zcl_socket_event *out,
    size_t capacity, int timeout_ms, bool *woke, int *native_error);
bool zcl_socket_events_wake(zcl_socket_events *events);

/* Owner only. Cumulative interrupted wait retries, always zero on Windows. */
uint64_t zcl_socket_events_eintr_retries(const zcl_socket_events *events);
#ifndef _WIN32
/* Test only. Interrupt the next attempt, using real elapsed time if elapsed_ms is zero. */
void zcl_socket_events_test_inject_eintr(zcl_socket_events *events, int elapsed_ms);
int zcl_socket_events_last_wait_ms(const zcl_socket_events *events);
#endif

#endif
