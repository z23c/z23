/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: portable readiness registration, bounded waits, and wake notifications. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "platform/socket_events.h"
#include "base/safe_alloc.h"
#include "platform/clock.h"

#include <stdatomic.h>
#include <stdlib.h>

#if defined(__linux__)
#include <sys/epoll.h>
#include <sys/eventfd.h>
#if __has_include(<linux/io_uring.h>)
#include <linux/io_uring.h>
#include <sys/syscall.h>
#endif
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__DragonFly__) || \
      defined(__NetBSD__) || defined(__OpenBSD__)
#include <sys/event.h>
#define ZCL_HAVE_KQUEUE 1
#endif

static_assert(ZCL_SOCKET_EVENTS_MAX <= UINT16_MAX + 1u);

struct socket_registration {
    zcl_socket_event_token token;
    unsigned interests;
    platform_socket_t sock;
    size_t output_index;
};

struct zcl_socket_events {
    enum zcl_socket_event_backend backend;
    size_t capacity;
    size_t poll_start;
    size_t poll_count;
    uint64_t generation;
    uint64_t eintr_retries;
#ifndef _WIN32
    bool inject_eintr;
    int inject_elapsed_ms;
    int last_wait_ms;
#endif
    platform_socket_t wake_pair[2];
    atomic_bool wake_pending;
    int queue_fd;
    int wake_fd;
    struct socket_registration slots[ZCL_SOCKET_EVENTS_MAX];
    platform_socket_pollfd pollfds[ZCL_SOCKET_EVENTS_MAX + 1];
#if defined(__linux__)
    struct epoll_event ready[ZCL_SOCKET_EVENTS_MAX + 1];
#elif defined(ZCL_HAVE_KQUEUE)
    struct kevent ready[ZCL_SOCKET_EVENTS_MAX];
#ifdef EV_RECEIPT
    struct kevent changes[ZCL_SOCKET_EVENTS_MAX];
    int pending;
#endif
#endif
};

static size_t token_slot(zcl_socket_event_token token)
{
    return (size_t)(token.value & UINT16_MAX);
}

bool zcl_socket_events_current(const zcl_socket_events *events,
                               zcl_socket_event_token token)
{
    size_t slot = token_slot(token);
    return token.value && slot < events->capacity &&
           events->slots[slot].token.value == token.value;
}

#if defined(__linux__)
static bool init_epoll(zcl_socket_events *events)
{
    int queue = epoll_create1(EPOLL_CLOEXEC);
    if (queue < 0)
        return false;
    int wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    struct epoll_event registration = {.events = EPOLLIN};
    if (wake >= 0 && epoll_ctl(queue, EPOLL_CTL_ADD, wake, &registration) == 0) {
        events->queue_fd = queue;
        events->wake_fd = wake;
        events->backend = ZCL_SOCKET_EVENTS_EPOLL;
        return true;
    }
    if (wake >= 0)
        close(wake);
    close(queue);
    return false;
}
#elif defined(ZCL_HAVE_KQUEUE) && defined(EVFILT_USER)
static bool init_kqueue(zcl_socket_events *events)
{
    if (sizeof(uintptr_t) < sizeof(uint64_t))
        return false;
    int queue = kqueue();
    if (queue < 0)
        return false;
    struct kevent registration;
    EV_SET(&registration, 0, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, 0);
    if (fcntl(queue, F_SETFD, FD_CLOEXEC) == 0 &&
        kevent(queue, &registration, 1, NULL, 0, NULL) == 0) {
        events->queue_fd = queue;
        events->backend = ZCL_SOCKET_EVENTS_KQUEUE;
        return true;
    }
    close(queue);
    return false;
}
#endif

static bool init_poll(zcl_socket_events *events)
{
    if (!platform_socket_pair(events->wake_pair))
        return false;
    for (size_t i = 0; i < 2; ++i) {
        platform_socket_t sock = events->wake_pair[i];
#ifdef _WIN32
        if (platform_socket_set_no_delay(sock, true) != 0)
            return false;
#else
        if (fcntl(sock, F_SETFD, FD_CLOEXEC) != 0)
            return false;
#endif
        if (!platform_socket_set_nonblocking(sock, true))
            return false;
    }
    return true;
}

zcl_socket_events *zcl_socket_events_create(size_t capacity, bool force_poll)
{
    if (!capacity || capacity > ZCL_SOCKET_EVENTS_MAX)
        return NULL;
    zcl_socket_events *events = zcl_calloc(1, sizeof(*events), "socket-events");
    if (!events)
        return NULL;
    events->capacity = capacity;
    events->queue_fd = -1;
    events->wake_fd = -1;
    events->wake_pair[0] = PLATFORM_SOCKET_INVALID;
    events->wake_pair[1] = PLATFORM_SOCKET_INVALID;
    atomic_init(&events->wake_pending, false);
#if defined(__linux__)
    if (!force_poll && init_epoll(events))
        return events;
#elif defined(ZCL_HAVE_KQUEUE) && defined(EVFILT_USER)
    if (!force_poll && init_kqueue(events))
        return events;
#else
    (void)force_poll;
#endif
#ifdef _WIN32
    events->backend = ZCL_SOCKET_EVENTS_WSAPOLL;
#endif
    if (init_poll(events))
        return events;
    zcl_socket_events_destroy(events);
    return NULL;
}

void zcl_socket_events_destroy(zcl_socket_events *events)
{
    if (!events)
        return;
#ifndef _WIN32
    if (events->queue_fd >= 0)
        close(events->queue_fd);
    if (events->wake_fd >= 0)
        close(events->wake_fd);
#endif
    for (size_t i = 0; i < 2; ++i)
        if (events->wake_pair[i] != PLATFORM_SOCKET_INVALID)
            platform_socket_close(events->wake_pair[i]);
    free(events);
}

enum zcl_socket_event_backend zcl_socket_events_backend(const zcl_socket_events *events)
{
    return events->backend;
}

zcl_socket_event_capabilities zcl_socket_events_probe(const zcl_socket_events *events)
{
    zcl_socket_event_capabilities caps = {.readiness = events->backend};
#if defined(__linux__) && defined(SYS_io_uring_setup)
    struct io_uring_params params = {0};
    long ring = syscall(SYS_io_uring_setup, 1u, &params);
    if (ring >= 0) {
        caps.io_uring_available = true;
        close((int)ring);
    }
#elif defined(_WIN32)
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (port)
        caps.iocp_available = CloseHandle(port) != 0;
#endif
    return caps;
}

#ifdef ZCL_HAVE_KQUEUE
#ifdef EV_RECEIPT
static int kqueue_receipt_error(zcl_socket_events *events)
{
    const struct kevent *changes = events->changes;
    int error = 0;
    for (int i = 0; i < events->pending; ++i) {
        const struct kevent *receipt = &events->ready[i];
        if (!(receipt->flags & EV_ERROR) || receipt->ident != changes[i].ident ||
            receipt->filter != changes[i].filter)
            return EIO;
        int code = (int)receipt->data;
        if (!code || ((changes[i].flags & EV_DELETE) && (code == ENOENT || code == EBADF)))
            continue;
        if (!error)
            error = code;
        if (changes[i].flags & EV_ADD) {
            zcl_socket_event_token token = {(uintptr_t)changes[i].udata};
            if (zcl_socket_events_current(events, token))
                events->slots[token_slot(token)].token.value = 0;
        }
    }
    return error;
}

/* The owner queues changes until wait. Keep receipts separate from readiness
 * so registration cannot consume a pending EVFILT_USER wake. */
static bool flush_kqueue(zcl_socket_events *events)
{
    int count = events->pending;
    if (!count)
        return true;
    struct kevent *changes = events->changes;
    /* A removed socket may already have closed or been reused. Replay only
     * deletes for retired tokens, in order before any replacement add. */
    for (int i = 0; i < count; ++i) {
        zcl_socket_event_token token = {(uintptr_t)changes[i].udata};
        if (!zcl_socket_events_current(events, token))
            changes[i].flags = EV_DELETE | EV_RECEIPT;
    }
    int n = kevent(events->queue_fd, changes, count, events->ready, count, NULL);
    if (n < 0)
        return false;
    /* Adds and deletes are idempotent on retry, including an incomplete reply. */
    if (n != count) {
        errno = EIO;
        return false;
    }
    int error = kqueue_receipt_error(events);
    /* On failure replay in order. Retired adds become deletes, undoing
     * a successful sibling filter without disturbing a replacement. */
    if (!error) {
        events->pending = 0;
        return true;
    }
    errno = error;
    return false;
}

static bool change_kqueue(zcl_socket_events *events, platform_socket_t sock,
    unsigned interests, unsigned short action, zcl_socket_event_token token)
{
    int needed = interests == (ZCL_SOCKET_EVENT_READ | ZCL_SOCKET_EVENT_WRITE) ? 2 : 1;
    if (events->pending > (int)ZCL_SOCKET_EVENTS_MAX - needed && !flush_kqueue(events))
        return false;
    struct kevent *next = events->changes + events->pending;
    if (interests & ZCL_SOCKET_EVENT_READ) {
        EV_SET(next, (uintptr_t)sock, EVFILT_READ, action | EV_RECEIPT,
               0, 0, (void *)(uintptr_t)token.value);
        ++next;
    }
    if (interests & ZCL_SOCKET_EVENT_WRITE) {
        EV_SET(next, (uintptr_t)sock, EVFILT_WRITE, action | EV_RECEIPT,
               0, 0, (void *)(uintptr_t)token.value);
        ++next;
    }
    events->pending = (int)(next - events->changes);
    return true;
}
#else
static bool kqueue_filter(zcl_socket_events *events, platform_socket_t sock,
    short filter, unsigned short action, zcl_socket_event_token token)
{
    struct kevent change;
    EV_SET(&change, (uintptr_t)sock, filter, action, 0, 0, (void *)(uintptr_t)token.value);
    return kevent(events->queue_fd, &change, 1, NULL, 0, NULL) == 0;
}

static bool change_kqueue(zcl_socket_events *events, platform_socket_t sock,
    unsigned interests, unsigned short action, zcl_socket_event_token token)
{
    if (action == EV_DELETE) {
        if ((interests & ZCL_SOCKET_EVENT_READ) &&
            !kqueue_filter(events, sock, EVFILT_READ, action, token) &&
            errno != ENOENT && errno != EBADF)
            return false;
        if ((interests & ZCL_SOCKET_EVENT_WRITE) &&
            !kqueue_filter(events, sock, EVFILT_WRITE, action, token) &&
            errno != ENOENT && errno != EBADF)
            return false;
        return true;
    }
    bool read = (interests & ZCL_SOCKET_EVENT_READ) != 0;
    if (read && !kqueue_filter(events, sock, EVFILT_READ, EV_ADD, token))
        return false;
    if ((interests & ZCL_SOCKET_EVENT_WRITE) &&
        !kqueue_filter(events, sock, EVFILT_WRITE, EV_ADD, token)) {
        int error = errno;
        if (read)
            (void)kqueue_filter(events, sock, EVFILT_READ, EV_DELETE, token);
        errno = error;
        return false;
    }
    return true;
}
#endif
#endif

static bool valid_interests(unsigned interests)
{
    return interests && !(interests & ~(unsigned)(ZCL_SOCKET_EVENT_READ | ZCL_SOCKET_EVENT_WRITE));
}

#ifdef ZCL_HAVE_KQUEUE
static bool update_kqueue(zcl_socket_events *events, platform_socket_t sock,
    unsigned old, unsigned interests, zcl_socket_event_token token)
{
    unsigned add = interests & ~old;
    unsigned drop = old & ~interests;
#ifdef EV_RECEIPT
    /* Reserve both entries for a filter swap before queuing either one. */
    if (add && drop && events->pending > (int)ZCL_SOCKET_EVENTS_MAX - 2 &&
        !flush_kqueue(events))
        return false;
#endif
    if (add && !change_kqueue(events, sock, add, EV_ADD, token))
        return false;
    if (!drop || change_kqueue(events, sock, drop, EV_DELETE, token))
        return true;
    if (add)
        (void)change_kqueue(events, sock, add, EV_DELETE, token);
    return false;
}
#endif

static bool register_native(zcl_socket_events *events, platform_socket_t sock,
    unsigned old, unsigned interests, zcl_socket_event_token token)
{
#if defined(__linux__)
    if (events->backend == ZCL_SOCKET_EVENTS_EPOLL) {
        struct epoll_event registration = {.data.u64 = token.value};
        if (interests & ZCL_SOCKET_EVENT_READ)
            registration.events |= EPOLLIN | EPOLLRDHUP;
        if (interests & ZCL_SOCKET_EVENT_WRITE)
            registration.events |= EPOLLOUT;
        int op = old ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
        return epoll_ctl(events->queue_fd, op, sock, &registration) == 0;
    }
#elif defined(ZCL_HAVE_KQUEUE)
    if (events->backend == ZCL_SOCKET_EVENTS_KQUEUE)
        return update_kqueue(events, sock, old, interests, token);
#endif
    (void)sock;
    (void)old;
    (void)interests;
    (void)token;
    events->poll_count = 0;
    return true;
}

bool zcl_socket_events_modify(zcl_socket_events *events, zcl_socket_event_token token,
    unsigned interests)
{
    if (!zcl_socket_events_current(events, token) || !valid_interests(interests))
        return false;
    struct socket_registration *slot = &events->slots[token_slot(token)];
    if (slot->interests == interests)
        return true;
    if (!register_native(events, slot->sock, slot->interests, interests, token))
        return false;
    slot->interests = interests;
    return true;
}

zcl_socket_event_token zcl_socket_events_add(zcl_socket_events *events,
    size_t slot, platform_socket_t sock, unsigned interests)
{
    zcl_socket_event_token invalid = {0};
    if (slot >= events->capacity || events->slots[slot].token.value ||
        sock == PLATFORM_SOCKET_INVALID || !valid_interests(interests) ||
        events->generation == (UINT64_MAX >> 16))
        return invalid;

    for (size_t i = 0; i < events->capacity; ++i) {
        const struct socket_registration *active = &events->slots[i];
        if (active->token.value && active->sock == sock)
            return invalid;
    }

    zcl_socket_event_token token = {(++events->generation << 16) | slot};
    if (!register_native(events, sock, 0, interests, token))
        return invalid;
    events->slots[slot] = (struct socket_registration){
        .token = token, .interests = interests, .sock = sock,
    };
    return token;
}

bool zcl_socket_events_remove(zcl_socket_events *events, zcl_socket_event_token token)
{
    if (!zcl_socket_events_current(events, token))
        return false;
    struct socket_registration *slot = &events->slots[token_slot(token)];
#if defined(__linux__)
    if (events->backend == ZCL_SOCKET_EVENTS_EPOLL &&
        epoll_ctl(events->queue_fd, EPOLL_CTL_DEL, slot->sock, NULL) != 0 &&
        errno != ENOENT && errno != EBADF)
        return false;
#elif defined(ZCL_HAVE_KQUEUE)
    if (events->backend == ZCL_SOCKET_EVENTS_KQUEUE &&
        !change_kqueue(events, slot->sock, slot->interests, EV_DELETE, token))
        return false;
#endif
    events->poll_count = 0;
    slot->token.value = 0;
    return true;
}

bool zcl_socket_events_wake(zcl_socket_events *events)
{
#if defined(__linux__)
    if (events->backend == ZCL_SOCKET_EVENTS_EPOLL) {
        if (atomic_exchange_explicit(&events->wake_pending, true, memory_order_acq_rel))
            return true;
        uint64_t one = 1;
        ssize_t n;
        int error;
        do {
            n = write(events->wake_fd, &one, sizeof(one));
            error = n < 0 ? errno : 0;
        } while (error == EINTR);
        if (n == sizeof(one) || platform_socket_error_would_block(error))
            return true;
        atomic_store_explicit(&events->wake_pending, false, memory_order_release);
        return false;
    }
#elif defined(ZCL_HAVE_KQUEUE) && defined(EVFILT_USER)
    if (events->backend == ZCL_SOCKET_EVENTS_KQUEUE) {
        struct kevent trigger;
        EV_SET(&trigger, 0, EVFILT_USER, 0, NOTE_TRIGGER, 0, 0);
        int rc;
        do {
            rc = kevent(events->queue_fd, &trigger, 1, NULL, 0, NULL);
        } while (rc < 0 && errno == EINTR);
        return rc == 0;
    }
#endif
    if (atomic_exchange_explicit(&events->wake_pending, true, memory_order_acq_rel))
        return true;
    char byte = 0;
    int n;
    int error;
    do {
        n = platform_socket_send(events->wake_pair[1], &byte, sizeof(byte));
        error = n < 0 ? platform_socket_last_error() : 0;
    } while (platform_socket_error_interrupted(error));
    if (n == 1)
        return true;
    atomic_store_explicit(&events->wake_pending, false, memory_order_release);
    (void)platform_socket_shutdown_both(events->wake_pair[1]);
    return false;
}

static bool consume_poll_wake(zcl_socket_events *events, int *error)
{
    /* Clear before reading exactly one byte. A producer that observes the
     * cleared flag can enqueue a new byte without this wait consuming it. */
    (void)atomic_exchange_explicit(&events->wake_pending, false, memory_order_acq_rel);
    char byte;
    int n;
    do {
        n = platform_socket_receive(events->wake_pair[0], &byte, sizeof(byte));
        *error = n < 0 ? platform_socket_last_error() : 0;
    } while (platform_socket_error_interrupted(*error));
    return n == 1;
}

static unsigned poll_flags(short ready)
{
    unsigned flags = 0;
    if (ready & PLATFORM_SOCKET_POLL_READ) flags |= ZCL_SOCKET_EVENT_READ;
    if (ready & PLATFORM_SOCKET_POLL_WRITE) flags |= ZCL_SOCKET_EVENT_WRITE;
    if (ready & POLLHUP) flags |= ZCL_SOCKET_EVENT_HUP;
    else if (ready & PLATFORM_SOCKET_POLL_PEER_HALF_CLOSE)
        flags |= ZCL_SOCKET_EVENT_HUP | ZCL_SOCKET_EVENT_PEER_EOF | ZCL_SOCKET_EVENT_READ;
    if (ready & POLLERR) flags |= ZCL_SOCKET_EVENT_ERR;
    if (ready & POLLNVAL) flags |= ZCL_SOCKET_EVENT_ERR | ZCL_SOCKET_EVENT_INVALID;
    return flags;
}

static size_t prepare_pollfds(zcl_socket_events *events)
{
    platform_socket_pollfd *fds = events->pollfds;
    fds[0] = (platform_socket_pollfd){
        .fd = events->wake_pair[0], .events = PLATFORM_SOCKET_POLL_READ,
    };
    size_t active = 1;
    for (size_t i = 0; i < events->capacity; ++i) {
        struct socket_registration *slot = &events->slots[i];
        if (!slot->token.value)
            continue;
        short interests = 0;
        if (slot->interests & ZCL_SOCKET_EVENT_READ)
            interests |= PLATFORM_SOCKET_POLL_READ | PLATFORM_SOCKET_POLL_PEER_HALF_CLOSE;
        if (slot->interests & ZCL_SOCKET_EVENT_WRITE)
            interests |= PLATFORM_SOCKET_POLL_WRITE;
        slot->output_index = active;
        fds[active++] = (platform_socket_pollfd){.fd = slot->sock, .events = interests};
    }
    return active;
}

#ifdef _WIN32
static int poll_once(platform_socket_pollfd *fds, size_t active, int timeout)
{
    int n = platform_socket_poll(fds, active, timeout);
    if (n >= 0 && (fds[0].revents & POLLNVAL)) {
        WSASetLastError(WSAENOTSOCK);
        return -1;
    }
    if (n != 0)
        return n;
    for (size_t i = 1; i < active; ++i)
        if (fds[i].revents & POLLNVAL)
            return 1; /* The caller only needs to know whether to scan revents. */
    return 0;
}

static int poll_descriptors(platform_socket_pollfd *fds, size_t active, int timeout)
{
    if (timeout && active > 1) {
        /* WSAPoll sets POLLNVAL but excludes those entries from its return
         * count and may block on the remaining valid sockets. */
        int n = poll_once(fds, active, 0);
        if (n != 0)
            return n;
    }
    return poll_once(fds, active, timeout);
}
#else
#define poll_descriptors platform_socket_poll
#endif

static int wait_poll(zcl_socket_events *events, zcl_socket_event *out,
    size_t capacity, int timeout, bool *woke, int *error)
{
    if (!events->poll_count)
        events->poll_count = prepare_pollfds(events);
    size_t active = events->poll_count;
    platform_socket_pollfd *fds = events->pollfds;
    int n = poll_descriptors(fds, active, timeout);
    if (n < 0)
        *error = platform_socket_last_error();
    if (n <= 0)
        return n;
    if (fds[0].revents) {
        if (!(fds[0].revents & PLATFORM_SOCKET_POLL_READ) ||
            !consume_poll_wake(events, error))
            return -1;
        *woke = true;
    }
    size_t count = 0;
    size_t index = events->poll_start;
    for (size_t i = 0; i < events->capacity && count < capacity; ++i) {
        struct socket_registration *slot = &events->slots[index];
        index = (index + 1) % events->capacity;
        if (!slot->token.value)
            continue;
        unsigned flags = poll_flags(fds[slot->output_index].revents);
        if ((flags & ZCL_SOCKET_EVENT_HUP) && (slot->interests & ZCL_SOCKET_EVENT_READ))
            flags |= ZCL_SOCKET_EVENT_READ;
        if (flags)
            out[count++] = (zcl_socket_event){slot->token, (size_t)(slot - events->slots), flags};
    }
    events->poll_start = index;
    return (int)count;
}

#if defined(__linux__)
static unsigned epoll_flags(uint32_t ready, unsigned interests)
{
    unsigned flags = 0;
    if (ready & EPOLLIN) flags |= ZCL_SOCKET_EVENT_READ;
    if (ready & EPOLLOUT) flags |= ZCL_SOCKET_EVENT_WRITE;
    if (ready & EPOLLERR) flags |= ZCL_SOCKET_EVENT_ERR;
    if (ready & EPOLLHUP) {
        flags |= ZCL_SOCKET_EVENT_HUP;
        if (interests & ZCL_SOCKET_EVENT_READ)
            flags |= ZCL_SOCKET_EVENT_READ;
    } else if (ready & EPOLLRDHUP)
        flags |= ZCL_SOCKET_EVENT_HUP | ZCL_SOCKET_EVENT_PEER_EOF | ZCL_SOCKET_EVENT_READ;
    return flags;
}

static int wait_epoll(zcl_socket_events *events, zcl_socket_event *out,
    size_t capacity, int timeout, bool *woke, int *error)
{
    /* With room for every slot, a wake need not displace socket readiness. */
    int limit = (int)capacity + (capacity >= events->capacity);
    int n = epoll_wait(events->queue_fd, events->ready, limit, timeout);
    if (n < 0)
        *error = errno;
    if (n <= 0)
        return n;
    size_t count = 0;
    for (int i = 0; i < n; ++i) {
        struct epoll_event ready = events->ready[i];
        zcl_socket_event_token token = {ready.data.u64};
        if (!token.value) {
            uint64_t pending;
            ssize_t bytes;
            do {
                bytes = read(events->wake_fd, &pending, sizeof(pending));
                *error = bytes < 0 ? errno : 0;
            } while (*error == EINTR);
            if (bytes != sizeof(pending))
                return -1;
            /* Producers before the exchange join this wake. A later producer
             * writes a fresh count that this read cannot consume. */
            (void)atomic_exchange_explicit(&events->wake_pending, false, memory_order_acq_rel);
            *woke = true;
        } else if (zcl_socket_events_current(events, token)) {
            unsigned flags = epoll_flags(ready.events, events->slots[token_slot(token)].interests);
            out[count++] = (zcl_socket_event){token, token_slot(token), flags};
        }
    }
    return (int)count;
}
#elif defined(ZCL_HAVE_KQUEUE)
static int wait_kqueue(zcl_socket_events *events, zcl_socket_event *out,
    size_t capacity, int timeout, bool *woke, int *error)
{
#ifdef EV_RECEIPT
    if (!flush_kqueue(events)) {
        *error = errno;
        return -1;
    }
#endif
    struct timespec delay = {timeout / 1000, (timeout % 1000) * 1000000L};
    int n = kevent(events->queue_fd, NULL, 0, events->ready, (int)capacity,
                   timeout < 0 ? NULL : &delay);
    if (n < 0)
        *error = errno;
    if (n <= 0)
        return n;
    size_t count = 0;
    for (int i = 0; i < n; ++i) {
        const struct kevent *ready = &events->ready[i];
        zcl_socket_event_token token = {(uintptr_t)ready->udata};
        if (!token.value) {
            *woke = true;
            continue;
        }
        if (!zcl_socket_events_current(events, token))
            continue;
        bool read = ready->filter == EVFILT_READ;
        unsigned flags = read ? ZCL_SOCKET_EVENT_READ : ZCL_SOCKET_EVENT_WRITE;
        if (ready->flags & EV_EOF)
            flags |= ZCL_SOCKET_EVENT_HUP | (read ? ZCL_SOCKET_EVENT_PEER_EOF : 0);
        if ((ready->flags & EV_ERROR) || ((ready->flags & EV_EOF) && ready->fflags))
            flags |= ZCL_SOCKET_EVENT_ERR;
        /* A descriptor can appear once per filter. Leave entries separate so
         * a bounded native wait can return either filter without buffering. */
        out[count++] = (zcl_socket_event){token, token_slot(token), flags};
    }
    return (int)count;
}
#endif

uint64_t zcl_socket_events_eintr_retries(const zcl_socket_events *events)
{
    return events->eintr_retries;
}

#ifndef _WIN32
void zcl_socket_events_test_inject_eintr(zcl_socket_events *events, int elapsed_ms)
{
    events->inject_eintr = true;
    events->inject_elapsed_ms = elapsed_ms;
}

int zcl_socket_events_last_wait_ms(const zcl_socket_events *events)
{
    return events->last_wait_ms;
}
#endif

static int wait_once(zcl_socket_events *events, zcl_socket_event *out,
    size_t capacity, int timeout_ms, bool *woke, int *native_error)
{
    *woke = false;
    *native_error = 0;
#ifndef _WIN32
    events->last_wait_ms = timeout_ms;
    if (events->inject_eintr) {
        events->inject_eintr = false;
        *native_error = EINTR;
        return -1;
    }
#endif
#if defined(__linux__)
    if (events->backend == ZCL_SOCKET_EVENTS_EPOLL)
        return wait_epoll(events, out, capacity, timeout_ms, woke, native_error);
#elif defined(ZCL_HAVE_KQUEUE)
    if (events->backend == ZCL_SOCKET_EVENTS_KQUEUE)
        return wait_kqueue(events, out, capacity, timeout_ms, woke, native_error);
#endif
    return wait_poll(events, out, capacity, timeout_ms, woke, native_error);
}

int zcl_socket_events_wait(zcl_socket_events *events, zcl_socket_event *out,
    size_t capacity, int timeout_ms, bool *woke, int *native_error)
{
    if (!out || !capacity) {
        *woke = false;
        *native_error = 0;
        return -1;
    }
    if (capacity > ZCL_SOCKET_EVENTS_MAX)
        capacity = ZCL_SOCKET_EVENTS_MAX;
#ifdef _WIN32
    /* WSAEINTR indicates cancellation of a blocking Winsock call. */
    return wait_once(events, out, capacity, timeout_ms, woke, native_error);
#else
    int64_t start = timeout_ms > 0 ? clock_now_monotonic_raw_us() : 0;
    int remaining = timeout_ms;
    for (;;) {
        int count = wait_once(events, out, capacity, remaining, woke, native_error);
        if (count >= 0 || *native_error != EINTR)
            return count;
        ++events->eintr_retries;
        int injected_ms = events->inject_elapsed_ms;
        events->inject_elapsed_ms = 0;
        if (timeout_ms > 0) {
            int64_t elapsed = injected_ms > 0 ? (int64_t)injected_ms * 1000
                                              : clock_now_monotonic_raw_us() - start;
            int64_t left = (int64_t)timeout_ms * 1000 - elapsed;
            /* Even at expiry perform a nonblocking check for pending events. */
            remaining = left > 0 ? (int)((left + 999) / 1000) : 0;
        }
    }
#endif
}
