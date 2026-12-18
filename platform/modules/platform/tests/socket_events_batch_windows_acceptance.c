/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: qualify and benchmark WSAPoll, wakes, and vectored WinSock I/O. */
#include "platform/socket_events.h"

#include <stdatomic.h>
#include <stdlib.h>

enum {
    WAIT_MS = 3000,
    IDLE_TIMEOUT_MS = 15,
    MIN_BLOCK_MS = 10,
    ASYNC_READ_TIMEOUT_MS = 500,
    ASYNC_SIGNAL_DELAY_MS = 50,
    WAKE_WATCHDOG_MS = 500,
    SAMPLES = 1000,
    READY_PAIRS = 64,
    STREAM_MIB = 32,
    STREAM_CHUNK = 64 * 1024,
    STREAM_IOVS = 8,
    UDP_BURST = 32,
    UDP_PAYLOAD = 1200,
    UDP_BATCHES = 2000,
};

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: %s (WinSock error %d)\n", \
                __func__, __LINE__, #expr, WSAGetLastError()); \
        return false; \
    } \
} while (0)

static LARGE_INTEGER clock_frequency;

static LONGLONG ticks(void)
{
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    return counter.QuadPart;
}

static double seconds(LONGLONG elapsed)
{
    return (double)elapsed / (double)clock_frequency.QuadPart;
}

static int compare_ticks(const void *left, const void *right)
{
    LONGLONG a = *(const LONGLONG *)left;
    LONGLONG b = *(const LONGLONG *)right;
    return (a > b) - (a < b);
}

static double percentile_us(const LONGLONG samples[SAMPLES], size_t percentile)
{
    size_t rank = (SAMPLES * percentile + 99) / 100;
    return seconds(samples[rank - 1]) * 1e6;
}

static void report_latency(const char *name, LONGLONG samples[SAMPLES])
{
    qsort(samples, SAMPLES, sizeof(*samples), compare_ticks);
    printf("%s (%d samples): p50=%.2f p95=%.2f p99=%.2f us\n", name, SAMPLES,
           percentile_us(samples, 50), percentile_us(samples, 95), percentile_us(samples, 99));
}

static void close_socket(platform_socket_t *sock)
{
    if (*sock != PLATFORM_SOCKET_INVALID) {
        platform_socket_close(*sock);
        *sock = PLATFORM_SOCKET_INVALID;
    }
}

static void close_pair(platform_socket_t pair[2])
{
    close_socket(&pair[0]);
    close_socket(&pair[1]);
}

static bool pair_nonblocking(platform_socket_t pair[2])
{
    CHECK(platform_socket_set_nonblocking(pair[0], true));
    CHECK(platform_socket_set_nonblocking(pair[1], true));
    return true;
}

static bool wait_ready(zcl_socket_events *set, zcl_socket_event *out,
                       size_t capacity, int timeout, int expected, bool wake_expected)
{
    bool woke;
    int error;
    int count = zcl_socket_events_wait(set, out, capacity, timeout, &woke, &error);
    if (count == expected && woke == wake_expected && !error)
        return true;
    fprintf(stderr, "wait: count=%d/%d, woke=%d/%d, native_error=%d\n",
            count, expected, woke, wake_expected, error);
    return false;
}

static bool registration_cases(zcl_socket_events *set, platform_socket_t pair[2])
{
    CHECK(zcl_socket_events_backend(set) == ZCL_SOCKET_EVENTS_WSAPOLL);
    for (size_t i = 0; i < 32; ++i) {
        zcl_socket_event_capabilities caps = zcl_socket_events_probe(set);
        CHECK(caps.readiness == ZCL_SOCKET_EVENTS_WSAPOLL);
        CHECK(caps.iocp_available && !caps.io_uring_available);
    }
    zcl_socket_event_token first = zcl_socket_events_add(set, 0, pair[1], ZCL_SOCKET_EVENT_READ);
    CHECK(zcl_socket_events_current(set, first));
    CHECK(!zcl_socket_events_add(set, 1, pair[1], ZCL_SOCKET_EVENT_WRITE).value);
    CHECK(!zcl_socket_events_add(set, 1, INVALID_SOCKET, ZCL_SOCKET_EVENT_READ).value);
    CHECK(zcl_socket_events_remove(set, first));

    zcl_socket_event_token next = zcl_socket_events_add(set, 0, pair[1], ZCL_SOCKET_EVENT_READ);
    CHECK(zcl_socket_events_current(set, next));
    CHECK(!zcl_socket_events_current(set, first));
    CHECK(!zcl_socket_events_remove(set, first));
    zcl_socket_event ready;
    CHECK(platform_socket_send(pair[0], "z", 1) == 1);
    CHECK(platform_socket_wait_readable(pair[1], WAIT_MS) == 1);
    CHECK(zcl_socket_events_wake(set));
    CHECK(wait_ready(set, &ready, 1, WAIT_MS, 1, true));
    CHECK(ready.slot == 0 && ready.token.value == next.value && ready.flags == ZCL_SOCKET_EVENT_READ);
    CHECK(zcl_socket_events_remove(set, next));
    return true;
}

static bool wake_burst(zcl_socket_events *set)
{
    for (size_t i = 0; i < 128; ++i)
        CHECK(zcl_socket_events_wake(set));
    return true;
}

static bool readiness_registration(void)
{
    zcl_socket_events *set = zcl_socket_events_create(2, true);
    platform_socket_t pair[2];
    bool opened = platform_socket_pair(pair);
    bool ok = set && opened && registration_cases(set, pair);
    zcl_socket_events_destroy(set);
    close_pair(pair);
    CHECK(ok);
    return true;
}

static bool check_idle_timeout(zcl_socket_events *set)
{
    zcl_socket_event ready;
    LONGLONG started = ticks();
    CHECK(wait_ready(set, &ready, 1, IDLE_TIMEOUT_MS, 0, false));
    double elapsed_ms = seconds(ticks() - started) * 1000;
    printf("Idle WSAPoll timeout = %.2f ms\n", elapsed_ms);
    CHECK(elapsed_ms >= MIN_BLOCK_MS);
    return true;
}

struct delayed_signal {
    zcl_socket_events *set;
    platform_socket_t writer;
    HANDLE done_event;
    bool watchdog_fired;
};

static DWORD WINAPI signal_after_delay(void *context)
{
    struct delayed_signal *signal = context;
    /* Let the waiter poll the idle descriptors before signaling. */
    Sleep(ASYNC_SIGNAL_DELAY_MS);
    if (!signal->done_event)
        return platform_socket_send(signal->writer, "b", 1) == 1 ? 0 : 1;

    bool ok = zcl_socket_events_wake(signal->set);
    DWORD done = WaitForSingleObject(signal->done_event, WAKE_WATCHDOG_MS);
    if (done != WAIT_OBJECT_0) {
        signal->watchdog_fired = true;
        /* Make the registered peer readable to release the infinite wait; if
         * that still does not unblock the waiter, terminate the process so a
         * broken wait(-1) cannot hang the test binary. */
        bool sent = platform_socket_send(signal->writer, "b", 1) == 1;
        if (!sent || WaitForSingleObject(signal->done_event, WAKE_WATCHDOG_MS) != WAIT_OBJECT_0) {
            fprintf(stderr, "signal_after_delay: infinite wait watchdog expired\n");
            fflush(stderr);
            TerminateProcess(GetCurrentProcess(), 1);
        }
        return 0;
    }
    return ok ? 0 : 1;
}

static bool join_signal_thread(HANDLE thread)
{
    DWORD joined = WaitForSingleObject(thread, INFINITE);
    DWORD status = 1;
    bool got_status = GetExitCodeThread(thread, &status);
    CloseHandle(thread);
    return joined == WAIT_OBJECT_0 && got_status && status == 0;
}

static bool check_delayed_read(zcl_socket_events *set, platform_socket_t pair[2],
                               zcl_socket_event_token token)
{
    struct delayed_signal signal = {.writer = pair[0]};
    HANDLE thread = CreateThread(NULL, 0, signal_after_delay, &signal, 0, NULL);
    CHECK(thread);
    zcl_socket_event ready;
    LONGLONG started = ticks();
    bool ok = wait_ready(set, &ready, 1, ASYNC_READ_TIMEOUT_MS, 1, false);
    double elapsed_ms = seconds(ticks() - started) * 1000;
    CHECK(join_signal_thread(thread));
    CHECK(ok && elapsed_ms >= MIN_BLOCK_MS);
    CHECK(ready.slot == 0 && ready.token.value == token.value && ready.flags == ZCL_SOCKET_EVENT_READ);
    char byte;
    CHECK(platform_socket_receive(pair[1], &byte, 1) == 1 && byte == 'b');
    return true;
}

static bool check_delayed_wake(zcl_socket_events *set, platform_socket_t writer)
{
    HANDLE done_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(done_event);
    struct delayed_signal signal = {.set = set, .writer = writer, .done_event = done_event};
    HANDLE thread = CreateThread(NULL, 0, signal_after_delay, &signal, 0, NULL);
    if (!thread) {
        CloseHandle(done_event);
        CHECK(thread);
    }

    zcl_socket_event ready;
    bool woke;
    int err;
    LONGLONG started = ticks();
    int n = zcl_socket_events_wait(set, &ready, 1, -1, &woke, &err);
    bool signaled = SetEvent(done_event) != 0;
    double elapsed_ms = seconds(ticks() - started) * 1000;
    bool joined = join_signal_thread(thread);
    CloseHandle(done_event);
    CHECK(joined && signaled);
    CHECK(!signal.watchdog_fired && n == 0 && woke && err == 0);
    CHECK(elapsed_ms >= MIN_BLOCK_MS);
    return true;
}

static bool readiness_blocking(void)
{
    zcl_socket_events *set = zcl_socket_events_create(1, false);
    platform_socket_t pair[2];
    bool opened = platform_socket_pair(pair);
    bool ok = false;
    if (set && opened && pair_nonblocking(pair)) {
        zcl_socket_event_token token = zcl_socket_events_add(set, 0, pair[1], ZCL_SOCKET_EVENT_READ);
        ok = token.value && check_idle_timeout(set) &&
             check_delayed_read(set, pair, token) && check_delayed_wake(set, pair[0]);
    }
    zcl_socket_events_destroy(set);
    close_pair(pair);
    CHECK(ok);
    return true;
}

enum peer_end { PEER_FIN, PEER_CLOSE, PEER_RESET, LOCAL_INVALID };

static bool check_graceful(zcl_socket_events *set, platform_socket_t pair[2], enum peer_end end)
{
    if (end == PEER_FIN) {
        CHECK(platform_socket_send(pair[0], "f", 1) == 1);
        CHECK(shutdown(pair[0], SD_SEND) == 0);
    } else {
        CHECK(platform_socket_close(pair[0]) == 0);
        pair[0] = INVALID_SOCKET;
    }
    zcl_socket_event ready;
    char byte;
    if (end == PEER_FIN) {
        CHECK(wait_ready(set, &ready, 1, WAIT_MS, 1, false));
        CHECK(ready.flags & ZCL_SOCKET_EVENT_READ);
        CHECK(platform_socket_receive(pair[1], &byte, 1) == 1 && byte == 'f');
    }
    CHECK(wait_ready(set, &ready, 1, WAIT_MS, 1, false));
    CHECK((ready.flags & (ZCL_SOCKET_EVENT_READ | ZCL_SOCKET_EVENT_HUP)) ==
          (ZCL_SOCKET_EVENT_READ | ZCL_SOCKET_EVENT_HUP));
    CHECK(!(ready.flags & ZCL_SOCKET_EVENT_ERR));
    CHECK(platform_socket_receive(pair[1], &byte, 1) == 0);
    if (end == PEER_FIN) {
        CHECK(platform_socket_send(pair[1], "r", 1) == 1);
        CHECK(platform_socket_wait_readable(pair[0], WAIT_MS) == 1);
        CHECK(platform_socket_receive(pair[0], &byte, 1) == 1 && byte == 'r');
    }
    printf("TCP %s flags=0x%x\n", end == PEER_FIN ? "half-close" : "close", ready.flags);
    return true;
}

static bool check_reset(zcl_socket_events *set, platform_socket_t pair[2])
{
    const struct linger abortive = {.l_onoff = 1, .l_linger = 0};
    CHECK(setsockopt(pair[0], SOL_SOCKET, SO_LINGER, (const char *)&abortive, sizeof(abortive)) == 0);
    CHECK(platform_socket_close(pair[0]) == 0);
    pair[0] = INVALID_SOCKET;
    zcl_socket_event ready;
    CHECK(wait_ready(set, &ready, 1, WAIT_MS, 1, false));
    CHECK(ready.flags & (ZCL_SOCKET_EVENT_ERR | ZCL_SOCKET_EVENT_HUP));
    char byte;
    CHECK(platform_socket_receive(pair[1], &byte, 1) == SOCKET_ERROR);
    CHECK(WSAGetLastError() == WSAECONNRESET);
    printf("TCP reset flags=0x%x\n", ready.flags);
    return true;
}

static bool check_invalid(zcl_socket_events *set, platform_socket_t *sock,
                          zcl_socket_event_token token)
{
    /* Deliberately violate the borrowed-socket lifetime to qualify POLLNVAL.
     * The internal wake socket is valid and idle. */
    CHECK(platform_socket_close(*sock) == 0);
    *sock = INVALID_SOCKET;
    zcl_socket_event ready;
    CHECK(wait_ready(set, &ready, 1, 0, 1, false));
    CHECK(ready.flags == (ZCL_SOCKET_EVENT_ERR | ZCL_SOCKET_EVENT_INVALID));
    ULONGLONG started = GetTickCount64();
    CHECK(wait_ready(set, &ready, 1, WAIT_MS, 1, false));
    CHECK(GetTickCount64() - started < WAIT_MS / 2);
    CHECK(ready.slot == 0 && ready.token.value == token.value);
    CHECK(ready.flags == (ZCL_SOCKET_EVENT_ERR | ZCL_SOCKET_EVENT_INVALID));
    CHECK(zcl_socket_events_remove(set, token));
    CHECK(wait_ready(set, &ready, 1, 0, 0, false));
    printf("TCP invalid flags=0x%x\n", ready.flags);
    return true;
}

static bool check_peer_end(zcl_socket_events *set, platform_socket_t pair[2], enum peer_end end)
{
    CHECK(pair_nonblocking(pair));
    zcl_socket_event_token token = zcl_socket_events_add(set, 0, pair[1], ZCL_SOCKET_EVENT_READ);
    CHECK(token.value);
    switch (end) {
    case PEER_FIN:
    case PEER_CLOSE:
        return check_graceful(set, pair, end);
    case PEER_RESET:
        return check_reset(set, pair);
    case LOCAL_INVALID:
        return check_invalid(set, &pair[1], token);
    }
    return false;
}

static bool readiness_peer_end(enum peer_end end)
{
    zcl_socket_events *set = zcl_socket_events_create(1, false);
    platform_socket_t pair[2];
    bool opened = platform_socket_pair(pair);
    bool ok = set && opened && check_peer_end(set, pair, end);
    zcl_socket_events_destroy(set);
    close_pair(pair);
    CHECK(ok);
    return true;
}

static bool bind_loopback(platform_socket_t sock, zcl_socket_endpoint *endpoint)
{
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    endpoint->len = sizeof(endpoint->address);
    CHECK(platform_socket_bind(sock, (const struct sockaddr *)&address, sizeof(address)) == 0);
    CHECK(platform_socket_local_address(sock, (struct sockaddr *)&endpoint->address,
                                        &endpoint->len) == 0);
    CHECK(endpoint->len == sizeof(address));
    return true;
}

static bool start_refusal(platform_socket_t held, platform_socket_t client)
{
    zcl_socket_endpoint endpoint = {0};
    /* A bound socket which never listens reserves the port throughout the test. */
    CHECK(bind_loopback(held, &endpoint));
    platform_socket_connect_fail_fast(client);
    CHECK(platform_socket_connect(client, (struct sockaddr *)&endpoint.address, endpoint.len)
          == SOCKET_ERROR);
    CHECK(WSAGetLastError() == WSAEWOULDBLOCK);
    return true;
}

static bool check_refusal(zcl_socket_events *set, platform_socket_t client)
{
    zcl_socket_event_token token = zcl_socket_events_add(set, 0, client, ZCL_SOCKET_EVENT_WRITE);
    CHECK(token.value);
    zcl_socket_event ready;
    CHECK(wait_ready(set, &ready, 1, WAIT_MS, 1, false));
    CHECK(ready.token.value == token.value);
    CHECK(ready.flags & (ZCL_SOCKET_EVENT_ERR | ZCL_SOCKET_EVENT_HUP));
    int error;
    CHECK(platform_socket_pending_error(client, &error) == 0);
    CHECK(error == WSAECONNREFUSED);
    printf("TCP refused flags=0x%x SO_ERROR=%d\n", ready.flags, error);
    return true;
}

static bool readiness_refused(void)
{
    platform_socket_t held = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    platform_socket_t client = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    zcl_socket_events *set = zcl_socket_events_create(1, false);
    bool ok = set && held != INVALID_SOCKET && client != INVALID_SOCKET &&
              start_refusal(held, client) && check_refusal(set, client);
    zcl_socket_events_destroy(set);
    close_socket(&client);
    close_socket(&held);
    CHECK(ok);
    return true;
}

struct wake_worker {
    zcl_socket_events *set;
    HANDLE request;
    HANDLE primed;
    atomic_bool stopping;
    _Atomic LONGLONG started;
};

static DWORD WINAPI wake_worker_main(void *context)
{
    struct wake_worker *worker = context;
    if (!wake_burst(worker->set) || !SetEvent(worker->primed))
        return 1;
    while (WaitForSingleObject(worker->request, WAIT_MS) == WAIT_OBJECT_0) {
        if (atomic_load(&worker->stopping))
            return 0;
        /* Give the waiter time to enter WSAPoll before taking the sample. */
        LONGLONG pause_until = ticks() + clock_frequency.QuadPart / 10000;
        while (ticks() < pause_until)
            YieldProcessor();
        atomic_store(&worker->started, ticks());
        if (!zcl_socket_events_wake(worker->set))
            return 1;
    }
    return 1;
}

static bool collect_wakes(struct wake_worker *worker)
{
    zcl_socket_event ready;
    CHECK(WaitForSingleObject(worker->primed, WAIT_MS) == WAIT_OBJECT_0);
    CHECK(wait_ready(worker->set, &ready, 1, 0, 0, true));
    CHECK(wait_ready(worker->set, &ready, 1, 0, 0, false));
    LONGLONG samples[SAMPLES];
    for (size_t i = 0; i < SAMPLES; ++i) {
        CHECK(SetEvent(worker->request));
        CHECK(wait_ready(worker->set, &ready, 1, WAIT_MS, 0, true));
        samples[i] = ticks() - atomic_load(&worker->started);
        CHECK(samples[i] >= 0);
    }
    report_latency("Cross-thread wake", samples);
    return true;
}

static bool benchmark_wake(void)
{
    struct wake_worker worker = {
        .set = zcl_socket_events_create(1, false),
        .request = CreateEventW(NULL, FALSE, FALSE, NULL),
        .primed = CreateEventW(NULL, FALSE, FALSE, NULL),
    };
    atomic_init(&worker.stopping, false);
    atomic_init(&worker.started, 0);
    HANDLE thread = worker.set && worker.request && worker.primed
        ? CreateThread(NULL, 0, wake_worker_main, &worker, 0, NULL) : NULL;
    bool ok = thread && collect_wakes(&worker);
    if (thread) {
        DWORD result;
        atomic_store(&worker.stopping, true);
        bool signaled = SetEvent(worker.request) != 0;
        DWORD joined = WaitForSingleObject(thread, INFINITE);
        ok = ok && signaled && joined == WAIT_OBJECT_0 &&
             GetExitCodeThread(thread, &result) && result == 0;
        CloseHandle(thread);
    }
    if (worker.request)
        CloseHandle(worker.request);
    if (worker.primed)
        CloseHandle(worker.primed);
    zcl_socket_events_destroy(worker.set);
    CHECK(ok);
    return true;
}

struct watched_pair {
    platform_socket_t sockets[2];
    zcl_socket_event_token token;
};

static bool make_ready(zcl_socket_events *set, struct watched_pair *pair, size_t slot)
{
    CHECK(platform_socket_pair(pair->sockets));
    CHECK(pair_nonblocking(pair->sockets));
    pair->token = zcl_socket_events_add(set, slot, pair->sockets[1], ZCL_SOCKET_EVENT_READ);
    CHECK(pair->token.value);
    CHECK(platform_socket_send(pair->sockets[0], "r", 1) == 1);
    CHECK(platform_socket_wait_readable(pair->sockets[1], WAIT_MS) == 1);
    return true;
}

static bool check_fairness(zcl_socket_events *set, const struct watched_pair *pairs)
{
    zcl_socket_event ready[7];
    size_t expected = 0;
    /* Ten bounded waits wrap past the end with every pair still readable. */
    for (size_t i = 0; i < 10; ++i) {
        CHECK(wait_ready(set, ready, 7, WAIT_MS, 7, false));
        for (size_t k = 0; k < 7; ++k) {
            CHECK(ready[k].slot == expected);
            CHECK(ready[k].token.value == pairs[expected].token.value);
            CHECK(ready[k].flags == ZCL_SOCKET_EVENT_READ);
            expected = (expected + 1) % READY_PAIRS;
        }
    }
    return true;
}

static bool collect_readiness(zcl_socket_events *set, size_t active)
{
    zcl_socket_event ready[READY_PAIRS];
    LONGLONG samples[SAMPLES];
    for (size_t i = 0; i < SAMPLES; ++i) {
        bool woke;
        int error;
        LONGLONG started = ticks();
        int count = zcl_socket_events_wait(set, ready, active, WAIT_MS, &woke, &error);
        samples[i] = ticks() - started;
        CHECK(count == (int)active && !woke && !error);
    }
    report_latency(active == 1 ? "Readiness (1 ready pair)" : "Readiness (64 ready pairs)", samples);
    return true;
}

static bool benchmark_readiness(size_t active)
{
    zcl_socket_events *set = zcl_socket_events_create(active, false);
    CHECK(set);
    struct watched_pair pairs[READY_PAIRS];
    size_t opened = 0;
    bool ok = true;
    for (; opened < active; ++opened) {
        if (!make_ready(set, &pairs[opened], opened)) {
            ++opened; /* platform_socket_pair initializes both handles even on failure. */
            ok = false;
            break;
        }
    }
    ok = ok && (active == 1 || check_fairness(set, pairs)) && collect_readiness(set, active);
    zcl_socket_events_destroy(set);
    for (size_t i = 0; i < opened; ++i)
        close_pair(pairs[i].sockets);
    CHECK(ok);
    return true;
}

static bool io_ok(zcl_sock_io_result result, size_t count)
{
    if (result.status == ZCL_SOCK_OK && result.count == count && !result.native_error)
        return true;
    fprintf(stderr, "I/O: status=%d count=%zu/%zu native_error=%d\n",
            result.status, result.count, count, result.native_error);
    return false;
}

static bool would_block(zcl_sock_io_result result)
{
    return result.status == ZCL_SOCK_WOULD_BLOCK && result.count == 0 &&
           result.native_error == WSAEWOULDBLOCK;
}

static bool check_vectors(platform_socket_t pair[2], size_t count)
{
    unsigned char sent[ZCL_SOCKET_IOV_MAX][3], received[ZCL_SOCKET_IOV_MAX][3] = {0};
    zcl_iovec_ro send[ZCL_SOCKET_IOV_MAX];
    zcl_iovec_rw recv[ZCL_SOCKET_IOV_MAX];
    for (size_t i = 0; i < count; ++i) {
        memset(sent[i], (int)(i + 1), sizeof(sent[i]));
        send[i] = (zcl_iovec_ro){sent[i], sizeof(sent[i])};
        recv[i] = (zcl_iovec_rw){received[i], sizeof(received[i])};
    }
    zcl_iov_cursor tx = {0}, rx = {0};
    CHECK(io_ok(zcl_sock_sendv(pair[0], send, count, &tx), count * sizeof(sent[0])));
    CHECK(tx.index == count && tx.offset == 0);
    while (rx.index < count) {
        CHECK(platform_socket_wait_readable(pair[1], WAIT_MS) == 1);
        zcl_sock_io_result result = zcl_sock_recvv(pair[1], recv, count, &rx);
        CHECK(result.status == ZCL_SOCK_OK && result.count > 0);
    }
    CHECK(rx.offset == 0 && !memcmp(sent, received, count * sizeof(sent[0])));
    return true;
}

static bool check_vector_bounds(platform_socket_t pair[2])
{
    char byte = 'x';
    const zcl_iovec_ro too_wide[] = {{&byte, (size_t)UINT32_MAX + 1}};
    const zcl_iovec_ro too_long[] = {{&byte, INT_MAX}, {&byte, 1}};
    const zcl_iovec_rw recv_long[] = {{&byte, INT_MAX}, {&byte, 1}};
    zcl_iov_cursor cursor = {0};
    CHECK(zcl_sock_sendv(pair[0], too_wide, 1, &cursor).status == ZCL_SOCK_ERR);
    CHECK(zcl_sock_sendv(pair[0], too_long, 2, &cursor).status == ZCL_SOCK_ERR);
    CHECK(zcl_sock_recvv(pair[1], recv_long, 2, &cursor).status == ZCL_SOCK_ERR);
    CHECK(cursor.index == 0 && cursor.offset == 0);
    const zcl_iovec_ro zero_send[] = {{NULL, 0}};
    const zcl_iovec_rw zero_recv[] = {{NULL, 0}};
    CHECK(io_ok(zcl_sock_sendv(pair[0], zero_send, 1, &cursor), 0));
    CHECK(cursor.index == 1 && cursor.offset == 0);
    cursor = (zcl_iov_cursor){0};
    CHECK(io_ok(zcl_sock_recvv(pair[1], zero_recv, 1, &cursor), 0));
    CHECK(cursor.index == 1 && cursor.offset == 0);
    return true;
}

static bool check_partial_read(platform_socket_t pair[2])
{
    char head[2] = {0}, tail[6] = {0};
    const zcl_iovec_ro send[] = {{"ab", 2}, {NULL, 0}, {"c", 1}};
    const zcl_iovec_rw recv[] = {{head, sizeof(head)}, {NULL, 0}, {tail, sizeof(tail)}};
    zcl_iov_cursor rx = {0};
    CHECK(would_block(zcl_sock_recvv(pair[1], recv, 3, &rx)));
    CHECK(rx.index == 0 && rx.offset == 0);
    /* Put a real prefix on the stream, then resume inside the first vector. */
    CHECK(platform_socket_send(pair[0], "a", 1) == 1);
    zcl_iov_cursor tx = {.offset = 1};
    CHECK(io_ok(zcl_sock_sendv(pair[0], send, 3, &tx), 2));
    CHECK(tx.index == 3 && tx.offset == 0);
    while (rx.index != 2 || rx.offset != 1) {
        CHECK(platform_socket_wait_readable(pair[1], WAIT_MS) == 1);
        zcl_sock_io_result result = zcl_sock_recvv(pair[1], recv, 3, &rx);
        CHECK(result.status == ZCL_SOCK_OK && result.count > 0);
    }
    CHECK(memcmp(head, "ab", 2) == 0 && tail[0] == 'c');
    CHECK(shutdown(pair[0], SD_SEND) == 0);
    CHECK(platform_socket_wait_readable(pair[1], WAIT_MS) == 1);
    zcl_sock_io_result eof = zcl_sock_recvv(pair[1], recv, 3, &rx);
    CHECK(eof.status == ZCL_SOCK_CLOSED && eof.count == 0 && !eof.native_error);
    CHECK(rx.index == 2 && rx.offset == 1);
    return true;
}

static bool check_stream_cases(void)
{
    platform_socket_t pair[2];
    bool ok = platform_socket_pair(pair) && pair_nonblocking(pair) &&
              check_vectors(pair, 1) && check_vectors(pair, 4) && check_vectors(pair, 16) &&
              check_vector_bounds(pair) && check_partial_read(pair);
    close_pair(pair);
    CHECK(ok);
    return true;
}

static bool check_backpressure(platform_socket_t pair[2])
{
    static char source[256 * 1024];
    const zcl_iovec_ro send[] = {{source, 3}, {source + 3, sizeof(source) - 3}};
    zcl_iov_cursor cursor = {0};
    size_t queued = 0;
    for (size_t i = 0; i < 64; ++i) {
        zcl_iov_cursor previous = cursor;
        zcl_sock_io_result result = zcl_sock_sendv(pair[0], send, 2, &cursor);
        if (would_block(result)) {
            CHECK(cursor.index == previous.index && cursor.offset == previous.offset);
            CHECK(i > 0);
            return true;
        }
        CHECK(result.status == ZCL_SOCK_OK && result.count > 0);
        queued += result.count;
        CHECK(queued <= sizeof(source));
        if (queued == sizeof(source)) {
            CHECK(cursor.index == 2 && cursor.offset == 0);
            queued = 0;
            cursor = (zcl_iov_cursor){0};
        } else {
            size_t index = queued >= 3;
            CHECK(cursor.index == index && cursor.offset == queued - index * 3);
        }
    }
    fprintf(stderr, "TCP sender did not reach backpressure without a reader\n");
    return false;
}

static bool check_partial_write(void)
{
    platform_socket_t pair[2];
    bool ok = platform_socket_pair(pair) && pair_nonblocking(pair) &&
              platform_socket_set_send_buffer(pair[0], 4096) == 0 &&
              platform_socket_set_receive_buffer(pair[1], 4096) == 0 &&
              check_backpressure(pair);
    close_pair(pair);
    CHECK(ok);
    return true;
}

struct stream_block {
    zcl_iovec_ro send[STREAM_IOVS];
    zcl_iovec_rw recv[STREAM_IOVS];
    unsigned char source[STREAM_CHUNK];
    unsigned char received[STREAM_CHUNK];
};

static void init_stream_block(struct stream_block *block)
{
    for (size_t i = 0; i < sizeof(block->source); ++i)
        block->source[i] = (unsigned char)(i * 29u + (i >> 8));
    size_t width = STREAM_CHUNK / STREAM_IOVS;
    for (size_t i = 0; i < STREAM_IOVS; ++i) {
        block->send[i] = (zcl_iovec_ro){block->source + i * width, width};
        block->recv[i] = (zcl_iovec_rw){block->received + i * width, width};
    }
}

static int stream_step(platform_socket_t sock, struct stream_block *block,
                       size_t offset, zcl_iov_cursor *cursor, bool receive)
{
    if (offset == STREAM_CHUNK)
        return 0;
    if (!cursor) {
        int n = receive ? platform_socket_receive(sock, block->received + offset, STREAM_CHUNK - offset)
                        : platform_socket_send(sock, block->source + offset, STREAM_CHUNK - offset);
        return n < 0 && WSAGetLastError() == WSAEWOULDBLOCK ? 0 : n;
    }
    zcl_sock_io_result result = receive ? zcl_sock_recvv(sock, block->recv, STREAM_IOVS, cursor)
                                      : zcl_sock_sendv(sock, block->send, STREAM_IOVS, cursor);
    if (would_block(result))
        return 0;
    return result.status == ZCL_SOCK_OK ? (int)result.count : -1;
}

static bool transfer_stream_block(platform_socket_t pair[2], struct stream_block *block, bool vectored)
{
    size_t sent = 0, received = 0;
    zcl_iov_cursor tx = {0}, rx = {0};
    ULONGLONG deadline = GetTickCount64() + WAIT_MS;
    while (received < STREAM_CHUNK) {
        CHECK(GetTickCount64() < deadline);
        int nw = stream_step(pair[0], block, sent, vectored ? &tx : NULL, false);
        CHECK(nw >= 0);
        sent += (size_t)nw;
        int nr = stream_step(pair[1], block, received, vectored ? &rx : NULL, true);
        CHECK(nr >= 0);
        received += (size_t)nr;
        if (!nw && !nr)
            CHECK(platform_socket_wait_readable(pair[1], WAIT_MS) == 1);
    }
    CHECK(sent == STREAM_CHUNK);
    return true;
}

static bool measure_stream(platform_socket_t pair[2], struct stream_block *block, bool vectored)
{
    const size_t chunks = STREAM_MIB * 1024 * 1024 / STREAM_CHUNK;
    LONGLONG started = ticks();
    for (size_t i = 0; i < chunks; ++i)
        CHECK(transfer_stream_block(pair, block, vectored));
    double elapsed = seconds(ticks() - started);
    CHECK(elapsed > 0);
    CHECK(!memcmp(block->source, block->received, STREAM_CHUNK));
    printf("TCP %s (%d MiB): %.2f MiB/s\n",
           vectored ? "8-iovec" : "single-buffer", STREAM_MIB, STREAM_MIB / elapsed);
    return true;
}

static bool benchmark_stream(bool vectored)
{
    struct stream_block block;
    init_stream_block(&block);
    platform_socket_t pair[2];
    bool ok = platform_socket_pair(pair) && pair_nonblocking(pair) &&
              measure_stream(pair, &block, vectored);
    close_pair(pair);
    CHECK(ok);
    return true;
}

struct udp_fixture {
    platform_socket_t sender, receiver;
    zcl_socket_endpoint source, destination;
    unsigned char payload[UDP_BURST][UDP_PAYLOAD];
    unsigned char received[UDP_BURST][UDP_PAYLOAD];
    zcl_iovec_ro tx[UDP_BURST][2];
    zcl_iovec_rw rx[UDP_BURST][2];
    zcl_socket_send_datagram sends[UDP_BURST];
    zcl_socket_recv_datagram recvs[UDP_BURST];
};

static bool open_udp(struct udp_fixture *udp)
{
    udp->sender = platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    udp->receiver = platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    CHECK(udp->sender != INVALID_SOCKET && udp->receiver != INVALID_SOCKET);
    CHECK(platform_socket_set_receive_buffer(udp->receiver, 256 * 1024) == 0);
    CHECK(bind_loopback(udp->sender, &udp->source));
    CHECK(bind_loopback(udp->receiver, &udp->destination));
    return true;
}

static void prepare_udp(struct udp_fixture *udp, size_t count, bool uniform)
{
    for (size_t i = 0; i < count; ++i) {
        size_t len = uniform ? UDP_PAYLOAD : UDP_PAYLOAD - i * 13;
        memset(udp->payload[i], (int)i + 1, len);
        udp->tx[i][0] = (zcl_iovec_ro){udp->payload[i], 19};
        udp->tx[i][1] = (zcl_iovec_ro){udp->payload[i] + 19, len - 19};
        /* The different RX split proves UDP scatter across both buffers. */
        udp->rx[i][0] = (zcl_iovec_rw){udp->received[i], 43};
        udp->rx[i][1] = (zcl_iovec_rw){udp->received[i] + 43, UDP_PAYLOAD - 43};
        udp->sends[i] = (zcl_socket_send_datagram){udp->tx[i], 2, udp->destination, {0}};
        udp->recvs[i] = (zcl_socket_recv_datagram){.iov = udp->rx[i], .iov_count = 2};
    }
}

static size_t batch_size(size_t remaining)
{
    return remaining < ZCL_SOCKET_BATCH_MAX ? remaining : ZCL_SOCKET_BATCH_MAX;
}

static bool send_udp_burst(struct udp_fixture *udp, size_t count)
{
    for (size_t sent = 0; sent < count;) {
        size_t batch = batch_size(count - sent);
        CHECK(io_ok(zcl_sock_sendmmsg(udp->sender, udp->sends + sent, batch), batch));
        sent += batch;
    }
    return true;
}

static bool receive_udp_burst(struct udp_fixture *udp, size_t count)
{
    ULONGLONG deadline = GetTickCount64() + WAIT_MS;
    for (size_t received = 0; received < count;) {
        CHECK(GetTickCount64() < deadline);
        size_t batch = batch_size(count - received);
        zcl_sock_io_result result = zcl_sock_recvmmsg(udp->receiver, udp->recvs + received, batch);
        received += result.count;
        if (result.status == ZCL_SOCK_WOULD_BLOCK) {
            CHECK(result.native_error == WSAEWOULDBLOCK && result.count < batch);
            CHECK(platform_socket_wait_readable(udp->receiver, WAIT_MS) == 1);
        } else {
            CHECK(io_ok(result, batch));
        }
    }
    return true;
}

static bool same_source(const zcl_socket_endpoint *expected, const zcl_socket_endpoint *actual)
{
    const struct sockaddr_in *a = (const struct sockaddr_in *)&expected->address;
    const struct sockaddr_in *b = (const struct sockaddr_in *)&actual->address;
    return actual->len == expected->len && a->sin_family == b->sin_family &&
           a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
}

static bool check_udp_packets(const struct udp_fixture *udp, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        const zcl_socket_datagram_result *tx = &udp->sends[i].result;
        const zcl_socket_datagram_result *rx = &udp->recvs[i].result;
        size_t len = udp->tx[i][0].len + udp->tx[i][1].len;
        CHECK(tx->bytes == len && tx->status == ZCL_SOCK_OK && tx->flags == 0);
        CHECK(rx->bytes == len && rx->status == ZCL_SOCK_OK && rx->flags == 0);
        CHECK(same_source(&udp->source, &udp->recvs[i].endpoint));
        CHECK(!memcmp(udp->payload[i], udp->received[i], len));
    }
    return true;
}

static bool check_udp_bursts(struct udp_fixture *udp)
{
    prepare_udp(udp, UDP_BURST, false);
    CHECK(zcl_sock_sendmmsg(udp->sender, udp->sends, ZCL_SOCKET_BATCH_MAX + 1).status == ZCL_SOCK_ERR);
    CHECK(zcl_sock_recvmmsg(udp->receiver, udp->recvs, ZCL_SOCKET_BATCH_MAX + 1).status == ZCL_SOCK_ERR);
    CHECK(would_block(zcl_sock_recvmmsg(udp->receiver, udp->recvs, ZCL_SOCKET_BATCH_MAX)));
    CHECK(udp->recvs[0].result.status == ZCL_SOCK_WOULD_BLOCK && udp->recvs[0].endpoint.len == 0);
    CHECK(udp->recvs[1].result.status == ZCL_SOCK_NOT_ATTEMPTED);
    /* Larger bursts are queued before receiving, in calls within the API's 16-slot limit. */
    for (size_t count = 1; count <= UDP_BURST; ++count) {
        CHECK(send_udp_burst(udp, count));
        CHECK(receive_udp_burst(udp, count));
        CHECK(check_udp_packets(udp, count));
    }
    return true;
}

static bool check_udp_truncation(struct udp_fixture *udp)
{
    prepare_udp(udp, 4, false);
    udp->rx[0][1].len = 7;
    udp->sends[1].iov_count = 0; /* Send an empty datagram. */
    udp->recvs[1].iov_count = 0;
    udp->recvs[2].iov_count = 0; /* Truncate a nonempty datagram to zero bytes. */
    CHECK(send_udp_burst(udp, 4));
    CHECK(platform_socket_wait_readable(udp->receiver, WAIT_MS) == 1);
    CHECK(io_ok(zcl_sock_recvmmsg(udp->receiver, udp->recvs, 4), 4));
    size_t copied[] = {50, 0, 0, UDP_PAYLOAD - 3 * 13};
    for (size_t i = 0; i < 4; ++i) {
        bool truncated = i % 2 == 0;
        const zcl_socket_datagram_result *result = &udp->recvs[i].result;
        CHECK(result->status == (truncated ? ZCL_SOCK_TRUNCATED : ZCL_SOCK_OK));
        CHECK(result->flags == (truncated ? ZCL_SOCK_DGRAM_TRUNCATED : 0u));
        CHECK(result->bytes == copied[i]);
        CHECK(same_source(&udp->source, &udp->recvs[i].endpoint));
        CHECK(!memcmp(udp->payload[i], udp->received[i], copied[i]));
    }
    CHECK(would_block(zcl_sock_recvmmsg(udp->receiver, udp->recvs, 4)));
    return true;
}

static bool check_udp_short_receive(struct udp_fixture *udp)
{
    prepare_udp(udp, 4, false);
    CHECK(send_udp_burst(udp, 2));
    CHECK(platform_socket_wait_readable(udp->receiver, WAIT_MS) == 1);
    zcl_sock_io_result result = zcl_sock_recvmmsg(udp->receiver, udp->recvs, 4);
    CHECK(result.count == 2 && result.status == ZCL_SOCK_WOULD_BLOCK);
    CHECK(result.native_error == WSAEWOULDBLOCK);
    CHECK(check_udp_packets(udp, 2));
    CHECK(udp->recvs[2].result.status == ZCL_SOCK_WOULD_BLOCK && udp->recvs[2].endpoint.len == 0);
    CHECK(udp->recvs[3].result.status == ZCL_SOCK_NOT_ATTEMPTED && udp->recvs[3].endpoint.len == 0);
    return true;
}

static bool benchmark_udp(struct udp_fixture *udp)
{
    prepare_udp(udp, 16, true);
    LONGLONG started = ticks();
    for (size_t i = 0; i < UDP_BATCHES; ++i) {
        CHECK(send_udp_burst(udp, 16));
        CHECK(receive_udp_burst(udp, 16));
    }
    double elapsed = seconds(ticks() - started);
    CHECK(elapsed > 0);
    CHECK(check_udp_packets(udp, 16));
    double packets = 16.0 * UDP_BATCHES / elapsed;
    printf("UDP batch (16 x %d bytes, %d batches): %.2f kpps %.2f MiB/s\n",
           UDP_PAYLOAD, UDP_BATCHES, packets / 1000, packets * UDP_PAYLOAD / (1024 * 1024));
    return true;
}

static bool udp_acceptance(void)
{
    struct udp_fixture udp;
    bool ok = open_udp(&udp) && check_udp_bursts(&udp) && check_udp_short_receive(&udp) &&
              check_udp_truncation(&udp) && benchmark_udp(&udp);
    close_socket(&udp.receiver);
    close_socket(&udp.sender);
    CHECK(ok);
    return true;
}

static bool run_acceptance(void)
{
    return readiness_registration() && readiness_blocking() && readiness_peer_end(PEER_FIN) &&
           readiness_peer_end(PEER_CLOSE) && readiness_peer_end(PEER_RESET) &&
           readiness_peer_end(LOCAL_INVALID) && readiness_refused() &&
           benchmark_wake() && benchmark_readiness(1) && benchmark_readiness(READY_PAIRS) &&
           check_stream_cases() && check_partial_write() &&
           benchmark_stream(true) && benchmark_stream(false) && udp_acceptance();
}

static bool initialize_winsock(void)
{
    /* WinSock retains provider handles after its first socket, poll, and
     * asynchronous connect. Initialize those facilities before sampling. */
    platform_socket_t held = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    platform_socket_t client = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    WSAPOLLFD ready = {.fd = client, .events = POLLWRNORM};
    bool ok = held != INVALID_SOCKET && client != INVALID_SOCKET && start_refusal(held, client) &&
              platform_socket_poll(&ready, 1, WAIT_MS) == 1;
    close_socket(&client);
    close_socket(&held);
    CHECK(ok);
    return true;
}

int main(void)
{
    HANDLE process = GetCurrentProcess();
    DWORD before, after;
    if (!initialize_winsock())
        return EXIT_FAILURE;
    if (!QueryPerformanceFrequency(&clock_frequency) || !GetProcessHandleCount(process, &before)) {
        fprintf(stderr, "initial clock/handle query failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }
    bool ok = run_acceptance();
    if (!GetProcessHandleCount(process, &after)) {
        fprintf(stderr, "final handle query failed: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }
    printf("Handle delta = %lld (before=%lu after=%lu)\n",
           (long long)after - (long long)before, before, after);
    return ok && before == after ? EXIT_SUCCESS : EXIT_FAILURE;
}
