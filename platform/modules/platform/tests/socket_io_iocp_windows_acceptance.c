/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "platform/socket_io.h"
#include "base/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>

enum {
    STREAMS = 32,
    DEPTH = 4,
    BATCH = 64,
    MIB = 1024 * 1024,
    CHUNK = 64 * 1024,
    TOTAL = 64 * MIB,
    TIMEOUT_MS = 5000
};

static void require(bool ok, const char *expression, int line)
{
    if (ok) return;
    fprintf(stderr, "socket_io_iocp: FAIL line %d: %s (Win32=%lu, WSA=%d)\n",
            line, expression, GetLastError(), WSAGetLastError());
    exit(EXIT_FAILURE);
}

#define REQUIRE(expression) require((expression), #expression, __LINE__)

struct connection {
    zcl_sock_io_socket sender;
    zcl_sock_io_socket receiver;
};

static struct sockaddr_in listen_loopback(platform_socket_t listener)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    int length = sizeof(addr);
    REQUIRE(bind(listener, (struct sockaddr *)&addr, length) == 0);
    REQUIRE(listen(listener, STREAMS) == 0);
    REQUIRE(getsockname(listener, (struct sockaddr *)&addr, &length) == 0);
    return addr;
}

static void set_buffers(platform_socket_t sock, int size)
{
    if (!size) return;
    REQUIRE(platform_socket_set_receive_buffer(sock, size) == 0);
    REQUIRE(platform_socket_set_send_buffer(sock, size) == 0);
}

static void open_connections(zcl_sock_io_loop *loop, struct connection *pairs,
                             size_t count, int buffer_size)
{
    platform_socket_t listener = zcl_sock_io_open_tcp_overlapped(AF_INET);
    REQUIRE(listener != PLATFORM_SOCKET_INVALID);
    set_buffers(listener, buffer_size);
    struct sockaddr_in addr = listen_loopback(listener);
    for (size_t i = 0; i < count; i++) {
        struct connection *pair = &pairs[i];
        pair->sender.handle = zcl_sock_io_open_tcp_overlapped(AF_INET);
        REQUIRE(pair->sender.handle != PLATFORM_SOCKET_INVALID);
        set_buffers(pair->sender.handle, buffer_size);
        REQUIRE(connect(pair->sender.handle, (struct sockaddr *)&addr,
                        sizeof(addr)) == 0);
        pair->receiver.handle = accept(listener, NULL, NULL);
        REQUIRE(pair->receiver.handle != PLATFORM_SOCKET_INVALID);
        set_buffers(pair->receiver.handle, buffer_size);
        REQUIRE(zcl_sock_io_associate(loop, &pair->sender, 2 * i + 1));
        REQUIRE(zcl_sock_io_associate(loop, &pair->receiver, 2 * i + 2));
    }
    REQUIRE(platform_socket_close(listener) == 0);
}

static void close_connections(struct connection *pairs, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        REQUIRE(zcl_sock_io_close(&pairs[i].sender));
        REQUIRE(zcl_sock_io_close(&pairs[i].receiver));
    }
}

static LONGLONG ticks(void)
{
    LARGE_INTEGER now;
    REQUIRE(QueryPerformanceCounter(&now));
    return now.QuadPart;
}

static double elapsed_seconds(LONGLONG start, LONGLONG end)
{
    LARGE_INTEGER frequency;
    REQUIRE(QueryPerformanceFrequency(&frequency));
    return (double)(end - start) / (double)frequency.QuadPart;
}

static void verify_scatter_gather(void)
{
    zcl_sock_io_loop *loop = zcl_sock_io_loop_create(2);
    REQUIRE(loop != NULL);
    struct connection pair = {0};
    open_connections(loop, &pair, 1, 0);

    unsigned char header[] = {0x5a, 0x32, 0x33, 0x00, 0xfe};
    unsigned char payload[4093];
    unsigned char actual_header[sizeof(header)] = {0};
    unsigned char actual_payload[sizeof(payload)] = {0};
    for (size_t i = 0; i < sizeof(payload); i++)
        payload[i] = (unsigned char)(i * 37u + i / 251u);
    const zcl_sock_io_vec tx[] = {
        {header, sizeof(header)}, {payload, sizeof(payload)}
    };
    zcl_sock_io_op send_op = {0}, recv_op = {0};
    REQUIRE(zcl_sock_io_sendv(&pair.sender, &send_op, tx, 2) == 0);

    size_t received = 0;
    const size_t expected = sizeof(header) + sizeof(payload);
    bool sent = false, receiving = false;
    while (!sent || received < expected) {
        if (received < expected && !receiving) {
            size_t head = received < sizeof(header) ? received : sizeof(header);
            size_t body = received - head;
            zcl_sock_io_vec rx[] = {
                {actual_header + head, sizeof(header) - head},
                {actual_payload + body, sizeof(payload) - body}
            };
            REQUIRE(zcl_sock_io_recvv(&pair.receiver, &recv_op, rx, 2) == 0);
            receiving = true;
        }
        zcl_sock_io_completion entry;
        REQUIRE(zcl_sock_io_wait(loop, &entry, 1, TIMEOUT_MS) == 1);
        REQUIRE(entry.error == 0 && entry.bytes > 0);
        if (entry.op == &send_op) {
            REQUIRE(!sent && entry.key == 1 && entry.bytes == expected);
            sent = true;
        } else {
            REQUIRE(entry.op == &recv_op && entry.key == 2);
            REQUIRE(entry.bytes <= expected - received);
            received += entry.bytes;
            receiving = false;
        }
    }
    REQUIRE(memcmp(header, actual_header, sizeof(header)) == 0);
    REQUIRE(memcmp(payload, actual_payload, sizeof(payload)) == 0);
    close_connections(&pair, 1);
    REQUIRE(zcl_sock_io_loop_destroy(loop));
    printf("scatter/gather: PASS (%zu bytes)\n", received);
}

static void verify_batch(void)
{
    zcl_sock_io_loop *loop = zcl_sock_io_loop_create(STREAMS);
    REQUIRE(loop != NULL);
    struct connection pairs[STREAMS] = {0};
    zcl_sock_io_op ops[STREAMS] = {0};
    unsigned char actual[STREAMS] = {0};
    open_connections(loop, pairs, STREAMS, 0);
    for (size_t i = 0; i < STREAMS; i++) {
        char value = (char)(i + 1);
        REQUIRE(send(pairs[i].sender.handle, &value, 1, 0) == 1);
    }
    /* Make each read ready before submission so all packets can queue. */
    for (size_t i = 0; i < STREAMS; i++)
        REQUIRE(platform_socket_wait_readable(pairs[i].receiver.handle, TIMEOUT_MS) == 1);
    for (size_t i = 0; i < STREAMS; i++) {
        zcl_sock_io_vec v = {&actual[i], 1};
        REQUIRE(zcl_sock_io_recvv(&pairs[i].receiver, &ops[i], &v, 1) == 0);
    }

    zcl_sock_io_completion entries[STREAMS];
    int count = zcl_sock_io_wait(loop, entries, STREAMS, TIMEOUT_MS);
    REQUIRE(count == STREAMS);
    bool seen[STREAMS] = {false};
    for (int i = 0; i < count; i++) {
        REQUIRE(entries[i].key >= 2 && entries[i].key <= 2 * STREAMS);
        REQUIRE(entries[i].key % 2 == 0);
        size_t stream = entries[i].key / 2 - 1;
        REQUIRE(!seen[stream] && entries[i].op == &ops[stream]);
        REQUIRE(entries[i].error == 0 && entries[i].bytes == 1);
        REQUIRE(actual[stream] == stream + 1);
        seen[stream] = true;
    }
    close_connections(pairs, STREAMS);
    REQUIRE(zcl_sock_io_loop_destroy(loop));
    printf("batch: PASS (%d connections, %d completions in one dequeue)\n",
           STREAMS, count);
}

struct wake_case {
    zcl_sock_io_loop *loop;
    HANDLE ready;
    LONGLONG returned;
};

static DWORD WINAPI wake_waiter(void *argument)
{
    struct wake_case *wake = argument;
    REQUIRE(SetEvent(wake->ready));
    zcl_sock_io_completion entry;
    int count = zcl_sock_io_wait(wake->loop, &entry, 1, TIMEOUT_MS);
    wake->returned = ticks();
    REQUIRE(count == 1 && entry.op == NULL && entry.error == 0);
    return 0;
}

static void verify_wake(void)
{
    struct wake_case wake = {
        .loop = zcl_sock_io_loop_create(1),
        .ready = CreateEventW(NULL, FALSE, FALSE, NULL)
    };
    REQUIRE(wake.loop && wake.ready);
    // thread-supervision-ok:fixture wakes and joins the sole waiter before teardown
    HANDLE thread = CreateThread(NULL, 0, wake_waiter, &wake, 0, NULL);
    REQUIRE(thread != NULL);
    REQUIRE(WaitForSingleObject(wake.ready, TIMEOUT_MS) == WAIT_OBJECT_0);
    REQUIRE(WaitForSingleObject(thread, 20) == WAIT_TIMEOUT);
    LONGLONG start = ticks();
    REQUIRE(zcl_sock_io_wake(wake.loop));
    REQUIRE(WaitForSingleObject(thread, TIMEOUT_MS) == WAIT_OBJECT_0);
    double ms = 1000.0 * elapsed_seconds(start, wake.returned);
    /* Waiter sleeps for TIMEOUT_MS; waking well below 500 ms proves immediate
     * PostQueuedCompletionStatus wakeup without failing under scheduler jitter. */
    REQUIRE(ms >= 0.0 && ms < 500.0);
    REQUIRE(CloseHandle(thread));
    REQUIRE(CloseHandle(wake.ready));
    REQUIRE(zcl_sock_io_loop_destroy(wake.loop));
    printf("wake: PASS (%.3f ms)\n", ms);
}

static void verify_cancel(void)
{
    zcl_sock_io_loop *loop = zcl_sock_io_loop_create(DEPTH + 1);
    REQUIRE(loop != NULL);
    struct connection pairs[2] = {0};
    open_connections(loop, pairs, 2, 0);
    zcl_sock_io_op ops[DEPTH] = {0}, other = {0};
    zcl_sock_io_op *pending[DEPTH];
    char bytes[DEPTH] = {0};
    for (size_t i = 0; i < DEPTH; i++) {
        pending[i] = &ops[i];
        zcl_sock_io_vec v = {&bytes[i], 1};
        REQUIRE(zcl_sock_io_recvv(&pairs[0].receiver, pending[i], &v, 1) == 0);
        DWORD transferred, flags;
        REQUIRE(!WSAGetOverlappedResult(pairs[0].receiver.handle,
                                        &ops[i].overlapped, &transferred,
                                        FALSE, &flags));
        REQUIRE(WSAGetLastError() == WSA_IO_INCOMPLETE);
    }
    REQUIRE(!zcl_sock_io_close(&pairs[0].receiver));
    REQUIRE(!zcl_sock_io_loop_destroy(loop));

    char marker = 42;
    REQUIRE(send(pairs[1].sender.handle, &marker, 1, 0) == 1);
    REQUIRE(platform_socket_wait_readable(pairs[1].receiver.handle, TIMEOUT_MS) == 1);
    zcl_sock_io_vec v = {&marker, 1};
    REQUIRE(zcl_sock_io_recvv(&pairs[1].receiver, &other, &v, 1) == 0);
    REQUIRE(zcl_sock_io_wake(loop));
    REQUIRE(zcl_sock_io_cancel_and_drain(&pairs[0].receiver, pending, DEPTH));
    zcl_sock_io_completion entries[2];
    REQUIRE(zcl_sock_io_wait(loop, entries, 2, 0) == 2);
    REQUIRE(entries[0].op == &other && entries[0].key == 4 &&
            entries[0].error == 0 && entries[0].bytes == 1);
    REQUIRE(entries[1].op == NULL);

    /* Reuse a drained op and observe a failed kernel completion separately. */
    REQUIRE(zcl_sock_io_recvv(&pairs[0].receiver, &ops[0], &v, 1) == 0);
    REQUIRE(CancelIoEx((HANDLE)pairs[0].receiver.handle, &ops[0].overlapped));
    REQUIRE(zcl_sock_io_wait(loop, entries, 2, TIMEOUT_MS) == 1);
    REQUIRE(entries[0].op == &ops[0] && entries[0].key == 2 &&
            entries[0].error == WSA_OPERATION_ABORTED && entries[0].bytes == 0);
    REQUIRE(zcl_sock_io_wait(loop, entries, 2, 0) == 0);
    close_connections(pairs, 2);
    REQUIRE(zcl_sock_io_loop_destroy(loop));
    puts("cancel/drain: PASS (4 pending receives, unrelated completion and wake preserved)");
}

struct bench_slot {
    zcl_sock_io_op op;
    unsigned char data[CHUNK];
};

struct bench_stream {
    struct bench_slot tx[DEPTH], rx[DEPTH];
    size_t submitted, sent, received;
};

static int post_chunk(zcl_sock_io_socket *sock, struct bench_slot *slot,
                      bool sending)
{
    const size_t header = 64;
    zcl_sock_io_vec chunks[] = {
        {slot->data, header}, {slot->data + header, CHUNK - header}
    };
    if (sending) return zcl_sock_io_sendv(sock, &slot->op, chunks, 2);
    return zcl_sock_io_recvv(sock, &slot->op, chunks, 2);
}

static void start_stream(struct connection *pair, struct bench_stream *stream)
{
    for (size_t i = 0; i < DEPTH; i++) {
        REQUIRE(post_chunk(&pair->receiver, &stream->rx[i], false) == 0);
        REQUIRE(post_chunk(&pair->sender, &stream->tx[i], true) == 0);
        stream->submitted += CHUNK;
    }
}

static size_t advance_stream(struct connection *pair, struct bench_stream *stream,
                             const zcl_sock_io_completion *entry, size_t quota)
{
    struct bench_slot *slot = (struct bench_slot *)entry->op;
    REQUIRE(slot && entry->error == 0 && entry->bytes > 0);
    bool sending = entry->key % 2 == 1;
    if (sending) {
        REQUIRE(entry->bytes == CHUNK && entry->bytes <= quota - stream->sent);
        stream->sent += entry->bytes;
        if (stream->submitted < quota) {
            REQUIRE(post_chunk(&pair->sender, slot, true) == 0);
            stream->submitted += CHUNK;
        }
    } else {
        REQUIRE(entry->bytes <= quota - stream->received);
        stream->received += entry->bytes;
        if (stream->received < quota)
            REQUIRE(post_chunk(&pair->receiver, slot, false) == 0);
    }
    return stream->sent == quota && stream->received == quota;
}

static void drain_stream(struct connection *pair, struct bench_stream *stream)
{
    zcl_sock_io_op *pending[DEPTH];
    for (size_t i = 0; i < DEPTH; i++)
        pending[i] = &stream->rx[i].op;
    REQUIRE(zcl_sock_io_cancel_and_drain(&pair->receiver, pending, DEPTH));
}

static uint64_t filetime_ticks(FILETIME time)
{
    return ((uint64_t)time.dwHighDateTime << 32) | time.dwLowDateTime;
}

static uint64_t process_cpu(void)
{
    FILETIME creation, exit_time, kernel, user;
    REQUIRE(GetProcessTimes(GetCurrentProcess(), &creation, &exit_time,
                            &kernel, &user));
    return filetime_ticks(kernel) + filetime_ticks(user);
}

static void transfer(zcl_sock_io_loop *loop, struct connection *pairs,
                     struct bench_stream *streams, size_t count)
{
    for (size_t i = 0; i < count; i++)
        start_stream(&pairs[i], &streams[i]);
    size_t completed = 0;
    while (completed < count) {
        zcl_sock_io_completion entries[BATCH];
        int n = zcl_sock_io_wait(loop, entries, BATCH, TIMEOUT_MS);
        REQUIRE(n > 0);
        for (int i = 0; i < n; i++) {
            REQUIRE(entries[i].key > 0 && entries[i].key <= 2 * count);
            size_t index = (entries[i].key - 1) / 2;
            completed += advance_stream(&pairs[index], &streams[index],
                                        &entries[i], TOTAL / count);
        }
    }
}

static void print_benchmark(const char *mode, size_t count, double wall,
                            double cpu_ms, struct connection *pair, int buf)
{
    zcl_sock_io_tcp_tuning sender, receiver;
    REQUIRE(zcl_sock_io_query_tcp_tuning(pair->sender.handle, &sender));
    REQUIRE(zcl_sock_io_query_tcp_tuning(pair->receiver.handle, &receiver));
    REQUIRE(sender.send_bytes > 0 && receiver.receive_bytes > 0);
    if (buf)
        REQUIRE(sender.send_bytes == buf && receiver.receive_bytes == buf);
    char backlog[24] = "unavailable";
    if (sender.ideal_send_backlog_known)
        snprintf(backlog, sizeof(backlog), "%lu",
                 (unsigned long)sender.ideal_send_backlog_bytes);
    printf("bench %-10s streams=%2zu wall=%8.3f ms throughput=%8.2f MiB/s "
           "cpu=%7.3f ms sndbuf=%d rcvbuf=%d ideal_send_backlog=%s\n",
           mode, count, wall * 1000.0, (TOTAL / (double)MIB) / wall,
           cpu_ms, sender.send_bytes, receiver.receive_bytes, backlog);
}

static void benchmark(const char *mode, int buffer_size, size_t count)
{
    zcl_sock_io_loop *loop = zcl_sock_io_loop_create(2 * DEPTH * count);
    REQUIRE(loop != NULL);
    struct connection pairs[STREAMS] = {0};
    struct bench_stream *streams = zcl_calloc(count, sizeof(*streams), "socket_io_bench");
    REQUIRE(streams != NULL);
    open_connections(loop, pairs, count, buffer_size);
    for (size_t i = 0; i < count; i++)
        for (size_t j = 0; j < DEPTH; j++) {
            memset(streams[i].tx[j].data, (int)(i + j), CHUNK);
            memset(streams[i].rx[j].data, 0xff, CHUNK);
        }

    uint64_t cpu_start = process_cpu();
    LONGLONG start = ticks();
    transfer(loop, pairs, streams, count);
    double wall = elapsed_seconds(start, ticks());
    double cpu_ms = (double)(process_cpu() - cpu_start) / 10000.0;
    REQUIRE(wall > 0);
    print_benchmark(mode, count, wall, cpu_ms, pairs, buffer_size);

    for (size_t i = 0; i < count; i++)
        drain_stream(&pairs[i], &streams[i]);
    close_connections(pairs, count);
    REQUIRE(zcl_sock_io_loop_destroy(loop));
    free(streams);
}

static void isolate_temp(wchar_t path[MAX_PATH])
{
    wchar_t parent[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, parent);
    REQUIRE(length > 0 && length < MAX_PATH - 14);
    REQUIRE(GetTempFileNameW(parent, L"z23", 0, path) != 0);
    REQUIRE(DeleteFileW(path));
    REQUIRE(CreateDirectoryW(path, NULL));
    REQUIRE(SetEnvironmentVariableW(L"TMP", path));
    REQUIRE(SetEnvironmentVariableW(L"TEMP", path));
}

int main(void)
{
    wchar_t scratch[MAX_PATH];
    isolate_temp(scratch);
    platform_socket_t warmup = zcl_sock_io_open_tcp_overlapped(AF_INET);
    REQUIRE(warmup != PLATFORM_SOCKET_INVALID);
    REQUIRE(platform_socket_close(warmup) == 0);
    DWORD before, after;
    REQUIRE(GetProcessHandleCount(GetCurrentProcess(), &before));

    verify_scatter_gather();
    verify_batch();
    verify_wake();
    verify_cancel();
    puts("IOCP TCP loopback benchmark (64 MiB aggregate, depth 4 per direction, "
         "64 KiB scatter/gather, process user + kernel CPU time)");
    benchmark("default", 0, 1);
    benchmark("1 MiB", MIB, 1);
    benchmark("4 MiB", 4 * MIB, 1);
    benchmark("default", 0, STREAMS);
    benchmark("1 MiB", MIB, STREAMS);
    benchmark("4 MiB", 4 * MIB, STREAMS);

    REQUIRE(GetProcessHandleCount(GetCurrentProcess(), &after));
    printf("handle delta = %lld (%lu -> %lu)\n", (long long)after - before,
           before, after);
    REQUIRE(after == before);
    REQUIRE(RemoveDirectoryW(scratch));
    puts("temp leftovers = 0");
    puts("socket_io_iocp_windows_acceptance: PASS");
    return EXIT_SUCCESS;
}
