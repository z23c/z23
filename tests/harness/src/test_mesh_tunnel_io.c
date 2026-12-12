/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "test/mesh_tunnel_fixture.h"

int tunnel_listener_fairness_case(struct tunnel_test_wire *wire,
                                         const char *peer_b)
{
    int failures = 0;
    uint64_t ids[2] = {0};
    uint16_t ports[2] = {0};
    platform_socket_t clients[MESH_TUNNEL_ACCEPTS_PER_TICK + 1];
    for (size_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++)
        clients[i] = PLATFORM_SOCKET_INVALID;
    TEST("mesh tunnel: the first accept turn serves both ready listeners") {
        mesh_stream_test_reset();
        ASSERT_EQ(mesh_tunnel_listen(peer_b, 22, 0, &ids[0], &ports[0]),
                  MESH_TUNNEL_OK);
        ASSERT_EQ(mesh_tunnel_listen(peer_b, 22, 0, &ids[1], &ports[1]),
                  MESH_TUNNEL_OK);
        for (size_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
            clients[i] = tunnel_dial_local(ports[i == MESH_TUNNEL_ACCEPTS_PER_TICK]);
            ASSERT(clients[i] != PLATFORM_SOCKET_INVALID);
        }
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        struct mesh_tunnel_row rows[2];
        size_t total = 0;
        ASSERT_EQ(mesh_tunnel_list(rows, 2, &total), (size_t)2);
        ASSERT_EQ(rows[0].tunnel_id, ids[0]);
        ASSERT_EQ(rows[1].tunnel_id, ids[1]);
        ASSERT_EQ(rows[0].streams_total, (uint64_t)MESH_TUNNEL_ACCEPTS_PER_TICK - 1);
        ASSERT_EQ(rows[1].streams_total, UINT64_C(1));
        PASS();
    }
_test_next:
    (void)mesh_tunnel_close(ids[0]);
    (void)mesh_tunnel_close(ids[1]);
    for (size_t i = 0; i < sizeof(clients) / sizeof(clients[0]); i++)
        tunnel_drop(&clients[i]);
    tunnel_beat(wire, 2);
    mesh_stream_test_reset();
    return failures;
}

int tunnel_listener_terminal_case(const char *peer, short events)
{
    int failures = 0;
    uint64_t id = 0;
    uint16_t port = 0;
    TEST("mesh tunnel: terminal poll event retires the listener") {
        ASSERT_EQ(mesh_tunnel_listen(peer, 22, 0, &id, &port), MESH_TUNNEL_OK);
        mesh_tunnel_test_listener_event(events);
        size_t count = 0;
        mesh_tunnel_list(NULL, 0, &count);
        ASSERT_EQ(count, (size_t)0);
        PASS();
    }
_test_next:
    (void)mesh_tunnel_close(id);
    return failures;
}

int tunnel_relay_continuation_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    mesh_stream_test_reset();
    mesh_relay_test_bind(mesh_stream_test_context());
    mesh_relay_test_reset();
    TEST("mesh relay: endpoint continuation is deferred until the stream visitor returns") {
        uint32_t handle = 0;
        ASSERT_EQ(mesh_relay_open_via(wire->f->resp_noise_pub,
                                      wire->f->status_peer.noise_pub, &handle),
                  MESH_STREAM_OK);
        uint8_t payload[4u * MESH_RELAY_DATA_MAX + 1u] = {0};
        ASSERT(mesh_relay_send(handle, payload, sizeof(payload)));
        ASSERT(mesh_relay_dispatch_tick());
        ASSERT(!mesh_relay_dispatch_tick());
        mesh_stream_test_pump_tick();
        ASSERT_EQ(mesh_relay_tx_room(handle), (size_t)MESH_RELAY_BUF_CAP - 1);
        ASSERT(mesh_relay_dispatch_tick());
        ASSERT(!mesh_relay_dispatch_tick());
        mesh_stream_test_pump_tick();
        ASSERT_EQ(mesh_relay_tx_room(handle), (size_t)MESH_RELAY_BUF_CAP);
        ASSERT(!mesh_relay_dispatch_tick());
        PASS();
    }
_test_next:
    mesh_relay_test_bind(NULL);
    uint8_t frame[TUNNEL_TEST_WIRE_MAX];
    bool more;
    do {
        (void)tunnel_take(wire->a, wire->a_queue, wire->f->res_term, frame,
                         sizeof(frame), &more);
    } while (more);
    return failures;
}

static bool tunnel_expect_record(struct noise_transport *transport,
                                  platform_socket_t sock,
                                  const uint8_t *expected, size_t expected_len)
{
    uint8_t record[SESSION_FRAME_MAX_WIRE];
    const size_t head = SESSION_FRAME_LEN_BYTES;
    if (!tunnel_read_exact(sock, (char *)record, head))
        return false;
    size_t len = (size_t)record[0] | ((size_t)record[1] << 8) |
                 ((size_t)record[2] << 16);
    if (len == 0 || len > sizeof(record) - head ||
        !tunnel_read_exact(sock, (char *)record + head, len))
        return false;
    uint8_t *wire = NULL, *plain = NULL;
    size_t wire_len = 0, plain_len = 0;
    bool ok = noise_transport_feed(transport, record, head + len, &wire,
                                    &wire_len, &plain, &plain_len) &&
              wire_len == 0 && plain_len == MSG_HEADER_SIZE + expected_len &&
              memcmp(plain + MSG_HEADER_SIZE, expected, expected_len) == 0;
    free(wire);
    free(plain);
    return ok;
}

static bool tunnel_worker_exchange(struct tunnel_test_wire *wire,
                                   platform_socket_t record_sock,
                                   platform_socket_t served, uint64_t id)
{
    uint8_t frame[64], byte = 'a';
    size_t len = mesh_stream_test_data_frame(id, &byte, 1, frame, sizeof(frame));
    char got = 0;
    if (!mesh_stream_frame(wire->mp, wire->b, frame, len, NULL) ||
        !tunnel_read_exact(served, &got, 1) || got != 'a')
        return false;
    len = mesh_stream_test_window_frame(id, 1, frame, sizeof(frame));
    struct noise_transport *transport = wire->f->term_peer.ini;
    if (!tunnel_expect_record(transport, record_sock, frame, len) ||
        platform_socket_send_nonblocking(served, "ab", 2) != 2)
        return false;
    len = mesh_stream_test_data_frame(id, &byte, 1, frame, sizeof(frame));
    if (!tunnel_expect_record(transport, record_sock, frame, len))
        return false;
    uint64_t wakes = mesh_stream_test_credit_wakes();
    len = mesh_stream_test_window_frame(id, 1, frame, sizeof(frame));
    if (!mesh_stream_frame(wire->mp, wire->b, frame, len, NULL))
        return false;
    byte = 'b';
    len = mesh_stream_test_data_frame(id, &byte, 1, frame, sizeof(frame));
    return tunnel_expect_record(transport, record_sock, frame, len) &&
           mesh_stream_test_credit_wakes() == wakes + 1;
}

struct tunnel_poll_turn_result {
    struct mesh_tcp_poll_test_counts calls;
    uint64_t token;
    size_t index;
    short ready;
};

static struct {
    platform_socket_t first[2], second[2];
    size_t first_index, second_index;
    platform_socket_t first_retired;
    unsigned turn;
    struct tunnel_poll_turn_result results[6];
    bool pinned_after_retire;
    bool first_removed;
    bool second_removed;
    bool replacement_ready;
} poll_fixture;

static bool tunnel_peer_saw_close(platform_socket_t peer)
{
    char eof = 0;
    if (platform_socket_wait_readable(peer, TUNNEL_TEST_IO_WAIT_MS) <= 0)
        return false;
    int got = platform_socket_receive_nonblocking(peer, &eof, 1);
    return got == 0 ||
           (got < 0 && !platform_socket_error_would_block(platform_socket_last_error()));
}

static int64_t tunnel_poll_fixture_snapshot(struct mesh_tcp_poll_set *set)
{
    if (poll_fixture.first[0] != PLATFORM_SOCKET_INVALID)
        poll_fixture.first_index = mesh_tcp_poll_add(
            set, poll_fixture.first[0], PLATFORM_SOCKET_POLL_READ);
    short interests = PLATFORM_SOCKET_POLL_READ;
    if (poll_fixture.turn == 2)
        interests |= PLATFORM_SOCKET_POLL_WRITE;
    poll_fixture.second_index = mesh_tcp_poll_add(set, poll_fixture.second[0], interests);
    return -1;
}

static void tunnel_poll_fixture_dispatch(struct mesh_tcp_poll_set *set)
{
    struct tunnel_poll_turn_result *result = &poll_fixture.results[poll_fixture.turn];
    result->index = poll_fixture.second_index;
    result->ready = mesh_tcp_poll_events(set, poll_fixture.second[0], result->index);
    if (poll_fixture.turn == 3) {
        platform_socket_t fd = poll_fixture.first[0];
        poll_fixture.first_retired = fd;
        mesh_tcp_poll_retire(&poll_fixture.first[0], poll_fixture.first_index);
        int size = 0;
        poll_fixture.pinned_after_retire =
            mesh_tcp_poll_test_registration(fd, NULL) != 0 &&
            platform_socket_get_send_buffer(fd, &size) == 0;
    }
}

static void tunnel_poll_fixture_between(unsigned turn)
{
    struct tunnel_poll_turn_result *result = &poll_fixture.results[turn];
    result->token = mesh_tcp_poll_test_registration(poll_fixture.second[0], &result->calls);
    if (turn == 3) {
        platform_socket_t fd = poll_fixture.first_retired;
        poll_fixture.first_removed = mesh_tcp_poll_test_registration(fd, NULL) == 0 &&
                                     tunnel_peer_saw_close(poll_fixture.first[1]);
    }
    if (turn == 4) {
        platform_socket_t old = poll_fixture.second[0];
        mesh_tcp_poll_retire(&poll_fixture.second[0], poll_fixture.second_index);
        poll_fixture.second_removed = mesh_tcp_poll_test_registration(old, NULL) == 0 &&
                                      tunnel_peer_saw_close(poll_fixture.second[1]);
        tunnel_drop(&poll_fixture.second[1]);
        if (platform_socket_pair(poll_fixture.second)) {
            poll_fixture.replacement_ready =
                platform_socket_send_nonblocking(poll_fixture.second[1], "r", 1) == 1 &&
                platform_socket_wait_readable(poll_fixture.second[0], TUNNEL_TEST_IO_WAIT_MS) > 0;
        }
    }
    ++poll_fixture.turn;
}

static int tunnel_persistent_poll_case(void)
{
    int failures = 0;
    memset(&poll_fixture, 0, sizeof(poll_fixture));
    poll_fixture.first[0] = poll_fixture.first[1] = PLATFORM_SOCKET_INVALID;
    poll_fixture.second[0] = poll_fixture.second[1] = PLATFORM_SOCKET_INVALID;
    TEST("mesh tunnel: poll preserves tokens through interest changes and snapshot packing") {
        ASSERT(mesh_tcp_poll_test_stopped());
        ASSERT(platform_socket_pair(poll_fixture.second));
        ASSERT(platform_socket_pair(poll_fixture.first));
        ASSERT_EQ(platform_socket_send_nonblocking(poll_fixture.second[1], "s", 1), 1);
        ASSERT(platform_socket_wait_readable(poll_fixture.second[0], TUNNEL_TEST_IO_WAIT_MS) > 0);
        const struct mesh_tcp_poll_ops ops = {
            .snapshot = tunnel_poll_fixture_snapshot,
            .dispatch = tunnel_poll_fixture_dispatch,
        };
        ASSERT(mesh_tcp_poll_test_turns(&ops, 6, tunnel_poll_fixture_between));
        ASSERT(poll_fixture.pinned_after_retire);
        ASSERT(poll_fixture.first_removed);
        ASSERT(poll_fixture.second_removed);
        ASSERT(poll_fixture.replacement_ready);
        const struct tunnel_poll_turn_result *results = poll_fixture.results;
        const struct mesh_tcp_poll_test_counts expected[] = {
            {2, 0, 0, 0}, {2, 0, 0, 0}, {2, 1, 0, 0},
            {2, 2, 1, 0}, {2, 2, 1, 0}, {3, 2, 2, 0},
        };
        ASSERT(results[0].token != 0);
        for (size_t i = 0; i < 6; ++i) {
            ASSERT_EQ(results[i].calls.adds, expected[i].adds);
            ASSERT_EQ(results[i].calls.modifies, expected[i].modifies);
            ASSERT_EQ(results[i].calls.removes, expected[i].removes);
            ASSERT_EQ(results[i].calls.closed_removes, 0u);
            ASSERT_EQ(results[i].index, i < 4 ? (size_t)2 : (size_t)1);
            short ready = PLATFORM_SOCKET_POLL_READ;
            if (i == 2)
                ready |= PLATFORM_SOCKET_POLL_WRITE;
            ASSERT_EQ(results[i].ready, ready);
            if (i < 5)
                ASSERT_EQ(results[i].token, results[0].token);
        }
        ASSERT(results[5].token != 0 && results[5].token != results[0].token);
        ASSERT(mesh_tcp_poll_test_stopped());
        PASS();
    }
_test_next:
    for (size_t i = 0; i < 2; ++i) {
        tunnel_drop(&poll_fixture.first[i]);
        tunnel_drop(&poll_fixture.second[i]);
    }
    return failures;
}

int tunnel_readiness_worker_case(struct tunnel_test_wire *wire,
                                        const char *listen_peer)
{
    int failures = tunnel_persistent_poll_case();
    platform_socket_t target = PLATFORM_SOCKET_INVALID;
    platform_socket_t served = PLATFORM_SOCKET_INVALID;
    platform_socket_t records[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    uint16_t port = 0;
    const char *peer = wire->f->term_peer.pairing.pairing_id;
    struct boot_svc_ctx *svc = mesh_stream_test_context();
    TEST("mesh tunnel: poll delivers TCP data and resumes reads on WINDOW credit") {
        mesh_stream_test_reset();
        target = tunnel_listen_local(&port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_allow(peer, port, "readiness fixture"), MESH_TUNNEL_OK);
        ASSERT(wire->b_queue->next == NULL);
        ASSERT(platform_socket_pair(records));
        ASSERT(platform_socket_set_nonblocking(records[0], true));
        wire->b->socket = records[0];
        wire->b->send_head = wire->b->send_tail = NULL;

        ASSERT(mesh_tunnel_test_io_start());
        ASSERT(mesh_tcp_poll_test_uses_poll());
        uint64_t listener_id = 0;
        uint16_t listener_port = 0;
        ASSERT_EQ(mesh_tunnel_listen(listen_peer, 22, 0, &listener_id,
                                     &listener_port), MESH_TUNNEL_OK);
        uint8_t header[MESH_TUNNEL_OPEN_BYTES], frame[64];
        const uint64_t id = 2;
        size_t len = mesh_stream_test_open_frame(
            id, 1, MESH_TUNNEL_SERVICE_NAME, header,
            tunnel_open_payload(port, header), frame, sizeof(frame));
        ASSERT(mesh_stream_frame(wire->mp, wire->b, frame, len, NULL));
        served = tunnel_accept_local(target);
        ASSERT(served != PLATFORM_SOCKET_INVALID);
        ASSERT(tunnel_worker_exchange(wire, records[1], served, id));

        /* Retire the live listener concurrently while the readiness worker waits. */
        for (int i = 0; i < TUNNEL_TEST_IO_WAIT_MS && !mesh_tcp_poll_test_wait_armed(); ++i)
            platform_sleep_ms(1);
        ASSERT(mesh_tcp_poll_test_wait_armed());
        struct mesh_tcp_poll_test_counts before_calls = {0}, live_calls = {0};
        (void)mesh_tcp_poll_test_registration(PLATFORM_SOCKET_INVALID, &before_calls);
        ASSERT(mesh_tunnel_close(listener_id));
        for (int i = 0; i < TUNNEL_TEST_IO_WAIT_MS; ++i) {
            (void)mesh_tcp_poll_test_registration(PLATFORM_SOCKET_INVALID, &live_calls);
            if (live_calls.removes > before_calls.removes)
                break;
            platform_sleep_ms(1);
        }
        ASSERT(live_calls.adds > 0u);
        ASSERT(live_calls.removes > before_calls.removes);
        ASSERT_EQ(live_calls.closed_removes, 0u);

        mesh_tunnel_shutdown();
        len = mesh_stream_test_close_frame(id, MESH_STREAM_ENDED_SHUTDOWN,
                                           NULL, 0, frame, sizeof(frame));
        ASSERT(tunnel_expect_record(wire->f->term_peer.ini, records[1], frame, len));
        char tail;
        ASSERT(platform_socket_wait_readable(served, TUNNEL_TEST_IO_WAIT_MS) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(served, &tail, 1), 0);
        tunnel_drop(&served);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        size_t listeners = 0;
        mesh_tunnel_list(NULL, 0, &listeners);
        ASSERT_EQ(listeners, (size_t)0);
        ASSERT(mesh_tcp_poll_test_stopped());
        ASSERT(mesh_tunnel_test_io_start());
        ASSERT(mesh_tcp_poll_test_uses_poll());
        mesh_tunnel_shutdown();
        ASSERT(mesh_tcp_poll_test_stopped());
        PASS();
    }
_test_next:
    mesh_tunnel_shutdown();
    wire->b->socket = ZCL_INVALID_SOCKET;
    wire->b->send_head = wire->b->send_tail = wire->b_queue;
    tunnel_drop(&records[0]);
    tunnel_drop(&records[1]);
    tunnel_drop(&served);
    tunnel_drop(&target);
    mesh_tunnel_test_bind(svc);
    (void)mesh_tunnel_deny(peer, port);
    return failures;
}

int tunnel_stopped_case(struct tunnel_test_wire *wire,
                               const char *listen_peer)
{
    int failures = 0;
    struct boot_svc_ctx *svc = mesh_stream_test_context();
    const char *peer = wire->f->term_peer.pairing.pairing_id;
    uint16_t port = 0;
    platform_socket_t target = PLATFORM_SOCKET_INVALID;
    platform_socket_t pair[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    TEST("mesh tunnel: listen, attach and inbound OPEN refuse after the readiness worker stops") {
        mesh_stream_test_reset();
        mesh_tunnel_test_bind(NULL);
        mesh_tunnel_wire(svc);
        ASSERT(mesh_tcp_poll_running());
        ASSERT(mesh_tcp_poll_stop());
        uint64_t listener_id = 0;
        uint16_t listener_port = 0;
        ASSERT_EQ(mesh_tunnel_listen(listen_peer, 22, 0, &listener_id,
                                     &listener_port), MESH_TUNNEL_REFUSED_UNAVAILABLE);
        ASSERT(platform_socket_pair(pair));
        uint64_t id = 1;
        enum mesh_tunnel_refusal result = mesh_tunnel_attach_socket(
            wire->f->resp_noise_pub, 22, pair[0], NULL, 0, &id);
        if (result == MESH_TUNNEL_OK)
            pair[0] = PLATFORM_SOCKET_INVALID;
        ASSERT_EQ(result, MESH_TUNNEL_REFUSED_UNAVAILABLE);
        ASSERT_EQ(id, 0u);
        ASSERT_EQ(platform_socket_send_nonblocking(pair[0], "x", 1), 1);
        target = tunnel_listen_local(&port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_allow(peer, port, "stopped readiness fixture"),
                  MESH_TUNNEL_OK);
        ASSERT(tunnel_failed_open_refused(wire, port, 2, MESH_TUNNEL_CHUNK, target,
                                          MESH_STREAM_REFUSED_UNAVAILABLE, ""));
        PASS();
    }
_test_next:
    (void)mesh_tunnel_deny(peer, port);
    mesh_tunnel_shutdown();
    tunnel_drop(&target);
    tunnel_drop(&pair[0]);
    tunnel_drop(&pair[1]);
    mesh_tunnel_test_bind(svc);
    return failures;
}

int tunnel_inline_data_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    TEST("mesh tunnel: writable DATA arrives before CLOSE with readiness stopped") {
        mesh_stream_test_reset();
        ASSERT(tunnel_final_open(wire, &c, false, NULL, 0));
        ASSERT(mesh_tcp_poll_test_stopped());

        const char response[] = "abcdefghijklmnopqrstuvwxyzabcdef";
        char got[sizeof(response) - 1u];
        ASSERT(tunnel_receive_data(wire, c.id, response, sizeof(got)));
        ASSERT(tunnel_read_exact(c.reader, got, sizeof(got)));
        ASSERT(memcmp(got, response, sizeof(got)) == 0);
        ASSERT(mesh_tcp_poll_test_stopped());

        ASSERT(tunnel_receive_close(wire, c.id));
        ASSERT(platform_socket_wait_readable(c.reader, TUNNEL_TEST_IO_WAIT_MS) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(c.reader, got, sizeof(got)), 0);
        PASS();
    }
_test_next:
    tunnel_final_drop(wire, &c);
    return failures;
}

int tunnel_final_data_case(struct tunnel_test_wire *wire, bool backpressure,
                                   size_t prefix_len, const char *description)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    const char prefix[] = "header";
    TEST(description) {
        mesh_stream_test_reset();
        ASSERT(tunnel_final_open(wire, &c, backpressure, prefix, prefix_len));
        char response[MESH_TUNNEL_CHUNK], got[MESH_TUNNEL_CHUNK];
        size_t response_len = backpressure ? sizeof(response) : 32u;
        for (size_t i = 0; i < response_len; i++)
            response[i] = (char)('a' + i % 26u);
        ASSERT(tunnel_receive_final_data(wire, c.id, response, response_len));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)backpressure);
        ASSERT(tunnel_budget_matches(backpressure ? MESH_TUNNEL_WINDOW : 0u,
                                     (size_t)backpressure));
        if (backpressure)
            ASSERT(mesh_tunnel_test_io_start());
        ASSERT(tunnel_read_filler(c.reader, c.filler));
        ASSERT(tunnel_read_exact(c.reader, got, prefix_len));
        ASSERT(memcmp(got, prefix, prefix_len) == 0);
        ASSERT(tunnel_read_exact(c.reader, got, response_len));
        ASSERT(memcmp(got, response, response_len) == 0);
        ASSERT(platform_socket_wait_readable(c.reader, TUNNEL_TEST_IO_WAIT_MS) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(c.reader, got, sizeof(got)), 0);
        ASSERT(tunnel_budget_matches(0, 0));
        PASS();
    }
_test_next:
    tunnel_final_drop(wire, &c);
    return failures;
}

static bool tunnel_wait_drain_expiry(void)
{
    int64_t limit = platform_time_monotonic_ms() + 7000;
    while (platform_time_monotonic_ms() < limit) {
        if (mesh_tunnel_test_draining_count() == 0)
            return true;
        platform_sleep_ms(10); /* real-clock: test the readiness worker's actual poll deadline. */
    }
    return false;
}

int tunnel_stalled_drain_case(struct tunnel_test_wire *wire, bool shutdown)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    TEST(shutdown ? "mesh tunnel: shutdown closes a stalled drain immediately"
                  : "mesh tunnel: a stalled drain expires even without readiness") {
        mesh_stream_test_reset();
        ASSERT(tunnel_final_open(wire, &c, true, NULL, 0));
        char response[MESH_TUNNEL_CHUNK];
        memset(response, 'x', sizeof(response));
        ASSERT(tunnel_receive_final_data(wire, c.id, response, sizeof(response)));
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)1);
        ASSERT(tunnel_budget_matches(MESH_TUNNEL_WINDOW, 1));
        int size = 0;
        ASSERT_EQ(platform_socket_get_send_buffer(c.attached, &size), 0);
        ASSERT(mesh_tunnel_test_io_start());
        ASSERT(mesh_tcp_poll_test_uses_poll());
        if (shutdown) {
            int64_t started = platform_time_monotonic_ms();
            mesh_tunnel_shutdown();
            ASSERT(platform_time_monotonic_ms() - started < TUNNEL_TEST_IO_WAIT_MS); /* real-clock: bound the actual readiness worker join. */
        } else {
            ASSERT(tunnel_wait_drain_expiry());
            ASSERT(mesh_tcp_poll_stop());
        }
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(platform_socket_get_send_buffer(c.attached, &size) != 0);
        ASSERT(mesh_tcp_poll_test_stopped());
        PASS();
    }
_test_next:
    tunnel_final_drop(wire, &c);
    return failures;
}
