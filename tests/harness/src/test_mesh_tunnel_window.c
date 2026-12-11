/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "test/mesh_tunnel_fixture.h"

#include <pthread.h>

static bool tunnel_consume_window_frames(struct tunnel_test_wire *wire, uint64_t id);
static bool tunnel_reach_window(struct tunnel_test_wire *wire,
                                const struct tunnel_final_conn *c,
                                uint32_t limit, int64_t rtt_us);

int tunnel_without_pairing_case(struct tunnel_test_wire *wire,
                                       const char *description)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    TEST(description) {
        mesh_stream_test_reset();
        ASSERT(tunnel_final_open_unpaired(wire, &c));
        uint32_t credit = 0;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, c.id, &credit));
        ASSERT_EQ(credit, MESH_TUNNEL_WINDOW);
        ASSERT(wire->a_queue->next == NULL);
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M, false));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)0);
        atomic_store(&g_tunnel_relay_credit_us, INT64_C(1000000));
        platform_clock_set_source(&g_tunnel_relay_credit_clock);
        ASSERT(tunnel_reach_window(wire, &c, MESH_STREAM_INITIAL_WINDOW, 10000));
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        ASSERT(tunnel_consume_window_frames(wire, c.id));
        ASSERT(tunnel_credit_view().backed);
        ASSERT_EQ(tunnel_credit_view().recv_credit, MESH_STREAM_INITIAL_WINDOW);
        ASSERT_EQ(tunnel_credit_view().target, MESH_STREAM_INITIAL_WINDOW);
        ASSERT(tunnel_budget_matches(MESH_STREAM_INITIAL_WINDOW, 1));
        uint8_t frame[32];
        size_t len = mesh_stream_test_window_frame(
            c.id, MESH_STREAM_INITIAL_WINDOW - MESH_TUNNEL_WINDOW, frame, sizeof(frame));
        ASSERT(mesh_stream_frame(wire->mp, wire->a, frame, len, NULL));
        ASSERT_EQ(tunnel_credit_view().send_credit, MESH_STREAM_INITIAL_WINDOW);
        len = mesh_stream_test_window_frame(c.id, 1, frame, sizeof(frame));
        ASSERT(mesh_stream_frame(wire->mp, wire->a, frame, len, NULL));
        ASSERT_EQ(tunnel_credit_view().streams, (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        PASS();
    }
_test_next:
    platform_clock_clear_source();
    tunnel_final_drop(wire, &c);
    return failures;
}

static bool tunnel_transfer_small(struct tunnel_test_wire *wire,
                                   const struct tunnel_final_conn *c)
{
    const char payload[4096] = {"4 KiB socket write"};
    char received[sizeof(payload)];
    return tunnel_receive_data(wire, c->id, payload, sizeof(payload)) &&
           tunnel_read_exact(c->reader, received, sizeof(received)) &&
           memcmp(received, payload, sizeof(received)) == 0;
}

static bool tunnel_consume_window_frames(struct tunnel_test_wire *wire, uint64_t id)
{
    while (wire->a_queue->next) {
        uint32_t increment = 0;
        if (!tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, id, &increment) || !increment)
            return false;
    }
    return true;
}

static bool tunnel_sample_window(struct tunnel_test_wire *wire,
                                 const struct tunnel_final_conn *c,
                                 uint32_t bytes, int64_t rtt_us)
{
    for (uint32_t sent = 0; sent < bytes; sent += 4096u) {
        if (sent + 4096u == bytes)
            atomic_fetch_add(&g_tunnel_relay_credit_us, rtt_us);
        if (!tunnel_transfer_small(wire, c) || !tunnel_credit_view().backed ||
            !tunnel_consume_window_frames(wire, c->id))
            return false;
    }
    return true;
}

static bool tunnel_reach_window(struct tunnel_test_wire *wire,
                                const struct tunnel_final_conn *c,
                                uint32_t limit, int64_t rtt_us)
{
    for (unsigned round = 0; round < 16u; round++) {
        struct tunnel_credit_view view = tunnel_credit_view();
        if (view.capacity == limit)
            return true;
        uint32_t bytes = 2u * (view.capacity / 4096u) * 4096u;
        if (!tunnel_sample_window(wire, c, bytes, rtt_us))
            return false;
    }
    return tunnel_credit_view().capacity == limit;
}

static bool tunnel_check_idle_reclaim(struct tunnel_test_wire *wire,
                                      const struct tunnel_final_conn *c,
                                      uint32_t limit)
{
    atomic_fetch_add(&g_tunnel_relay_credit_us, INT64_C(2000000));
    mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
    struct tunnel_credit_view idle = tunnel_credit_view();
    if (!idle.backed || idle.target != MESH_TUNNEL_WINDOW || idle.capacity != limit ||
        idle.recv_credit != limit || wire->a_queue->next)
        return false;
    for (uint32_t remaining = limit; remaining > MESH_TUNNEL_WINDOW; remaining -= 4096u) {
        if (!tunnel_transfer_small(wire, c) || !tunnel_credit_view().backed ||
            wire->a_queue->next)
            return false;
    }
    struct tunnel_credit_view drained = tunnel_credit_view();
    return drained.capacity == MESH_TUNNEL_WINDOW &&
           drained.recv_credit == MESH_TUNNEL_WINDOW &&
           tunnel_budget_matches(MESH_TUNNEL_WINDOW, 1);
}

static bool tunnel_read_min_rtt(struct mesh_stream *st, void *ctx)
{
    const struct mesh_tunnel_session *s = st->service_state;
    if (!st->ended && s)
        *(uint64_t *)ctx = s->min_rtt_ns;
    return true;
}

static uint64_t tunnel_min_rtt(void)
{
    uint64_t rtt_ns = 0;
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_read_min_rtt, &rtt_ns);
    return rtt_ns;
}

static bool tunnel_check_rtt_retention(struct tunnel_test_wire *wire,
                                       const struct tunnel_final_conn *c,
                                       int64_t rtt_us)
{
    uint64_t rtt_ns = (uint64_t)rtt_us * 1000u;
    if (tunnel_min_rtt() != rtt_ns)
        return false;
    /* Deliver every three RTTs for 31.2 seconds without another pong. */
    for (unsigned i = 0; i < 520; i++) {
        if (!tunnel_sample_window(wire, c, 4096u, 3 * rtt_us) ||
            tunnel_min_rtt() != rtt_ns)
            return false;
    }
    /* A higher RTT must replace the old minimum in the new epoch. */
    wire->a->ping_usec_time = 2 * rtt_us;
    wire->a->ping_usec_start = atomic_load(&g_tunnel_relay_credit_us) -
                              wire->a->ping_usec_time;
    return tunnel_sample_window(wire, c, 4096u, 250000) &&
           tunnel_min_rtt() == 2 * rtt_ns;
}

int tunnel_growth_case(struct tunnel_test_wire *wire, bool pressure)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    struct mesh_receive_ring competing = {0};
    const uint32_t limit = pressure ? 3u * MESH_TUNNEL_WINDOW
                                    : MESH_STREAM_EXTENDED_WINDOW;
    const int64_t rtt_us = 20000;
    const uint32_t feature = MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M;
    TEST(pressure ? "mesh tunnel: partial grants and refusals keep credit backed under pressure"
                  : "mesh tunnel: negotiated credit grows to 4 MiB and batches 4 KiB writes") {
        mesh_stream_test_reset();
        ASSERT(mesh_tunnel_test_budget_limit(limit));
        ASSERT(tunnel_final_open(wire, &c, false, NULL, 0));
        ASSERT(tunnel_budget_matches(MESH_TUNNEL_WINDOW, 1));
        uint32_t value = 0;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, c.id, &value));
        ASSERT_EQ(value, MESH_TUNNEL_WINDOW);
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_FEATURE_OFFER, c.id, &value));
        ASSERT_EQ(value, feature);
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    feature, true));
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    feature | 2u, false));
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_OFFER,
                                    feature, false));
        struct noise_transport *bound = wire->a->transport;
        wire->a->transport = wire->f->status_peer.ini;
        bool handled = tunnel_feature_frame(wire, wire->a, c.id,
                                             MESH_STREAM_KIND_FEATURE_ACK,
                                             feature, false);
        wire->a->transport = bound;
        ASSERT(handled);
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)0);
        ASSERT(wire->a_queue->next == NULL);
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    feature, false));
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    feature, false));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)1);
        ASSERT(wire->a_queue->next == NULL);

        atomic_store(&g_tunnel_relay_credit_us, INT64_C(1000000));
        platform_clock_set_source(&g_tunnel_relay_credit_clock);
        wire->a->ping_usec_start = INT64_C(1000000) - rtt_us;
        wire->a->ping_usec_time = rtt_us;
        for (int i = 0; i < 8; i++) {
            ASSERT(tunnel_transfer_small(wire, &c));
            ASSERT((wire->a_queue->next != NULL) == (i == 7));
        }
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, c.id, &value));
        ASSERT_EQ(value, MESH_TUNNEL_WINDOW_BATCH_MIN);
        ASSERT(tunnel_transfer_small(wire, &c));
        ASSERT(wire->a_queue->next == NULL);
        uint32_t before = tunnel_credit_view().recv_credit;
        zcl_alloc_fault_fail_next("stream_data");
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        ASSERT_EQ(tunnel_credit_view().recv_credit, before);
        ASSERT(wire->a_queue->next == NULL);
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, c.id, &value));
        ASSERT_EQ(value, 4096u);
        ASSERT(wire->a_queue->next == NULL);

        /* 96 KiB delivered during one RTT requests 192 KiB of credit. */
        ASSERT(tunnel_sample_window(wire, &c, 15u * 4096u, rtt_us / 2u));
        ASSERT_EQ(tunnel_credit_view().capacity, MESH_TUNNEL_WINDOW);
        if (pressure)
            zcl_alloc_fault_fail_next("mesh_tunnel_receive_ring");
        ASSERT(tunnel_sample_window(wire, &c, 4096u, rtt_us / 2u));
        const uint32_t first_target = 192u * 1024u;
        ASSERT_EQ(tunnel_credit_view().target, first_target);
        ASSERT_EQ(tunnel_credit_view().capacity, pressure ? MESH_TUNNEL_WINDOW : first_target);
        ASSERT(tunnel_budget_matches(pressure ? MESH_TUNNEL_WINDOW : first_target, 1));
        struct mesh_buffer_budget_stats stats;
        if (pressure) {
            /* Leave one batch free while the tunnel wants two. Once the batch
             * is granted, the next growth attempt has no budget left. */
            const uint32_t available = MESH_TUNNEL_WINDOW_BATCH_MIN;
            const uint32_t held = limit - MESH_TUNNEL_WINDOW - available;
            ASSERT(mesh_receive_ring_reserve(&competing, wire->f->resp_noise_pub,
                                            MESH_BUFFER_TIER_PAIRED, held, held));
            ASSERT(mesh_tunnel_test_budget_stats(&stats));
            ASSERT_EQ(stats.grants_partial, 0u);
            ASSERT_EQ(stats.refusals, 0u);
            mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
            ASSERT(tunnel_consume_window_frames(wire, c.id));
            ASSERT_EQ(tunnel_credit_view().capacity, MESH_TUNNEL_WINDOW + available);
            ASSERT(tunnel_credit_view().backed);
            ASSERT(tunnel_budget_matches(limit, 2));
            ASSERT(mesh_tunnel_test_budget_stats(&stats));
            ASSERT_EQ(stats.grants_partial, 1u);
            ASSERT_EQ(stats.refusals, 0u);
            mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
            ASSERT(wire->a_queue->next == NULL);
            ASSERT_EQ(tunnel_credit_view().capacity, MESH_TUNNEL_WINDOW + available);
            ASSERT(tunnel_credit_view().backed);
            ASSERT(tunnel_budget_matches(limit, 2));
            ASSERT(mesh_tunnel_test_budget_stats(&stats));
            ASSERT_EQ(stats.grants_partial, 1u);
            ASSERT_EQ(stats.refusals, 1u);
            mesh_receive_ring_clear(&competing);
        }
        ASSERT(tunnel_reach_window(wire, &c, limit, rtt_us));
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        ASSERT(tunnel_consume_window_frames(wire, c.id));
        struct tunnel_credit_view view = tunnel_credit_view();
        ASSERT(view.backed);
        ASSERT_EQ(view.capacity, limit);
        ASSERT_EQ(view.target, limit);
        ASSERT_EQ(view.recv_credit, limit);
        ASSERT(tunnel_budget_matches(limit, 1));
        ASSERT(mesh_tunnel_test_budget_stats(&stats));
        ASSERT_EQ(stats.grants_partial > 0, pressure);
        ASSERT_EQ(stats.refusals > 0, pressure);
        ASSERT(tunnel_check_idle_reclaim(wire, &c, limit));
        ASSERT(pressure || tunnel_check_rtt_retention(wire, &c, rtt_us));

        uint8_t frame[32];
        size_t len = mesh_stream_test_window_frame(
            c.id, MESH_STREAM_EXTENDED_WINDOW - MESH_TUNNEL_WINDOW,
            frame, sizeof(frame));
        ASSERT(mesh_stream_frame(wire->mp, wire->a, frame, len, NULL));
        ASSERT_EQ(tunnel_credit_view().send_credit, MESH_STREAM_EXTENDED_WINDOW);
        len = mesh_stream_test_window_frame(c.id, 1, frame, sizeof(frame));
        ASSERT(mesh_stream_frame(wire->mp, wire->a, frame, len, NULL));
        ASSERT_EQ(tunnel_credit_view().streams, (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        PASS();
    }
_test_next:
    platform_clock_clear_source();
    zcl_alloc_fault_clear();
    mesh_receive_ring_clear(&competing);
    wire->a->ping_usec_start = 0;
    wire->a->ping_usec_time = 0;
    tunnel_final_drop(wire, &c);
    return failures;
}

int tunnel_initial_reservation_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    uint16_t port = 0;
    platform_socket_t target = PLATFORM_SOCKET_INVALID;
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: 256 KiB inbound OPEN is fully backed or refused without a lease") {
        mesh_stream_test_reset();
        ASSERT(mesh_tunnel_test_budget_limit(MESH_TUNNEL_WINDOW - 1u));
        ASSERT(!tunnel_final_open(wire, &c, false, NULL, 0));
        ASSERT(c.sender != PLATFORM_SOCKET_INVALID);
        ASSERT(wire->a_queue->next == NULL);
        ASSERT(tunnel_budget_matches(0, 0));

        target = tunnel_listen_local(&port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_allow(paired, port, "initial reservation"), MESH_TUNNEL_OK);
        ASSERT(mesh_tunnel_test_budget_limit(MESH_STREAM_INITIAL_WINDOW - 1u));
        ASSERT(tunnel_failed_open_refused(wire, port, 2, MESH_STREAM_INITIAL_WINDOW, target,
                                           MESH_STREAM_CLOSED_BY_SERVICE, "tunnel_cap"));
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(mesh_tunnel_test_budget_limit(MESH_BUFFER_BUDGET_BULK_DEFAULT));
        zcl_alloc_fault_fail_next("mesh_tunnel_receive_ring");
        ASSERT(tunnel_failed_open_refused(wire, port, 4, MESH_STREAM_INITIAL_WINDOW, target,
                                           MESH_STREAM_CLOSED_BY_SERVICE, "tunnel_cap"));
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(tunnel_inject_open(wire, port, 6, MESH_STREAM_INITIAL_WINDOW));
        struct tunnel_credit_view view = tunnel_credit_view();
        ASSERT_EQ(view.streams, (size_t)1);
        ASSERT_EQ(view.id, UINT64_C(6));
        ASSERT_EQ(view.recv_credit, MESH_STREAM_INITIAL_WINDOW);
        ASSERT_EQ(view.capacity, view.recv_credit);
        ASSERT_EQ(view.target, view.recv_credit);
        ASSERT(view.backed);
        ASSERT(tunnel_budget_matches(MESH_STREAM_INITIAL_WINDOW, 1));
        mesh_stream_test_reset();
        ASSERT(tunnel_budget_matches(0, 0));
        PASS();
    }
_test_next:
    zcl_alloc_fault_clear();
    (void)mesh_tunnel_deny(paired, port);
    tunnel_drop(&target);
    tunnel_final_drop(wire, &c);
    return failures;
}

static const uint8_t tunnel_drr_data[MESH_STREAM_PAYLOAD_MAX];

static bool tunnel_drr_direct_send(struct mesh_stream *st, void *ctx)
{
    bool *sent = ctx;
    *sent = mesh_stream_send(st, tunnel_drr_data, sizeof(tunnel_drr_data));
    return true;
}

static enum mesh_stream_send_state tunnel_drr_interactive_ready(
    struct mesh_stream *st, uint32_t allowance, void *ctx)
{
    (void)allowance;
    (void)ctx;
    return mesh_stream_send(st, tunnel_drr_data, 1)
        ? MESH_STREAM_SEND_READY : MESH_STREAM_SEND_BLOCKED;
}

static bool tunnel_drr_mark(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    mesh_stream_mark_send_ready(st);
    return true;
}

static uint32_t tunnel_take_data_bytes(struct tunnel_test_wire *wire, uint64_t expected)
{
    uint8_t frame[TUNNEL_TEST_WIRE_MAX], kind = 0;
    uint64_t id = 0;
    bool more = false;
    size_t len = tunnel_take(wire->a, wire->a_queue, wire->f->res_term,
                             frame, sizeof(frame), &more);
    const size_t header = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    if (more && len > header &&
           mesh_stream_test_read_header(frame, len, &kind, &id) &&
           kind == MESH_STREAM_KIND_DATA && id == expected)
        return (uint32_t)(len - header);
    return 0;
}

static bool tunnel_drr_take_data(struct tunnel_test_wire *wire, uint64_t expected)
{
    uint32_t bytes = tunnel_take_data_bytes(wire, expected);
    return bytes && tunnel_feature_frame(wire, wire->a, expected,
                                          MESH_STREAM_KIND_WINDOW, bytes, false);
}

#define TUNNEL_TRANSACTION_WINDOWS 4u

struct tunnel_transaction_transfer {
    struct tunnel_test_wire *wire;
    const struct tunnel_final_conn *conn;
    unsigned completed;
};

static bool tunnel_send_pinned_chunk(struct tunnel_test_wire *wire,
                                       const struct tunnel_final_conn *c,
                                       const char *payload, size_t len)
{
    if (platform_socket_send(c->reader, payload, len) != (int)len)
        return false;
    size_t sent = 0;
    while (sent < len) {
        if (platform_socket_wait_readable(c->attached, TUNNEL_TEST_IO_WAIT_MS) <= 0)
            return false;
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_drr_mark, NULL);
        (void)mesh_stream_dispatch_send();
        uint32_t bytes = tunnel_take_data_bytes(wire, c->id);
        if (!bytes || bytes > len - sent)
            return false;
        sent += bytes;
    }
    return true;
}

static bool tunnel_transfer_pinned_window(struct tunnel_test_wire *wire,
                                           const struct tunnel_final_conn *c)
{
    const char payload[4096] = {"outbound while node.db is pinned"};
    for (uint32_t sent = 0; sent < MESH_STREAM_EXTENDED_WINDOW; sent += sizeof(payload)) {
        if (!tunnel_send_pinned_chunk(wire, c, payload, sizeof(payload))) {
            fprintf(stderr, "pinned tunnel outbound DATA failed after %u bytes (credit=%u)\n",
                    sent, tunnel_credit_view().send_credit);
            return false;
        }
        if (!tunnel_transfer_small(wire, c) || !tunnel_consume_window_frames(wire, c->id)) {
            fprintf(stderr, "pinned tunnel inbound DATA/WINDOW failed at %u bytes\n", sent);
            return false;
        }
    }
    struct tunnel_credit_view exhausted = tunnel_credit_view();
    return exhausted.streams == 1 && exhausted.send_credit == 0 &&
           tunnel_feature_frame(wire, wire->a, c->id, MESH_STREAM_KIND_WINDOW,
                                MESH_STREAM_EXTENDED_WINDOW, false) &&
           tunnel_credit_view().send_credit == MESH_STREAM_EXTENDED_WINDOW;
}

static void *tunnel_transfer_under_transaction(void *ctx)
{
    struct tunnel_transaction_transfer *transfer = ctx;
    for (unsigned i = 0; i < TUNNEL_TRANSACTION_WINDOWS; ++i) {
        if (!tunnel_transfer_pinned_window(transfer->wire, transfer->conn))
            break;
        ++transfer->completed;
    }
    return NULL;
}

int tunnel_pairing_transactions_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    sqlite3 *db = wire->f->ndb.db;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    TEST("mesh tunnel: duplex DATA and WINDOW survive pinned background transactions") {
        mesh_stream_test_reset();
        ASSERT_EQ(sqlite3_exec(db, "CREATE TABLE tunnel_txn_probe (value INTEGER);"
                                  "INSERT INTO tunnel_txn_probe VALUES (1)", NULL, NULL, NULL),
                  SQLITE_OK);
        ASSERT(tunnel_final_open(wire, &c, false, NULL, 0));
        uint32_t value;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, c.id, &value));
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_FEATURE_OFFER, c.id, &value));
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    value, false));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)1);
        uint32_t credit = tunnel_credit_view().send_credit;
        ASSERT(credit < MESH_STREAM_EXTENDED_WINDOW);
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_WINDOW,
                                    MESH_STREAM_EXTENDED_WINDOW - credit, false));
        const char *transactions[] = {
            "BEGIN; SELECT value FROM tunnel_txn_probe",
            "BEGIN IMMEDIATE; UPDATE tunnel_txn_probe SET value=2",
        };
        for (unsigned i = 0; i < 2; ++i) {
            ASSERT_EQ(sqlite3_exec(db, transactions[i], NULL, NULL, NULL), SQLITE_OK);
            ASSERT_EQ(sqlite3_txn_state(db, "main"), i ? SQLITE_TXN_WRITE : SQLITE_TXN_READ);
            struct tunnel_transaction_transfer transfer = {.wire = wire, .conn = &c};
            pthread_t worker;
            ASSERT_EQ(pthread_create(&worker, NULL, tunnel_transfer_under_transaction,
                                     &transfer), 0);
            ASSERT_EQ(pthread_join(worker, NULL), 0);
            ASSERT_EQ(transfer.completed, TUNNEL_TRANSACTION_WINDOWS);
            ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)1);
            ASSERT_EQ(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL), SQLITE_OK);
        }
        PASS();
    }
_test_next:
    if (!sqlite3_get_autocommit(db))
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    tunnel_final_drop(wire, &c);
    return failures;
}

int tunnel_direct_burst_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    const struct mesh_stream_service direct = {
        .name = "test_direct", .priority = MESH_STREAM_PRIO_INTERACTIVE,
    };
    const struct mesh_stream_service queued = {
        .name = "test_queued", .priority = MESH_STREAM_PRIO_INTERACTIVE,
        .on_send_ready = tunnel_drr_interactive_ready,
    };
    const uint64_t direct_id = 100, queued_id = 102;
    TEST("mesh tunnel DRR: sustained direct interactive sends give a backlogged tunnel its turn") {
        mesh_stream_test_reset();
        ASSERT(tunnel_final_open(wire, &c, false, NULL, 0));
        uint32_t value = 0;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, c.id, &value));
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_FEATURE_OFFER, c.id, &value));
        struct noise_transport_snapshot session;
        ASSERT(p2p_node_noise_snapshot(wire->a, &session));
        ASSERT(mesh_stream_service_register(&direct));
        ASSERT(mesh_stream_service_register(&queued));
        ASSERT(mesh_stream_test_inject(direct.name, session.remote_static,
            session.transcript_hash, session.connection_generation, true,
            direct_id, MESH_STREAM_INITIAL_WINDOW, NULL));
        ASSERT(mesh_stream_test_inject(queued.name, session.remote_static,
            session.transcript_hash, session.connection_generation, true,
            queued_id, MESH_STREAM_INITIAL_WINDOW, NULL));
        mesh_stream_visit(queued.name, tunnel_drr_mark, NULL);
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_drr_mark, NULL);
        for (unsigned round = 0; round < 3; round++) {
            ASSERT_EQ(platform_socket_send(c.reader, tunnel_drr_data, sizeof(tunnel_drr_data)),
                      (int)sizeof(tunnel_drr_data));
            ASSERT(platform_socket_wait_readable(c.attached, TUNNEL_TEST_IO_WAIT_MS) > 0);
            if (round == 0) {
                ASSERT(mesh_stream_dispatch_send());
                ASSERT(tunnel_drr_take_data(wire, queued_id));
            }
            bool sent = false;
            mesh_stream_visit(direct.name, tunnel_drr_direct_send, &sent);
            ASSERT(sent);
            ASSERT(tunnel_drr_take_data(wire, direct_id));
            ASSERT(mesh_stream_dispatch_send());
            ASSERT(tunnel_drr_take_data(wire, c.id));
        }
        PASS();
    }
_test_next:
    mesh_stream_service_unregister(queued.name);
    mesh_stream_service_unregister(direct.name);
    tunnel_final_drop(wire, &c);
    return failures;
}

struct tunnel_pinned_close {
    struct tunnel_test_wire *wire;
    uint64_t id;
    bool retained;
    bool deferred;
};

static bool tunnel_close_pinned_stream(struct mesh_stream *st, void *ctx)
{
    struct tunnel_pinned_close *close = ctx;
    if (st->id != close->id || !st->local_initiator)
        return true;
    void *state = st->service_state;
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, (const uint8_t *)"bye", 3);
    mesh_stream_release(st);
    close->retained = st->used && st->ended && st->tx_inflight &&
        st->io_inflight && st->id == close->id && state && st->service_state == state;
    close->deferred = st->close_pending && close->wire->a_queue->next == NULL;
    return false;
}

static void tunnel_close_during_enqueue(void *ctx)
{
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_close_pinned_stream, ctx);
}

int tunnel_pinned_close_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    TEST("mesh tunnel: a deferred CLOSE cancels reserved DATA and releases the pinned slot") {
        mesh_stream_test_reset();
        ASSERT(tunnel_final_open(wire, &c, false, NULL, 0));
        uint32_t value;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, c.id, &value));
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_FEATURE_OFFER, c.id, &value));
        ASSERT_EQ(platform_socket_send(c.reader, "x", 1), 1);
        ASSERT(platform_socket_wait_readable(c.attached, TUNNEL_TEST_IO_WAIT_MS) > 0);
        struct tunnel_pinned_close close = {.wire = wire, .id = c.id};
        int refs = p2p_node_get_ref(wire->a);
        mesh_stream_test_before_data_enqueue(tunnel_close_during_enqueue, &close);
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_drr_mark, NULL);
        (void)mesh_stream_dispatch_send();
        mesh_stream_test_before_data_enqueue(NULL, NULL);
        ASSERT(close.retained && close.deferred);
        ASSERT_EQ(p2p_node_get_ref(wire->a), refs);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        uint8_t frame[128], kind;
        uint64_t id;
        bool more;
        size_t len = tunnel_take(wire->a, wire->a_queue, wire->f->res_term,
                                 frame, sizeof(frame), &more);
        ASSERT(more && mesh_stream_test_read_header(frame, len, &kind, &id));
        ASSERT_EQ(id, c.id);
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(len, TUNNEL_TEST_CLOSE_PAYLOAD + 3u);
        ASSERT(memcmp(frame + TUNNEL_TEST_CLOSE_PAYLOAD, "bye", 3) == 0);
        ASSERT(wire->a_queue->next == NULL);
        PASS();
    }
_test_next:
    tunnel_final_drop(wire, &c);
    return failures;
}

static int64_t tunnel_enqueue_wall(void *ctx)
{
    return atomic_load((_Atomic int64_t *)ctx);
}

struct tunnel_enqueue_pairing_write {
    struct node_db *ndb;
    sqlite3 *db;
    const char *pairing_id;
    _Atomic int64_t *now;
    enum tunnel_enqueue_mutation mutation;
    bool ok;
    bool changed;
    bool epoch_unchanged;
};

static int tunnel_enqueue_set_revoked(struct tunnel_enqueue_pairing_write *write,
                                       int64_t revoked_at)
{
    char sql[256];
    snprintf(sql, sizeof(sql),
             "UPDATE mesh_pairings SET revoked_at=%lld, revocation_generation=%d "
             "WHERE pairing_id='%s'",
             (long long)revoked_at, revoked_at != 0, write->pairing_id);
    return sqlite3_exec(write->db, sql, NULL, NULL, NULL);
}

static void tunnel_mutate_during_enqueue(void *ctx)
{
    struct tunnel_enqueue_pairing_write *write = ctx;
    if (write->mutation == TUNNEL_ENQUEUE_EXPIRE) {
        atomic_store(write->now, TUNNEL_TEST_EXPIRES);
        write->ok = true;
        return;
    }
    uint64_t epoch = mesh_pairing_mutation_epoch();
    int64_t changes = sqlite3_total_changes64(write->db);
    int64_t now = atomic_load(write->now);
    if (write->mutation == TUNNEL_ENQUEUE_ACTIVE_RECORD)
        write->ok = db_mesh_pairing_revoke(write->ndb, write->pairing_id, now);
    else
        write->ok = tunnel_enqueue_set_revoked(write, now) == SQLITE_OK;
    write->changed = sqlite3_total_changes64(write->db) == changes + 1;
    write->epoch_unchanged = mesh_pairing_mutation_epoch() == epoch;
}

static bool tunnel_enqueue_pairing_frame(struct tunnel_test_wire *wire,
                                         uint64_t id, bool expect_data)
{
    uint8_t frame[128], kind;
    uint64_t received_id;
    bool more;
    size_t len = tunnel_take(wire->a, wire->a_queue, wire->f->res_term,
                             frame, sizeof(frame), &more);
    if (!more || !mesh_stream_test_read_header(frame, len, &kind, &received_id) ||
        received_id != id ||
        wire->a_queue->next != NULL)
        return false;
    size_t header = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u;
    if (expect_data) {
        return kind == MESH_STREAM_KIND_DATA && len == header + 3u &&
               zcl_read_u16_le(frame + header) == 1u && frame[header + 2u] == 'x';
    }
    return kind == MESH_STREAM_KIND_CLOSE && len == TUNNEL_TEST_CLOSE_PAYLOAD &&
           frame[header] == MESH_STREAM_REFUSED_PEER_UNPAIRED;
}

int tunnel_enqueue_pairing_case(struct tunnel_test_wire *wire,
                                       enum tunnel_enqueue_mutation mutation,
                                       const char *pairing_id, bool expect_data,
                                       const char *name)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    _Atomic int64_t now = TUNNEL_TEST_EXPIRES - 1;
    struct platform_clock_source clock = {
        .monotonic_us = g_tunnel_relay_credit_clock.monotonic_us,
        .wall_unix = tunnel_enqueue_wall,
        .user = &now,
    };
    sqlite3 *other = NULL;
    struct tunnel_enqueue_pairing_write write = {
        .ndb = &wire->f->ndb, .db = wire->f->ndb.db, .pairing_id = pairing_id,
        .now = &now, .mutation = mutation,
    };
    TEST(name) {
        mesh_stream_test_reset();
        if (mutation == TUNNEL_ENQUEUE_RAW_OTHER) {
            ASSERT_EQ(sqlite3_open_v2(sqlite3_db_filename(write.db, "main"),
                                     &other, SQLITE_OPEN_READWRITE, NULL), SQLITE_OK);
            write.db = other;
        }
        platform_clock_set_source(&clock);
        ASSERT(tunnel_final_open(wire, &c, false, NULL, 0));
        uint32_t feature;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, c.id, &feature));
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_FEATURE_OFFER, c.id, &feature));
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    feature, false));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)1);
        ASSERT_EQ(platform_socket_send(c.reader, "x", 1), 1);
        ASSERT(platform_socket_wait_readable(c.attached, TUNNEL_TEST_IO_WAIT_MS) > 0);
        int64_t local_changes = sqlite3_total_changes64(write.ndb->db);
        mesh_stream_test_before_data_enqueue(tunnel_mutate_during_enqueue, &write);
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_drr_mark, NULL);
        (void)mesh_stream_dispatch_send();
        mesh_stream_test_before_data_enqueue(NULL, NULL);
        ASSERT(write.ok);
        if (mutation != TUNNEL_ENQUEUE_EXPIRE) {
            ASSERT(write.changed);
            ASSERT_EQ(write.epoch_unchanged, mutation != TUNNEL_ENQUEUE_ACTIVE_RECORD);
            ASSERT_EQ(atomic_load(&now), TUNNEL_TEST_EXPIRES - 1);
        } else {
            ASSERT_EQ(atomic_load(&now), TUNNEL_TEST_EXPIRES);
        }
        if (other)
            ASSERT_EQ(sqlite3_total_changes64(write.ndb->db), local_changes);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)expect_data);
        ASSERT(expect_data || tunnel_budget_matches(0, 0));
        ASSERT(tunnel_enqueue_pairing_frame(wire, c.id, expect_data));
        PASS();
    }
_test_next:
    if (write.changed && tunnel_enqueue_set_revoked(&write, 0) != SQLITE_OK)
        failures++;
    if (other && sqlite3_close(other) != SQLITE_OK)
        failures++;
    platform_clock_clear_source();
    tunnel_final_drop(wire, &c);
    return failures;
}
