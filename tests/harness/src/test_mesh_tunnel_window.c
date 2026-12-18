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
        ASSERT_EQ(tunnel_credit_view().recv_credit, MESH_TUNNEL_WINDOW);
        ASSERT(wire->a_queue->next == NULL);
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
        /* Exercise the original delivery ramp when the node's fair share is
         * too small (pressure) or the initial growth allocation fails. */
        if (!pressure)
            zcl_alloc_fault_fail_next("mesh_tunnel_receive_ring");
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    feature, false));
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    feature, false));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)1);
        ASSERT_EQ(tunnel_credit_view().recv_credit, MESH_TUNNEL_WINDOW);
        ASSERT(tunnel_budget_matches(MESH_TUNNEL_WINDOW, 1));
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

int tunnel_seed_peer_pressure_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    struct mesh_receive_ring other[4] = {0};
    TEST("mesh tunnel: feature ACK leaves the opening window when the peer budget is full") {
        mesh_stream_test_reset();
        ASSERT(mesh_tunnel_test_budget_limit(MESH_BUFFER_BUDGET_BULK_DEFAULT));
        ASSERT(tunnel_final_open(wire, &c, false, NULL, 0));
        uint32_t word;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, c.id, &word));
        ASSERT_EQ(word, MESH_TUNNEL_WINDOW);
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_FEATURE_OFFER, c.id, &word));
        for (size_t i = 0; i < 4; ++i) {
            size_t bytes = MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX;
            if (i == 3)
                bytes -= MESH_TUNNEL_WINDOW;
            ASSERT(mesh_receive_ring_reserve(&other[i], wire->f->resp_noise_pub,
                                            MESH_BUFFER_TIER_PAIRED, bytes, bytes));
        }
        ASSERT(tunnel_feature_frame(wire, wire->a, c.id, MESH_STREAM_KIND_FEATURE_ACK,
                                    word, false));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)1);
        ASSERT_EQ(tunnel_credit_view().recv_credit, MESH_TUNNEL_WINDOW);
        ASSERT(wire->a_queue->next == NULL);
        ASSERT(tunnel_budget_matches(MESH_BUFFER_BUDGET_PAIRED_PEER_MAX, 5));
        PASS();
    }
_test_next:
    for (size_t i = 0; i < 4; ++i)
        mesh_receive_ring_clear(&other[i]);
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
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, c.id, &value));
        ASSERT_EQ(value, TUNNEL_TEST_SEEDED_WINDOW - MESH_TUNNEL_WINDOW);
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

static bool tunnel_take_seed(struct tunnel_test_wire *wire, uint64_t id)
{
    uint32_t word, feature;
    return mesh_tcp_poll_test_stopped() &&
           tunnel_take_word(wire, MESH_STREAM_KIND_OPEN, id, &word) &&
           word == MESH_TUNNEL_WINDOW &&
           tunnel_take_word(wire, MESH_STREAM_KIND_FEATURE_OFFER, id, &feature) &&
           tunnel_feature_frame(wire, wire->a, id, MESH_STREAM_KIND_FEATURE_ACK,
                                feature, false) &&
           tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, id, &word) &&
           word == TUNNEL_TEST_SEEDED_WINDOW - MESH_TUNNEL_WINDOW &&
           tunnel_feature_frame(wire, wire->a, id, MESH_STREAM_KIND_FEATURE_ACK,
                                feature, false) &&
           wire->a_queue->next == NULL;
}

static bool tunnel_seeded_stalled_open(struct tunnel_test_wire *wire,
                                       struct tunnel_final_conn *c,
                                       const uint8_t *prefix, size_t prefix_len)
{
    platform_socket_t pair[2];
    if (!platform_socket_pair(pair))
        return false;
    c->sender = pair[0];
    c->reader = pair[1];
    if (platform_socket_set_send_buffer(c->sender, 4096) != 0 ||
        !platform_socket_set_nonblocking(c->sender, true))
        return false;
    c->filler = tunnel_fill_socket(c->sender);
    if (!c->filler || mesh_tunnel_attach_socket(wire->f->resp_noise_pub, 22,
                                               c->sender, prefix, prefix_len,
                                               &c->id) != MESH_TUNNEL_OK)
        return false;
    c->attached = c->sender;
    c->sender = PLATFORM_SOCKET_INVALID;
    return tunnel_take_seed(wire, c->id);
}

static bool tunnel_write_ready_once(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    if (!st->ended && st->service_state)
        mesh_tunnel_write_ready(st, st->service_state);
    return true;
}

static bool tunnel_sink_pending(struct mesh_stream *st, void *ctx)
{
    const struct mesh_tunnel_session *s = st->service_state;
    if (!st->ended && s)
        *(uint32_t *)ctx += s->pending_len;
    return true;
}

static uint32_t tunnel_pending_sink_bytes(void)
{
    uint32_t pending = 0;
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_sink_pending, &pending);
    return pending;
}

int tunnel_sink_backpressure_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    char *payload = malloc(TUNNEL_TEST_SEEDED_WINDOW);
    char got[MESH_TUNNEL_CHUNK];
    TEST("mesh tunnel: a full sink ring returns only socket-written credit and preserves FIFO") {
        ASSERT(payload);
        mesh_stream_test_reset();
        atomic_store(&g_tunnel_relay_credit_us, INT64_C(1000000));
        platform_clock_set_source(&g_tunnel_relay_credit_clock);
        ASSERT(tunnel_seeded_stalled_open(wire, &c, NULL, 0));
        for (uint32_t i = 0; i < TUNNEL_TEST_SEEDED_WINDOW; ++i)
            payload[i] = (char)(1u + (i + i / 251u) % 251u);
        for (uint32_t pos = 0; pos < TUNNEL_TEST_SEEDED_WINDOW; pos += sizeof(got))
            ASSERT(tunnel_receive_data(wire, c.id, payload + pos, sizeof(got)));
        ASSERT_EQ(tunnel_pending_sink_bytes(), TUNNEL_TEST_SEEDED_WINDOW);
        ASSERT_EQ(tunnel_credit_view().recv_credit, 0u);
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_write_ready_once, NULL);
        ASSERT_EQ(tunnel_pending_sink_bytes(), TUNNEL_TEST_SEEDED_WINDOW);
        ASSERT(wire->a_queue->next == NULL);
        ASSERT(tunnel_budget_matches(TUNNEL_TEST_SEEDED_WINDOW, 1));
        ASSERT(tunnel_read_filler(c.reader, c.filler));
        uint32_t consumed = 0, credited = 0;
        bool saw_short = false;
        while (consumed < TUNNEL_TEST_SEEDED_WINDOW) {
            ASSERT(platform_socket_wait_writable(c.attached, TUNNEL_TEST_IO_WAIT_MS) > 0);
            mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_write_ready_once, NULL);
            uint32_t written = TUNNEL_TEST_SEEDED_WINDOW - tunnel_pending_sink_bytes();
            uint32_t delta = written - consumed;
            ASSERT(delta > 0 && delta <= sizeof(got));
            saw_short |= delta < sizeof(got) && written < TUNNEL_TEST_SEEDED_WINDOW;
            ASSERT(tunnel_read_exact(c.reader, got, delta));
            ASSERT(memcmp(got, payload + consumed, delta) == 0);
            consumed = written;
            while (wire->a_queue->next) {
                uint32_t window = 0;
                ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, c.id, &window));
                credited += window;
                ASSERT(credited <= consumed);
            }
            ASSERT_EQ(tunnel_credit_view().recv_credit, credited);
        }
        ASSERT(saw_short);
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        ASSERT(tunnel_consume_window_frames(wire, c.id));
        ASSERT_EQ(tunnel_credit_view().recv_credit, TUNNEL_TEST_SEEDED_WINDOW);
        PASS();
    }
_test_next:
    platform_clock_clear_source();
    tunnel_final_drop(wire, &c);
    free(payload);
    return failures;
}

static bool tunnel_sink_eof(struct tunnel_final_conn *c)
{
    char trailing;
    return tunnel_read_filler(c->reader, c->filler) &&
           platform_socket_wait_readable(c->reader, TUNNEL_TEST_IO_WAIT_MS) > 0 &&
           platform_socket_receive_nonblocking(c->reader, &trailing, 1) == 0;
}

static bool tunnel_reset_sink(struct mesh_stream *st, void *ctx)
{
    const uint64_t *id = ctx;
    if (st->id != *id)
        return true;
    mesh_stream_close(st, MESH_STREAM_REFUSED_MALFORMED, NULL, 0);
    return false;
}

static const uint8_t tunnel_inline_prefix[] = "prefix";

struct tunnel_inline_close {
    uint64_t id;
    unsigned pause_at;
    unsigned sends;
    pthread_t worker;
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    bool started;
    bool attempted;
    bool lane_available;
    bool finished_at_boundary;
    _Atomic bool finished;
};

static void *tunnel_inline_reset(void *ctx)
{
    struct tunnel_inline_close *race = ctx;
    /* The try-lock proves the reset's stream lane is contended while the
     * send is paused. The visit then blocks on that same lock. */
    pthread_mutex_lock(&race->mutex);
    race->lane_available = mesh_stream_test_lane_available();
    race->attempted = true;
    pthread_cond_signal(&race->ready);
    pthread_mutex_unlock(&race->mutex);
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_reset_sink, &race->id);
    atomic_store(&race->finished, true);
    return NULL;
}

static void tunnel_inline_close_boundary(bool sending, void *ctx)
{
    struct tunnel_inline_close *race = ctx;
    if (sending && ++race->sends == race->pause_at) {
        race->started = pthread_create(&race->worker, NULL, tunnel_inline_reset, race) == 0;
        if (race->started) {
            pthread_mutex_lock(&race->mutex);
            while (!race->attempted)
                pthread_cond_wait(&race->ready, &race->mutex);
            pthread_mutex_unlock(&race->mutex);
        }
    }
    if (sending)
        race->finished_at_boundary |= atomic_load(&race->finished);
}

static bool tunnel_add_inline_prefix(struct mesh_stream *st, void *ctx)
{
    const uint64_t *id = ctx;
    if (st->id != *id)
        return true;
    struct mesh_tunnel_session *s = st->service_state;
    memcpy(s->prefix, tunnel_inline_prefix, sizeof(tunnel_inline_prefix));
    s->prefix_len = sizeof(tunnel_inline_prefix);
    return false;
}

static int tunnel_unpaired_inline_reset_at(struct tunnel_test_wire *wire, unsigned pause_at)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    struct tunnel_inline_close race = {
        .pause_at = pause_at, .mutex = PTHREAD_MUTEX_INITIALIZER,
        .ready = PTHREAD_COND_INITIALIZER,
    };
    const char sent[] = "before reset";
    const char stale[] = "after reset";
    char got[sizeof(tunnel_inline_prefix) + sizeof(sent)];
    TEST(pause_at == 1 ? "mesh tunnel: unpaired reset races inline prefix delivery"
                       : "mesh tunnel: unpaired reset races inline DATA delivery") {
        mesh_stream_test_reset();
        ASSERT(tunnel_final_open_unpaired(wire, &c));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)0);
        race.id = c.id;
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_add_inline_prefix, &c.id);
        mesh_stream_test_set_sink_boundary(tunnel_inline_close_boundary, &race);
        bool accepted = tunnel_receive_data(wire, c.id, sent, sizeof(sent));
        mesh_stream_test_set_sink_boundary(NULL, NULL);
        ASSERT(race.started);
        ASSERT_EQ(pthread_join(race.worker, NULL), 0);
        ASSERT(accepted);
        ASSERT_EQ(race.sends, 2u);
        ASSERT(race.attempted && !race.lane_available && !race.finished_at_boundary);
        ASSERT(atomic_load(&race.finished));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        ASSERT(tunnel_receive_data(wire, c.id, stale, sizeof(stale)));
        ASSERT(tunnel_read_exact(c.reader, got, sizeof(got)));
        ASSERT(memcmp(got, tunnel_inline_prefix, sizeof(tunnel_inline_prefix)) == 0);
        ASSERT(memcmp(got + sizeof(tunnel_inline_prefix), sent, sizeof(sent)) == 0);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(tunnel_sink_eof(&c));
        PASS();
    }
_test_next:
    pthread_cond_destroy(&race.ready);
    pthread_mutex_destroy(&race.mutex);
    tunnel_final_drop(wire, &c);
    return failures;
}

int tunnel_unpaired_inline_close_case(struct tunnel_test_wire *wire)
{
    int failures = tunnel_unpaired_inline_reset_at(wire, 1);
    return failures + tunnel_unpaired_inline_reset_at(wire, 2);
}

int tunnel_sink_close_case(struct tunnel_test_wire *wire, bool reset)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    const char data[] = "queued";
    TEST(reset ? "mesh tunnel: local reset releases undelivered paired sink data"
               : "mesh tunnel: abrupt peer CLOSE discards undelivered paired sink data") {
        mesh_stream_test_reset();
        ASSERT(tunnel_seeded_stalled_open(wire, &c, NULL, 0));
        ASSERT(tunnel_receive_data(wire, c.id, data, sizeof(data)));
        ASSERT_EQ(tunnel_pending_sink_bytes(), sizeof(data));
        if (reset)
            mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_reset_sink, &c.id);
        else {
            uint8_t frame[128];
            size_t len = mesh_stream_test_close_frame(c.id, MESH_STREAM_REFUSED_MALFORMED,
                                                      NULL, 0, frame, sizeof(frame));
            ASSERT(len && mesh_stream_frame(wire->mp, wire->a, frame, len, NULL));
        }
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)0);
        ASSERT(tunnel_sink_eof(&c));
        PASS();
    }
_test_next:
    tunnel_final_drop(wire, &c);
    return failures;
}

static void *tunnel_sink_revoke(void *ctx)
{
    tunnel_mutate_during_enqueue(ctx);
    return NULL;
}

struct tunnel_sink_boundary {
    struct tunnel_enqueue_pairing_write *write;
    bool probe_lock;
    bool rendezvous;
    bool mutex_held;
    bool sending;
};

static void *tunnel_sink_probe_lock(void *ctx)
{
    struct tunnel_sink_boundary *boundary = ctx;
    sqlite3_mutex *lock = sqlite3_db_mutex(boundary->write->ndb->db);
    int rc = sqlite3_mutex_try(lock);
    if (rc == SQLITE_OK)
        sqlite3_mutex_leave(lock);
    boundary->mutex_held = rc == SQLITE_BUSY;
    return NULL;
}

static void tunnel_sink_race_boundary(bool sending, void *ctx)
{
    struct tunnel_sink_boundary *boundary = ctx;
    boundary->sending |= sending;
    if (sending != boundary->probe_lock || boundary->rendezvous)
        return;
    /* Delivery is still on the stack while the writer runs. The pre-check
     * rendezvous lets revocation win. At send, probe without waiting on a
     * lock held by the delivery thread. */
    pthread_t worker;
    if (pthread_create(&worker, NULL, boundary->probe_lock ? tunnel_sink_probe_lock
                                                          : tunnel_sink_revoke,
                       boundary->probe_lock ? ctx : boundary->write) == 0)
        boundary->rendezvous = pthread_join(worker, NULL) == 0;
}

static bool tunnel_sink_probe_stalled(struct tunnel_sink_boundary *boundary, size_t pending)
{
    boundary->probe_lock = true;
    mesh_stream_test_set_sink_boundary(tunnel_sink_race_boundary, boundary);
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_write_ready_once, NULL);
    mesh_stream_test_set_sink_boundary(NULL, NULL);
    bool locked = boundary->rendezvous && boundary->sending && boundary->mutex_held;
    *boundary = (struct tunnel_sink_boundary){.write = boundary->write};
    return locked && tunnel_pending_sink_bytes() == pending;
}

static bool tunnel_capture_session(struct mesh_stream *st, void *ctx)
{
    *(struct mesh_tunnel_session **)ctx = st->service_state;
    return false;
}

static int tunnel_drain_refresh_expiry(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    _Atomic int64_t wall = TUNNEL_TEST_EXPIRES - 2;
    struct platform_clock_source clock = {
        .monotonic_us = g_tunnel_relay_credit_clock.monotonic_us,
        .wall_unix = tunnel_enqueue_wall,
        .user = &wall,
    };
    struct mesh_tunnel_session *s = NULL;
    static const uint8_t prefix[] = "prefix";
    struct mesh_tcp_poll_set *set = NULL;
    TEST("mesh tunnel: snapshot refreshes a prefix-only paired drain and clamps its deadline") {
        set = zcl_calloc(1, sizeof(*set), "tunnel-test-snapshot");
        ASSERT(set);
        set->count = 1;
        mesh_stream_test_reset();
        atomic_store(&g_tunnel_relay_credit_us, INT64_C(1000000));
        platform_clock_set_source(&clock);
        ASSERT(tunnel_seeded_stalled_open(wire, &c, prefix, sizeof(prefix)));
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_capture_session, &s);
        ASSERT(s);
        ASSERT(tunnel_receive_close(wire, c.id));
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)1);
        ASSERT(s->has_drain_authority);
        mesh_tunnel_lock();
        /* Exercise a detached authority whose stream cache had no expiry. */
        s->drain_authority.expires_at = 0;
        int64_t deadline = mesh_tunnel_snapshot_drains(set);
        mesh_tunnel_unlock();
        ASSERT_EQ(set->count, (size_t)2);
        ASSERT_EQ(s->drain_authority.expires_at, TUNNEL_TEST_EXPIRES);
        ASSERT_EQ(deadline, platform_time_monotonic_ms() + 2000);
        ASSERT(deadline < s->drain_deadline_ms);
        PASS();
    }
_test_next:
    free(set);
    platform_clock_clear_source();
    tunnel_final_drop(wire, &c);
    return failures;
}

static int tunnel_stalled_drain_revocation(struct tunnel_test_wire *wire,
                                            const char *pairing_id, bool in_dispatch)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    _Atomic int64_t now = TUNNEL_TEST_PAIRED_AT + 1;
    struct tunnel_enqueue_pairing_write write = {
        .ndb = &wire->f->ndb, .db = wire->f->ndb.db, .pairing_id = pairing_id,
        .now = &now, .mutation = TUNNEL_ENQUEUE_ACTIVE_RECORD,
    };
    static const uint8_t prefix[] = "prefix";
    const char data[] = "queued tail";
    struct mesh_tcp_poll_set *set = NULL;
    TEST(in_dispatch ? "mesh tunnel: dispatch retires a revoked drain without write readiness"
                     : "mesh tunnel: snapshot retires a revoked backpressured drain") {
        set = zcl_calloc(1, sizeof(*set), "tunnel-test-snapshot");
        ASSERT(set);
        set->count = 1;
        mesh_stream_test_reset();
        ASSERT(tunnel_seeded_stalled_open(wire, &c, prefix, sizeof(prefix)));
        ASSERT(tunnel_receive_data(wire, c.id, data, sizeof(data)));
        ASSERT_EQ(tunnel_pending_sink_bytes(), sizeof(data));
        ASSERT(tunnel_receive_close(wire, c.id));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)1);
        ASSERT(tunnel_budget_matches(TUNNEL_TEST_SEEDED_WINDOW, 1));
        ASSERT_EQ(platform_socket_wait_writable(c.attached, 0), 0);
        if (in_dispatch) {
            mesh_tunnel_lock();
            int64_t deadline = mesh_tunnel_snapshot_drains(set);
            mesh_tunnel_unlock();
            ASSERT(deadline > platform_time_monotonic_ms());
            ASSERT_EQ(set->count, (size_t)2);
            ASSERT_EQ(set->fds[1].fd, c.attached);
        }
        tunnel_mutate_during_enqueue(&write);
        ASSERT(write.ok && write.changed);
        ASSERT_EQ(platform_socket_wait_writable(c.attached, 0), 0);
        mesh_tunnel_lock();
        if (in_dispatch)
            mesh_tunnel_dispatch_drains(set); /* No socket events since snapshot. */
        else
            (void)mesh_tunnel_snapshot_drains(set);
        mesh_tunnel_unlock();
        ASSERT_EQ(set->count, (size_t)(in_dispatch ? 2 : 1));
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(tunnel_sink_eof(&c));
        PASS();
    }
_test_next:
    free(set);
    if (write.changed && tunnel_enqueue_set_revoked(&write, 0) != SQLITE_OK)
        failures++;
    tunnel_final_drop(wire, &c);
    return failures;
}

static int tunnel_live_drain_revocation(struct tunnel_test_wire *wire, const char *pairing_id)
{
    extern bool mesh_tunnel_relay_test_stopped(void);
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    struct tunnel_enqueue_pairing_write write = {
        .ndb = &wire->f->ndb, .db = wire->f->ndb.db, .pairing_id = pairing_id,
    };
    static const uint8_t prefix[] = "prefix";
    const char data[] = "queued tail";
    TEST("mesh tunnel: pairing revoke wakes the live worker for a detached drain without relay") {
        mesh_stream_test_reset();
        ASSERT(tunnel_seeded_stalled_open(wire, &c, prefix, sizeof(prefix)));
        ASSERT(tunnel_receive_data(wire, c.id, data, sizeof(data)));
        ASSERT_EQ(tunnel_pending_sink_bytes(), sizeof(data));
        int64_t armed_by = platform_time_monotonic_ms() + TUNNEL_TEST_IO_WAIT_MS;
        ASSERT(tunnel_receive_close(wire, c.id));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)1);
        ASSERT(tunnel_budget_matches(TUNNEL_TEST_SEEDED_WINDOW, 1));
        ASSERT(mesh_tunnel_test_io_start());
        ASSERT(mesh_tcp_poll_test_uses_poll());
        ASSERT(mesh_tunnel_relay_test_stopped());
        while (!mesh_tcp_poll_test_wait_armed() && platform_time_monotonic_ms() < armed_by)
            platform_sleep_ms(1); /* real-clock: rendezvous with the live socket wait. */
        ASSERT(platform_time_monotonic_ms() < armed_by);
        ASSERT_EQ(platform_socket_wait_writable(c.attached, 0), 0);

        int64_t retire_by = platform_time_monotonic_ms() + TUNNEL_TEST_IO_WAIT_MS;
        write.changed = db_mesh_pairing_revoke(write.ndb, pairing_id, TUNNEL_TEST_PAIRED_AT + 1);
        ASSERT(write.changed);
        while (mesh_tunnel_test_draining_count() != 0 && platform_time_monotonic_ms() < retire_by)
            platform_sleep_ms(1); /* real-clock: bound revocation latency without draining the sink. */
        ASSERT(platform_time_monotonic_ms() < retire_by);
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(tunnel_sink_eof(&c));
        PASS();
    }
_test_next:
    tunnel_final_drop(wire, &c);
    if (write.changed && tunnel_enqueue_set_revoked(&write, 0) != SQLITE_OK)
        failures++;
    return failures;
}

int tunnel_paired_clean_drain_case(struct tunnel_test_wire *wire, const char *pairing_id,
                                  bool revoke)
{
    if (revoke) {
        int failures = tunnel_drain_refresh_expiry(wire);
        failures += tunnel_stalled_drain_revocation(wire, pairing_id, false);
        failures += tunnel_stalled_drain_revocation(wire, pairing_id, true);
        return failures + tunnel_live_drain_revocation(wire, pairing_id);
    }
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    struct tunnel_enqueue_pairing_write write = {.ndb = &wire->f->ndb};
    struct tunnel_sink_boundary boundary = {.write = &write, .probe_lock = true};
    static const uint8_t prefix[] = "prefix";
    const char data[] = "queued tail";
    char got[sizeof(prefix) + sizeof(data)];
    TEST("mesh tunnel: clean paired FIN drains the queued prefix and DATA intact") {
        mesh_stream_test_reset();
        ASSERT(tunnel_seeded_stalled_open(wire, &c, prefix, sizeof(prefix)));
        ASSERT(tunnel_receive_data(wire, c.id, data, sizeof(data)));
        ASSERT_EQ(tunnel_pending_sink_bytes(), sizeof(data));
        ASSERT(tunnel_receive_close(wire, c.id));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME), (size_t)0);
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)1);
        ASSERT(tunnel_budget_matches(TUNNEL_TEST_SEEDED_WINDOW, 1));
        ASSERT(tunnel_read_filler(c.reader, c.filler));
        c.filler = 0;
        ASSERT(platform_socket_wait_writable(c.attached, TUNNEL_TEST_IO_WAIT_MS) > 0);
        mesh_stream_test_set_sink_boundary(tunnel_sink_race_boundary, &boundary);
        mesh_tunnel_test_listener_event(PLATFORM_SOCKET_POLL_WRITE);
        mesh_stream_test_set_sink_boundary(NULL, NULL);
        ASSERT_EQ(mesh_tunnel_test_draining_count(), (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(boundary.rendezvous && boundary.sending && boundary.mutex_held);
        ASSERT(tunnel_read_exact(c.reader, got, sizeof(got)));
        ASSERT(memcmp(got, prefix, sizeof(prefix)) == 0);
        ASSERT(memcmp(got + sizeof(prefix), data, sizeof(data)) == 0);
        ASSERT(tunnel_sink_eof(&c));
        PASS();
    }
_test_next:
    mesh_stream_test_set_sink_boundary(NULL, NULL);
    tunnel_final_drop(wire, &c);
    return failures;
}

static bool tunnel_sink_revocation_observed(const struct tunnel_sink_boundary *boundary,
                                            struct tunnel_test_wire *wire, uint64_t id)
{
    const struct tunnel_enqueue_pairing_write *write = boundary->write;
    return boundary->rendezvous && !boundary->sending && write->ok &&
           write->changed && sqlite3_get_autocommit(write->db) &&
           tunnel_enqueue_pairing_frame(wire, id, false);
}

int tunnel_sink_invalidation_case(struct tunnel_test_wire *wire, const char *pairing_id,
                                  bool committed_elsewhere, bool reconnect)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    struct noise_transport *bound = wire->a->transport;
    sqlite3 *db = wire->f->ndb.db, *other = NULL;
    _Atomic int64_t now = TUNNEL_TEST_PAIRED_AT + 1;
    struct tunnel_enqueue_pairing_write write = {
        .ndb = &wire->f->ndb, .db = db, .pairing_id = pairing_id, .now = &now,
        .mutation = committed_elsewhere ? TUNNEL_ENQUEUE_RAW_OTHER
                                        : TUNNEL_ENQUEUE_ACTIVE_RECORD,
    };
    struct tunnel_sink_boundary boundary = {.write = &write};
    TEST(reconnect ? "mesh tunnel: a replacement Noise session cannot deliver the old sink queue"
                   : committed_elsewhere ? "mesh tunnel: an external commit at delivery discards the sink queue"
                                         : "mesh tunnel: local revocation at delivery discards the sink queue") {
        mesh_stream_test_reset();
        ASSERT(tunnel_seeded_stalled_open(wire, &c, NULL, 0));
        const char data[] = "queued";
        ASSERT(tunnel_receive_data(wire, c.id, data, sizeof(data)));
        ASSERT_EQ(tunnel_pending_sink_bytes(), sizeof(data));
        int64_t local_changes = sqlite3_total_changes64(db);
        if (reconnect)
            wire->a->transport = wire->f->status_peer.ini;
        else if (committed_elsewhere) {
            ASSERT_EQ(sqlite3_open_v2(sqlite3_db_filename(db, "main"), &other,
                                     SQLITE_OPEN_READWRITE, NULL), SQLITE_OK);
            write.db = other;
        } else {
            /* The queue is still stalled. Check local writers are excluded
             * at the actual send, then give revocation the next turn. */
            ASSERT(tunnel_sink_probe_stalled(&boundary, sizeof(data)));
        }
        ASSERT(tunnel_read_filler(c.reader, c.filler));
        c.filler = 0;
        ASSERT(platform_socket_wait_writable(c.attached, TUNNEL_TEST_IO_WAIT_MS) > 0);
        if (!reconnect)
            mesh_stream_test_set_sink_boundary(tunnel_sink_race_boundary, &boundary);
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_write_ready_once, NULL);
        mesh_stream_test_set_sink_boundary(NULL, NULL);
        if (!reconnect)
            ASSERT(tunnel_sink_revocation_observed(&boundary, wire, c.id));
        if (committed_elsewhere)
            ASSERT_EQ(sqlite3_total_changes64(db), local_changes);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(tunnel_sink_eof(&c));
        PASS();
    }
_test_next:
    mesh_stream_test_set_sink_boundary(NULL, NULL);
    wire->a->transport = bound;
    if (write.changed && tunnel_enqueue_set_revoked(&write, 0) != SQLITE_OK)
        failures++;
    if (other && sqlite3_close(other) != SQLITE_OK)
        failures++;
    tunnel_final_drop(wire, &c);
    return failures;
}

int tunnel_sink_inline_revocation_case(struct tunnel_test_wire *wire, const char *pairing_id,
                                       bool with_prefix)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    _Atomic int64_t now = TUNNEL_TEST_PAIRED_AT + 1;
    struct tunnel_enqueue_pairing_write write = {
        .ndb = &wire->f->ndb, .db = wire->f->ndb.db, .pairing_id = pairing_id,
        .now = &now, .mutation = TUNNEL_ENQUEUE_ACTIVE_RECORD,
    };
    struct tunnel_sink_boundary boundary = {.write = &write};
    static const uint8_t prefix[] = "prefix";
    const char data[] = "inline";
    TEST(with_prefix ? "mesh tunnel: local revocation suppresses an inline prefix and DATA"
                     : "mesh tunnel: local revocation suppresses inline DATA") {
        mesh_stream_test_reset();
        ASSERT(tunnel_seeded_stalled_open(wire, &c, with_prefix ? prefix : NULL,
                                          with_prefix ? sizeof(prefix) : 0));
        ASSERT(tunnel_read_filler(c.reader, c.filler));
        c.filler = 0;
        ASSERT(platform_socket_wait_writable(c.attached, TUNNEL_TEST_IO_WAIT_MS) > 0);
        mesh_stream_test_set_sink_boundary(tunnel_sink_race_boundary, &boundary);
        ASSERT(tunnel_receive_data(wire, c.id, data, sizeof(data)));
        mesh_stream_test_set_sink_boundary(NULL, NULL);
        ASSERT(tunnel_sink_revocation_observed(&boundary, wire, c.id));
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(tunnel_sink_eof(&c));
        PASS();
    }
_test_next:
    mesh_stream_test_set_sink_boundary(NULL, NULL);
    if (write.changed && tunnel_enqueue_set_revoked(&write, 0) != SQLITE_OK)
        failures++;
    tunnel_final_drop(wire, &c);
    return failures;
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
        uint32_t seeded;
        ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, c.id, &seeded));
        ASSERT_EQ(seeded, TUNNEL_TEST_SEEDED_WINDOW - MESH_TUNNEL_WINDOW);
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
