/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "test/mesh_tunnel_fixture.h"

enum {
    TUNNEL_RELAY_TEST_CHUNK = 4096,
    TUNNEL_RELAY_TEST_BYTES = 12 * TUNNEL_RELAY_TEST_CHUNK,
};
struct tunnel_relay_test {
    struct mesh_term_fixture fixture;
    struct net_manager net;
    struct msg_processor processor;
    struct boot_svc_ctx service;
    struct db_service database;
    struct app_runtime_context runtime;
    struct p2p_node *peer;
    struct send_segment *queue;
    struct mesh_stream_e2e endpoint;
    bool bound;
};
struct tunnel_relay_test_rx {
    const uint8_t *expected;
    size_t total;
    bool ack;
    bool fin;
};
struct relay_credit_view {
    uint32_t receive;
    uint32_t features;
    unsigned live;
};



static bool tunnel_relay_test_init(struct tunnel_relay_test *t, const char *dir)
{
    struct mesh_term_fixture *f = &t->fixture;
    if (!mesh_term_fixture_open(f, dir))
        return false;
    uint64_t caps = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL;
    if (!mesh_term_pair_row(f, &f->term_peer, caps, TUNNEL_TEST_PAIRED_AT,
                           TUNNEL_TEST_EXPIRES) ||
        !mesh_term_pair_row(f, &f->status_peer, caps, TUNNEL_TEST_PAIRED_AT,
                           TUNNEL_TEST_EXPIRES))
        return false;
    const struct net_address addr = {0};
    t->peer = p2p_node_create(&t->net, ZCL_INVALID_SOCKET, &addr, "tunnel-relay", true);
    if (!t->peer)
        return false;
    t->peer->transport = f->res_term;
    t->peer->state = PEER_HANDSHAKE_COMPLETE;
    t->queue = tunnel_sentinel(t->peer);
    if (!t->queue)
        return false;
    t->net.nodes = &t->peer;
    t->net.num_nodes = 1;
    t->processor.net_mgr = &t->net;
    t->processor.params = chain_params_get();
    t->service.msg_processor = &t->processor;
    t->service.datadir = dir;
    t->database.node_db = &f->ndb;
    t->database.started = true;
    t->runtime.db_service = &t->database;
    app_runtime_set_current(&t->runtime);
    mesh_stream_test_bind(&t->service);
    mesh_stream_test_reset();
    mesh_tunnel_test_bind(&t->service);
    mesh_relay_test_bind(&t->service);
    mesh_relay_test_reset();
    mesh_relay_test_set_local_pubkey(f->resp_noise_pub);
    t->bound = true;
    return t->processor.params != NULL;
}

static void tunnel_relay_test_cleanup(struct tunnel_relay_test *t)
{
    mesh_stream_e2e_destroy(&t->endpoint);
    if (t->bound) {
        mesh_tunnel_relay_shutdown();
        mesh_relay_test_bind(NULL);
        mesh_stream_test_reset();
        mesh_stream_test_bind(NULL);
        mesh_tunnel_test_reset();
        mesh_tunnel_test_bind(NULL);
        app_runtime_set_current(NULL);
    }
    tunnel_test_node_drop(t->peer, t->queue);
    free(t->queue);
    mesh_term_fixture_close(&t->fixture);
}

static bool tunnel_relay_test_frame(struct tunnel_relay_test *t, uint64_t id,
                                   bool open, const uint8_t *data, size_t len)
{
    uint8_t frame[TUNNEL_TEST_WIRE_MAX];
    size_t n = open ? mesh_stream_test_open_frame(
        id, MESH_RELAY_WINDOW, MESH_RELAY_SERVICE_NAME, data, len, frame, sizeof(frame))
        : mesh_stream_test_data_frame(id, data, len, frame, sizeof(frame));
    return n != 0 && mesh_stream_frame(&t->processor, t->peer, frame, n, NULL);
}

static bool tunnel_relay_test_send_record(struct tunnel_relay_test *t, uint64_t id,
                                         const uint8_t *data, size_t len)
{
    uint8_t wire[MESH_STREAM_E2E_WIRE_MAX];
    size_t written;
    return mesh_stream_e2e_seal(&t->endpoint, data, len, wire, sizeof(wire), &written) &&
        tunnel_relay_test_frame(t, id, false, wire, written);
}

static bool tunnel_relay_test_seal(struct tunnel_relay_test *t, const uint8_t *data, size_t len)
{
    return tunnel_relay_test_send_record(t, 0, data, len);
}

static bool tunnel_relay_test_handshake(struct tunnel_relay_test *t, uint64_t id)
{
    mesh_stream_e2e_destroy(&t->endpoint);
    struct mesh_term_fixture *f = &t->fixture;
    struct db_mesh_pairing row;
    struct mesh_pairing_relay_credential credential = {0};
    bool ok = db_mesh_pairing_relay_load(&f->ndb, f->status_peer.noise_pub,
                                         mesh_tunnel_now_unix(), &row, &credential);
    if (!ok) {
        row = f->status_peer.pairing;
        credential.generation = 1;
        memcpy(credential.pairing_id, row.pairing_id, sizeof(credential.pairing_id));
        uint64_t epoch = mesh_pairing_mutation_epoch();
        ok = rng_host_fill(credential.secret, sizeof(credential.secret)) &&
             db_mesh_pairing_relay_install(&f->ndb, &row, &credential) &&
             mesh_pairing_mutation_epoch() > epoch;
    }
    uint8_t initial[MESH_RELAY_SERVICE_MAGIC_LEN + MESH_STREAM_E2E_HELLO_SIZE];
    ok = ok && mesh_tunnel_relay_test_client(&t->endpoint, f->status_peer.noise_pub,
                                            f->resp_noise_pub, &credential, initial);
    memory_cleanse(&credential, sizeof(credential));
    if (!ok || !tunnel_relay_test_frame(t, id, false, initial, sizeof(initial)))
        return false;
    mesh_stream_test_pump_tick();
    const size_t offset = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    uint8_t frame[TUNNEL_TEST_WIRE_MAX], kind;
    struct mesh_stream_e2e_event event = {0};
    bool more;
    do {
        uint64_t frame_id;
        size_t n = tunnel_take(t->peer, t->queue, f->term_peer.ini, frame, sizeof(frame), &more);
        if (!more || !mesh_stream_test_read_header(frame, n, &kind, &frame_id))
            return false;
        if (frame_id == id && kind == MESH_STREAM_KIND_DATA) {
            ok = n == offset + MESH_STREAM_E2E_HELLO_SIZE &&
                mesh_stream_e2e_feed(&t->endpoint, frame + offset, n - offset, &event) &&
                event.kind == MESH_STREAM_E2E_READY;
            memory_cleanse(&event, sizeof(event));
            break;
        }
    } while (more);
    return ok;
}

static bool tunnel_relay_test_client_start(struct tunnel_relay_test *t, uint16_t port)
{
    uint8_t header[8];
    tunnel_open_payload(port, header);
    return tunnel_relay_test_handshake(t, 0) &&
           tunnel_relay_test_seal(t, header, sizeof(header));
}

static bool tunnel_relay_test_echo(platform_socket_t sock, uint8_t *echo,
                                  const uint8_t *expected, size_t len)
{
    if (!tunnel_read_exact(sock, (char *)echo, len) || memcmp(echo, expected, len))
        return false;
    size_t sent = 0;
    while (sent < len) {
        if (platform_socket_wait_writable(sock, TUNNEL_TEST_IO_WAIT_MS) <= 0)
            return false;
        int n = platform_socket_send_nonblocking(sock, echo + sent, len - sent);
        if (n <= 0)
            return false;
        sent += (size_t)n;
    }
    return true;
}


static bool tunnel_relay_test_check_data(struct tunnel_relay_test *t,
    struct tunnel_relay_test_rx *rx, const uint8_t *wire, size_t len)
{
    while (len) {
        struct mesh_stream_e2e_event event;
        bool ok = mesh_stream_e2e_feed(&t->endpoint, wire, len, &event);
        if (ok && event.kind == MESH_STREAM_E2E_DATA && !rx->ack) {
            ok = event.length == 1 && event.bytes[0] == 1;
            rx->ack = ok;
        } else if (ok && event.kind == MESH_STREAM_E2E_DATA) {
            ok = event.length <= TUNNEL_RELAY_TEST_BYTES - rx->total &&
                memcmp(event.bytes, rx->expected + rx->total, event.length) == 0;
            if (ok)
                rx->total += event.length;
        }
        if (ok && event.kind == MESH_STREAM_E2E_FIN)
            rx->fin = true;
        size_t consumed = event.consumed;
        memory_cleanse(&event, sizeof(event));
        if (!ok)
            return false;
        wire += consumed;
        len -= consumed;
    }
    return true;
}

static bool tunnel_relay_test_returned(struct tunnel_relay_test *t, const uint8_t *expected)
{
    const size_t data_offset = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    struct tunnel_relay_test_rx rx = {.expected = expected};
    for (unsigned tick = 0; tick < 12 && !rx.fin; ++tick) {
        mesh_stream_test_pump_tick();
        for (;;) {
            uint8_t frame[TUNNEL_TEST_WIRE_MAX];
            uint8_t kind = 0;
            bool more;
            size_t n = tunnel_take(t->peer, t->queue, t->fixture.term_peer.ini,
                                   frame, sizeof(frame), &more);
            if (!more)
                break;
            if (!mesh_stream_test_read_header(frame, n, &kind, NULL))
                return false;
            if (kind != MESH_STREAM_KIND_DATA)
                continue;
            if (n < data_offset || !tunnel_relay_test_check_data(t, &rx,
                                                               frame + data_offset, n - data_offset))
                return false;
        }
    }
    return rx.ack && rx.fin && rx.total == TUNNEL_RELAY_TEST_BYTES;
}

int tunnel_relay_readiness_case(void)
{
    int failures = 0;
    struct tunnel_relay_test t = {0};
    zcl_mutex_init(&t.net.cs_nodes);
    zcl_mutex_init(&t.net.cs_last_node_id);
    platform_socket_t listener = PLATFORM_SOCKET_INVALID;
    platform_socket_t served = PLATFORM_SOCKET_INVALID;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_tunnel", "relay_readiness");
    TEST("mesh tunnel relay worker echoes multiple chunks without supervisor steps") {
        ASSERT(tunnel_relay_test_init(&t, dir));
        uint16_t port = 0;
        listener = tunnel_listen_local(&port, 0);
        ASSERT(listener != PLATFORM_SOCKET_INVALID);
        struct mesh_term_peer *origin = &t.fixture.status_peer;
        ASSERT_EQ(mesh_tunnel_allow(origin->pairing.pairing_id, port, "relay echo"),
                  MESH_TUNNEL_OK);
        mesh_tunnel_relay_wire(&t.service);
        uint8_t deliver[MESH_RELAY_OPEN_LEN];
        ASSERT_EQ(mesh_relay_encode_deliver(origin->noise_pub, deliver), MESH_RELAY_OK);
        ASSERT(tunnel_relay_test_frame(&t, 0, true, deliver, sizeof(deliver)));
        ASSERT(tunnel_relay_test_client_start(&t, port));
        served = tunnel_accept_local(listener);
        ASSERT(served != PLATFORM_SOCKET_INVALID);

        uint8_t expected[TUNNEL_RELAY_TEST_BYTES];
        uint8_t echo[TUNNEL_RELAY_TEST_CHUNK];
        for (size_t i = 0; i < sizeof(expected); i++)
            expected[i] = (uint8_t)(i ^ (i >> 8));
        for (size_t off = 0; off < sizeof(expected); off += sizeof(echo)) {
            ASSERT(tunnel_relay_test_seal(&t, expected + off, sizeof(echo)));
            ASSERT(tunnel_relay_test_echo(served, echo, expected + off, sizeof(echo)));
        }

        /* Both directions authenticate EOF, and the worker drains without
         * any tunnel supervisor tick. */
        ASSERT(tunnel_relay_test_seal(&t, NULL, 0));
#if defined(_WIN32)
        ASSERT_EQ(shutdown(served, SD_SEND), 0);
#else
        ASSERT_EQ(shutdown(served, SHUT_WR), 0);
#endif
        ASSERT(platform_socket_wait_readable(served, TUNNEL_TEST_IO_WAIT_MS) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(served, echo, sizeof(echo)), 0);
        ASSERT(mesh_tunnel_relay_test_wait_for_fin());
        ASSERT(tunnel_relay_test_returned(&t, expected));
        PASS();
    }
_test_next:
    tunnel_drop(&served);
    tunnel_drop(&listener);
    tunnel_relay_test_cleanup(&t);
    zcl_mutex_destroy(&t.net.cs_last_node_id);
    zcl_mutex_destroy(&t.net.cs_nodes);
    test_rm_rf_recursive(dir);
    return failures;
}

int tunnel_relay_idle_shutdown_case(void)
{
    extern bool mesh_tunnel_relay_test_stopped(void);
    extern bool mesh_tunnel_relay_test_wait_for_poll(void);
    int failures = 0;
    platform_socket_t pair[2] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID};
    TEST("mesh tunnel relay idle shutdown releases the worker and refuses both opens") {
        ASSERT(platform_socket_pair(pair));
        mesh_tunnel_relay_wire(NULL);
        ASSERT(mesh_tunnel_relay_test_wait_for_poll());
        mesh_tunnel_relay_shutdown();
        ASSERT(mesh_tunnel_relay_test_stopped());

        const uint8_t peer[32] = {1};
        uint8_t header[8];
        uint64_t stream_id = 1;
        tunnel_open_payload(12345, header);
        ASSERT_EQ(mesh_tunnel_relay_open(peer, header, sizeof(header), pair[1],
                                         NULL, 0, 0, &stream_id),
                  MESH_STREAM_REFUSED_UNAVAILABLE);
        ASSERT_EQ(stream_id, (uint64_t)0);
        const uint8_t byte = 23;
        ASSERT_EQ(platform_socket_send(pair[0], &byte, 1), 1);
        uint8_t received = 0;
        ASSERT(tunnel_read_exact(pair[1], (char *)&received, 1));
        ASSERT_EQ(received, byte);
        PASS();
    }
_test_next:
    mesh_tunnel_relay_shutdown();
    tunnel_drop(&pair[0]);
    tunnel_drop(&pair[1]);
    return failures;
}


static bool tunnel_relay_capture_credit(struct mesh_stream *st, void *ctx)
{
    struct relay_credit_view *view = ctx;
    view->receive = st->recv_credit;
    view->features = st->negotiated_features;
    view->live++;
    return true;
}

static struct relay_credit_view tunnel_relay_credit(void)
{
    struct relay_credit_view view = {0};
    mesh_stream_visit(MESH_RELAY_SERVICE_NAME, tunnel_relay_capture_credit, &view);
    return view;
}

static bool tunnel_relay_control(struct tunnel_relay_test *t, uint64_t id,
                                  uint8_t kind, uint32_t value)
{
    uint8_t frame[32];
    size_t n = kind == MESH_STREAM_KIND_CLOSE
        ? mesh_stream_test_close_frame(id, MESH_STREAM_CLOSED_BY_SERVICE,
                                       NULL, 0, frame, sizeof(frame))
        : mesh_stream_test_window_frame(id, value, frame, sizeof(frame));
    if (!n)
        return false;
    frame[MESH_STREAM_FRAME_PREFIX_LEN] = kind;
    return mesh_stream_frame(&t->processor, t->peer, frame, n, NULL);
}

static bool tunnel_relay_grant_refused(struct tunnel_relay_test *t, uint64_t id)
{
    for (;;) {
        uint8_t frame[128], kind = 0;
        uint64_t frame_id = 0;
        bool more = false;
        size_t n = tunnel_take(t->peer, t->queue, t->fixture.term_peer.ini,
                               frame, sizeof(frame), &more);
        if (!more || !mesh_stream_test_read_header(frame, n, &kind, &frame_id))
            return false;
        if (frame_id != id)
            continue;
        return kind == MESH_STREAM_KIND_CLOSE && n == TUNNEL_TEST_CLOSE_PAYLOAD &&
               frame[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u] ==
                   MESH_STREAM_REFUSED_UNAVAILABLE;
    }
}

int tunnel_relay_credit_case(bool negotiate)
{
    extern void mesh_tunnel_relay_test_pause_writes(bool pause);
    extern void mesh_tunnel_relay_test_advance_drain(int64_t elapsed_ms);
    int failures = 0;
    struct tunnel_relay_test t = {0};
    zcl_mutex_init(&t.net.cs_nodes);
    zcl_mutex_init(&t.net.cs_last_node_id);
    platform_socket_t listener = PLATFORM_SOCKET_INVALID;
    platform_socket_t served = PLATFORM_SOCKET_INVALID;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_tunnel", "relay_credit");
    TEST(negotiate ? "mesh relay TCP: negotiated 4 MiB, socket credit and bounded drain"
                   : "mesh relay TCP: legacy credit stays bounded without negotiation") {
        ASSERT(tunnel_relay_test_init(&t, dir));
        uint16_t port = 0;
        listener = tunnel_listen_local(&port, 0);
        ASSERT(listener != PLATFORM_SOCKET_INVALID);
        struct mesh_term_peer *origin = &t.fixture.status_peer;
        ASSERT_EQ(mesh_tunnel_allow(origin->pairing.pairing_id, port, "relay credit"),
                  MESH_TUNNEL_OK);
        mesh_tunnel_relay_test_bind(&t.service);
        uint8_t deliver[MESH_RELAY_OPEN_LEN];
        ASSERT_EQ(mesh_relay_encode_deliver(origin->noise_pub, deliver), MESH_RELAY_OK);
        ASSERT(tunnel_relay_test_frame(&t, 0, true, deliver, sizeof(deliver)));
        ASSERT_EQ(tunnel_relay_credit().receive, MESH_RELAY_WINDOW);
        uint32_t feature = MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M;
        if (negotiate)
            ASSERT(tunnel_relay_control(&t, 0, MESH_STREAM_KIND_FEATURE_OFFER, feature));
        ASSERT_EQ(tunnel_relay_credit().features, negotiate ? feature : 0);
        uint8_t header[8];
        tunnel_open_payload(port, header);
        uint8_t data[MESH_STREAM_E2E_CHUNK] = {23};
        uint8_t received[sizeof(data)];
        uint8_t records[2u * MESH_STREAM_E2E_WIRE_MAX];
        size_t open_len, data_len;

        atomic_store(&g_tunnel_relay_credit_us, INT64_C(1000000));
        platform_clock_set_source(&g_tunnel_relay_credit_clock);
        ASSERT(tunnel_relay_test_handshake(&t, 0));
        ASSERT_EQ(tunnel_relay_credit().receive, MESH_RELAY_WINDOW -
                  MESH_RELAY_SERVICE_MAGIC_LEN - MESH_STREAM_E2E_HELLO_SIZE);
        atomic_fetch_add(&g_tunnel_relay_credit_us, MESH_RECEIVE_CREDIT_DELAY_MS * 1000);
        mesh_stream_test_pump_tick();
        ASSERT_EQ(tunnel_relay_credit().receive, MESH_RELAY_WINDOW);

        /* A fragment earns no credit before authentication. The remainder
         * and the first payload record can share a carrier DATA frame. */
        ASSERT(mesh_stream_e2e_seal(&t.endpoint, header, sizeof(header), records,
                                    sizeof(records), &open_len));
        ASSERT(mesh_stream_e2e_seal(&t.endpoint, data, sizeof(data),
                                    records + open_len, sizeof(records) - open_len,
                                    &data_len));
        ASSERT(tunnel_relay_test_frame(&t, 0, false, records, 4));
        atomic_fetch_add(&g_tunnel_relay_credit_us, MESH_RECEIVE_CREDIT_DELAY_MS * 1000);
        mesh_stream_test_pump_tick();
        ASSERT_EQ(tunnel_relay_credit().receive, MESH_RELAY_WINDOW - 4u);
        mesh_tunnel_relay_test_pause_writes(true);
        ASSERT(tunnel_relay_test_frame(&t, 0, false, records + 4,
                                       open_len + data_len - 4));
        served = tunnel_accept_local(listener);
        ASSERT(served != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(tunnel_relay_credit().receive,
                  MESH_RELAY_WINDOW - open_len - data_len);
        atomic_fetch_add(&g_tunnel_relay_credit_us, MESH_RECEIVE_CREDIT_DELAY_MS * 1000);
        mesh_tunnel_relay_step();
        mesh_stream_test_pump_tick();
        uint32_t stalled = tunnel_relay_credit().receive;
        ASSERT_EQ(stalled, MESH_RELAY_WINDOW - sizeof(data));
        ASSERT_EQ(platform_socket_wait_readable(served, 0), 0);
        mesh_stream_test_pump_tick();
        ASSERT_EQ(tunnel_relay_credit().receive, stalled);

        mesh_tunnel_relay_test_pause_writes(false);
        ASSERT(tunnel_read_exact(served, (char *)received, sizeof(received)));
        ASSERT(memcmp(received, data, sizeof(data)) == 0);
        mesh_tunnel_relay_step();
        ASSERT_EQ(tunnel_relay_credit().receive, stalled);
        atomic_fetch_add(&g_tunnel_relay_credit_us, MESH_RECEIVE_CREDIT_DELAY_MS * 1000);
        mesh_stream_test_pump_tick();
        ASSERT_EQ(tunnel_relay_credit().receive, MESH_RELAY_WINDOW);
        mesh_stream_test_pump_tick();
        ASSERT_EQ(tunnel_relay_credit().receive, MESH_RELAY_WINDOW);
        platform_clock_clear_source();

        uint32_t ceiling = negotiate ? MESH_STREAM_EXTENDED_WINDOW : MESH_RELAY_WINDOW;
        for (uint32_t sent = 0; sent < MESH_STREAM_EXTENDED_WINDOW; sent += sizeof(data)) {
            ASSERT(tunnel_relay_test_seal(&t, data, sizeof(data)));
            ASSERT(tunnel_read_exact(served, (char *)received, sizeof(received)));
            ASSERT(memcmp(received, data, sizeof(data)) == 0);
            mesh_tunnel_relay_step();
            mesh_stream_test_pump_tick();
        }
        struct relay_credit_view after = tunnel_relay_credit();
        ASSERT(after.receive <= ceiling && after.receive >= ceiling - ceiling / 8u);
        ASSERT(tunnel_budget_matches(ceiling + MESH_RELAY_BUF_CAP, 2));
        mesh_tunnel_relay_test_pause_writes(true);
        ASSERT(tunnel_relay_test_seal(&t, data, sizeof(data)));
        ASSERT(tunnel_relay_test_seal(&t, NULL, 0));
        ASSERT(tunnel_relay_control(&t, 0, MESH_STREAM_KIND_CLOSE, 0));
        mesh_tunnel_relay_step();
        ASSERT_EQ(tunnel_relay_credit().live, 0u);
        ASSERT(tunnel_budget_matches(ceiling, 1));
        mesh_tunnel_relay_test_advance_drain(5000);
        mesh_tunnel_relay_step();
        ASSERT(tunnel_budget_matches(0, 0));

        ASSERT(tunnel_relay_test_frame(&t, 2, true, deliver, sizeof(deliver)));
        if (negotiate) {
            ASSERT(tunnel_relay_control(&t, 2, MESH_STREAM_KIND_FEATURE_OFFER, feature));
            ASSERT_EQ(tunnel_relay_credit().features, feature);
            ASSERT(db_mesh_pairing_revoke(&t.fixture.ndb,
                                           t.fixture.term_peer.pairing.pairing_id,
                                           TUNNEL_TEST_PAIRED_AT + 1));
            ASSERT(tunnel_relay_test_frame(&t, 2, false, records, 4));
        } else {
            ASSERT(tunnel_relay_control(&t, 2, MESH_STREAM_KIND_WINDOW,
                                         MESH_STREAM_INITIAL_WINDOW - MESH_RELAY_WINDOW));
            ASSERT_EQ(tunnel_relay_credit().live, 1u);
            ASSERT(tunnel_relay_control(&t, 2, MESH_STREAM_KIND_WINDOW, 1));
        }
        ASSERT_EQ(tunnel_relay_credit().live, 0u);
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(tunnel_relay_test_frame(&t, 4, true, deliver, sizeof(deliver)));
        if (!negotiate) {
            platform_clock_set_source(&g_tunnel_relay_credit_clock);
            ASSERT(tunnel_relay_test_handshake(&t, 4));
            atomic_fetch_add(&g_tunnel_relay_credit_us,
                             MESH_RECEIVE_CREDIT_DELAY_MS * 1000);
            zcl_alloc_fault_fail_next("stream_data");
            mesh_stream_test_pump_tick();
            ASSERT_EQ(tunnel_relay_credit().live, 0u);
            ASSERT(tunnel_relay_grant_refused(&t, 4));
            ASSERT(tunnel_budget_matches(0, 0));
            platform_clock_clear_source();
            ASSERT(tunnel_relay_test_frame(&t, 6, true, deliver, sizeof(deliver)));
            ASSERT(tunnel_relay_test_handshake(&t, 6));
            ASSERT(tunnel_budget_matches(2u * MESH_RELAY_WINDOW, 2));
        }
        mesh_tunnel_relay_shutdown();
        ASSERT(tunnel_budget_matches(0, 0));
        PASS();
    }
_test_next:
    platform_clock_clear_source();
    zcl_alloc_fault_clear();
    tunnel_drop(&served);
    tunnel_drop(&listener);
    tunnel_relay_test_cleanup(&t);
    zcl_mutex_destroy(&t.net.cs_last_node_id);
    zcl_mutex_destroy(&t.net.cs_nodes);
    test_rm_rf_recursive(dir);
    return failures;
}
