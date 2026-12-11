/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "test/mesh_tunnel_fixture.h"

static bool tunnel_hint_matches(struct net_manager *nm, const struct mesh_stream *st,
                                struct mesh_peer_hint *hint, struct p2p_node *expected)
{
    struct noise_transport_snapshot snap;
    struct p2p_node *peer = mesh_stream_find_hinted(nm, st, hint, &snap);
    bool ok = peer == expected && (!peer || stream_binds_session(st, &snap));
    if (peer)
        mesh_stream_drop_peer(nm, peer);
    return ok;
}

static int tunnel_hint_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct net_manager *nm = wire->mp->net_mgr;
    struct mesh_stream st = {0};
    struct mesh_peer_hint hint = {0};
    struct noise_transport_snapshot snap;
    TEST("mesh tunnel: cached slot follows table moves but never changes Noise binding") {
        ASSERT(p2p_node_noise_snapshot(wire->a, &snap));
        memcpy(st.peer_static, snap.remote_static, 32);
        memcpy(st.transcript_hash, snap.transcript_hash, 32);
        st.connection_generation = snap.connection_generation;
        size_t hits = mesh_stream_test_hint_hits();
        ASSERT(tunnel_hint_matches(nm, &st, &hint, wire->a));
        ASSERT_EQ(hint.node_id, wire->a->id);
        ASSERT(tunnel_hint_matches(nm, &st, &hint, wire->a));
        ASSERT_EQ(mesh_stream_test_hint_hits(), hits + 1u);
        nm->nodes[0] = wire->b;
        nm->nodes[1] = wire->a;
        ASSERT(tunnel_hint_matches(nm, &st, &hint, wire->a));
        ASSERT_EQ(hint.slot_plus_one, 2u);
        ASSERT_EQ(mesh_stream_test_hint_hits(), hits + 1u);
        ASSERT(tunnel_hint_matches(nm, &st, &hint, wire->a));
        ASSERT_EQ(mesh_stream_test_hint_hits(), hits + 2u);
        st.connection_generation++;
        ASSERT(tunnel_hint_matches(nm, &st, &hint, NULL));
        ASSERT_EQ(hint.slot_plus_one, 0u);
        st.connection_generation--;
        ASSERT(tunnel_hint_matches(nm, &st, &hint, wire->a));
        st.transcript_hash[0] ^= 1;
        ASSERT(tunnel_hint_matches(nm, &st, &hint, NULL));
        st.transcript_hash[0] ^= 1;
        ASSERT(tunnel_hint_matches(nm, &st, &hint, wire->a));
        st.peer_static[0] ^= 1;
        ASSERT(tunnel_hint_matches(nm, &st, &hint, NULL));
        ASSERT(p2p_node_noise_snapshot(wire->b, &snap));
        memcpy(st.peer_static, snap.remote_static, 32);
        memcpy(st.transcript_hash, snap.transcript_hash, 32);
        st.connection_generation = snap.connection_generation;
        ASSERT(tunnel_hint_matches(nm, &st, &hint, wire->b));
        ASSERT_EQ(hint.node_id, wire->b->id);
        PASS();
    }
_test_next:
    nm->nodes[0] = wire->a;
    nm->nodes[1] = wire->b;
    return failures;
}

static int tunnel_ring_hysteresis_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct mesh_tunnel_session *s = mesh_tunnel_session_alloc();
    struct mesh_receive_ring other = {0};
    struct mesh_stream st = {.negotiated_features = MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M};
    const uint32_t unit = MESH_TUNNEL_WINDOW;
    memcpy(st.peer_static, wire->f->resp_noise_pub, 32);
    TEST("mesh tunnel: small target changes retain backing until pressure or a material drop") {
        ASSERT(s);
        ASSERT(mesh_tunnel_test_budget_limit(6u * unit));
        ASSERT(mesh_tunnel_reserve_initial(s, st.peer_static, MESH_BUFFER_TIER_PAIRED, 4u * unit));
        for (unsigned i = 0; i < 64; ++i) {
            st.recv_credit = s->target_bytes = (3u + i % 2u) * unit;
            mesh_tunnel_flush_credit(&st, s, false);
            ASSERT_EQ(s->receive_capacity, 4u * unit);
            ASSERT_EQ(st.recv_credit, s->target_bytes);
            ASSERT(tunnel_budget_matches(4u * unit, 1));
        }
        ASSERT(mesh_receive_ring_reserve(&other, st.peer_static,
                                        MESH_BUFFER_TIER_PAIRED, unit, unit));
        st.recv_credit = 3u * unit;
        mesh_tunnel_flush_credit(&st, s, true);
        ASSERT_EQ(s->receive_capacity, 3u * unit);
        ASSERT(tunnel_budget_matches(4u * unit, 2));
        mesh_receive_ring_clear(&other);
        st.recv_credit = s->target_bytes = 3u * unit / 2u;
        mesh_tunnel_flush_credit(&st, s, false);
        ASSERT_EQ(s->receive_capacity, 3u * unit / 2u);
        ASSERT(tunnel_budget_matches(s->receive_capacity, 1));
        st.recv_credit = s->target_bytes = unit;
        mesh_tunnel_flush_credit(&st, s, false);
        ASSERT_EQ(s->receive_capacity, 3u * unit / 2u);
        atomic_store(&g_tunnel_relay_credit_us, INT64_C(4000000));
        platform_clock_set_source(&g_tunnel_relay_credit_clock);
        s->last_progress_ns = INT64_C(1000000000);
        mesh_tunnel_flush_credit(&st, s, true);
        ASSERT_EQ(s->receive_capacity, unit);
        ASSERT(tunnel_budget_matches(unit, 1));
        PASS();
    }
_test_next:
    platform_clock_clear_source();
    mesh_receive_ring_clear(&other);
    if (s)
        mesh_tunnel_session_free(s);
    if (!mesh_tunnel_test_budget_limit(MESH_BUFFER_BUDGET_BULK_DEFAULT))
        failures++;
    return failures;
}

int test_mesh_tunnel(void)
{
    extern int mesh_tunnel_schema_cases(void);
    int failures = tunnel_allow_text_cases() + mesh_tunnel_schema_cases();
    failures += tunnel_relay_readiness_case();
    failures += tunnel_relay_idle_shutdown_case();
    failures += tunnel_relay_credit_case(false);
    failures += tunnel_relay_credit_case(true);
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_tunnel", "loopback");
    struct mesh_term_fixture f;
    bool fixture_open = false;

    struct net_manager nm;
    struct msg_processor mp;
    struct p2p_node *a = NULL; /* dialled out: mints even stream ids */
    struct p2p_node *b = NULL; /* accepted: mints odd stream ids */
    struct p2p_node *nodes[2];
    struct send_segment *a_queue = NULL, *b_queue = NULL;
    struct boot_svc_ctx svc;
    struct db_service dbsvc;
    struct app_runtime_context runtime;
    struct tunnel_test_wire wire;
    platform_socket_t target = PLATFORM_SOCKET_INVALID;
    platform_socket_t served = PLATFORM_SOCKET_INVALID;
    platform_socket_t client = PLATFORM_SOCKET_INVALID;
    uint16_t target_port = 0;
    char peer_b[65] = {0};
    memset(&nm, 0, sizeof(nm));
    memset(&mp, 0, sizeof(mp));
    memset(&svc, 0, sizeof(svc));
    memset(&dbsvc, 0, sizeof(dbsvc));
    memset(&runtime, 0, sizeof(runtime));
    memset(&wire, 0, sizeof(wire));

    TEST("mesh tunnel: an unpaired peer never reaches the service, and a "
         "port no allow row names is refused by that name") {
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;

        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        struct net_address addr;
        memset(&addr, 0, sizeof(addr));
        addr.svc.port = 18034;
        a = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "tunnel-a", false);
        b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "tunnel-b", true);
        ASSERT(a && b);
        a->transport = f.term_peer.ini;
        b->transport = f.res_term;
        a->state = PEER_HANDSHAKE_COMPLETE;
        b->state = PEER_HANDSHAKE_COMPLETE;
        nodes[0] = a;
        nodes[1] = b;
        nm.nodes = nodes;
        nm.num_nodes = 2;
        a_queue = tunnel_sentinel(a);
        b_queue = tunnel_sentinel(b);
        ASSERT(a_queue && b_queue);

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        ASSERT(mp.params != NULL);
        svc.msg_processor = &mp;
        svc.datadir = dir;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);
        wire.mp = &mp;
        wire.a = a;
        wire.b = b;
        wire.a_queue = a_queue;
        wire.b_queue = b_queue;
        wire.f = &f;

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_tunnel_test_bind(&svc);
        mesh_tunnel_test_reset();

        /* The stand-in for the service being reached: a real listener on
         * loopback, exactly what an allow row would name. */
        target = tunnel_listen_local(&target_port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);

        /* a) No pairing row names this peer at all. The stream primitive
         * refuses before the tunnel service is ever asked. */
        uint8_t payload[8];
        size_t payload_len = tunnel_open_payload(target_port, payload);
        uint8_t frame[TUNNEL_TEST_WIRE_MAX];
        size_t frame_len = mesh_stream_test_open_frame(
            0, MESH_TUNNEL_CHUNK, MESH_TUNNEL_SERVICE_NAME, payload,
            payload_len, frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        uint8_t answer[TUNNEL_TEST_WIRE_MAX];
        bool more = false;
        size_t answer_len =
            tunnel_take(b, b_queue, f.term_peer.ini, answer, sizeof(answer),
                        &more);
        ASSERT(more);
        uint8_t kind = 0;
        ASSERT(mesh_stream_test_read_header(answer, answer_len, &kind, NULL));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                  MESH_STREAM_REFUSED_PEER_UNPAIRED);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)0);

        failures += tunnel_owner_capability_case(&wire);
        if (failures)
            goto _test_next;

        /* b) Paired but unauthorized OPEN is refused by name and never dials. */
        ASSERT(mesh_term_pair_row(&f, &f.term_peer,
                                  MESH_PAIRING_CAP_STATUS_READ,
                                  TUNNEL_TEST_PAIRED_AT,
                                  TUNNEL_TEST_EXPIRES));
        frame_len = mesh_stream_test_open_frame(
            2, MESH_TUNNEL_CHUNK, MESH_TUNNEL_SERVICE_NAME, payload,
            payload_len, frame, sizeof(frame));
        ASSERT(frame_len != 0);
        ASSERT(mesh_stream_frame(&mp, b, frame, frame_len, NULL));
        answer_len = tunnel_take(b, b_queue, f.term_peer.ini, answer,
                                 sizeof(answer), &more);
        ASSERT(more);
        ASSERT(mesh_stream_test_read_header(answer, answer_len, &kind, NULL));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u],
                  MESH_STREAM_CLOSED_BY_SERVICE);
        const char *token = "tunnel_target_not_allowed";
        ASSERT(answer_len >= TUNNEL_TEST_CLOSE_PAYLOAD + strlen(token));
        ASSERT(memcmp(answer + TUNNEL_TEST_CLOSE_PAYLOAD, token,
                      strlen(token)) == 0);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)0);
        /* Nothing was dialled: the stand-in server saw no connection. */
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(platform_socket_wait_readable(target, 0) <= 0);

        failures += tunnel_allow_transaction_case(&wire, target_port, target,
                                                  dir);
        failures += tunnel_without_pairing_case(&wire,
            "mesh tunnel: an unpaired initiator has the original credit ceiling");
        if (failures)
            goto _test_next;
        PASS();
    }

    TEST("mesh tunnel: an allowed port carries bytes both ways over real "
         "loopback sockets, is listed while it lives, and closes both ends") {
        ASSERT(tunnel_pair_responder(&f, peer_b));
        /* This node's whole authority: one peer, one port, one reason. */
        ASSERT_EQ(mesh_tunnel_allow(f.term_peer.pairing.pairing_id,
                                    target_port, "loopback stand-in"),
                  MESH_TUNNEL_OK);

        uint64_t tunnel_id = 0;
        uint16_t local_port = 0;
        ASSERT_EQ(mesh_tunnel_listen(peer_b, target_port, 0, &tunnel_id,
                                     &local_port),
                  MESH_TUNNEL_OK);
        ASSERT(local_port != 0);

        client = tunnel_dial_local(local_port);
        ASSERT(client != PLATFORM_SOCKET_INVALID);
        tunnel_beat(&wire, 2);
        served = tunnel_accept_local(target);
        ASSERT(served != PLATFORM_SOCKET_INVALID);
        tunnel_beat(&wire, 2);

        struct tunnel_credit_view view = tunnel_credit_view();
        ASSERT_EQ(view.streams, (size_t)2);
        ASSERT_EQ(view.negotiated, (size_t)2);
        ASSERT_EQ(view.recv_credit, TUNNEL_TEST_SEEDED_WINDOW);
        ASSERT(view.backed);
        ASSERT(tunnel_budget_matches(2u * TUNNEL_TEST_SEEDED_WINDOW, 2));
        ASSERT(tunnel_feature_frame(&wire, b, view.id, MESH_STREAM_KIND_FEATURE_OFFER,
                                    MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M, false));
        ASSERT(b_queue->next == NULL);

        /* Client → peer: the bytes arrive on the allowed loopback port. */
        ASSERT_EQ(platform_socket_send_nonblocking(client, "to-peer", 7),
                  7);
        char got[8];
        memset(got, 0, sizeof(got));
        for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS; i++) {
            tunnel_beat(&wire, 1);
            if (platform_socket_wait_readable(served, 0) > 0)
                break;
        }
        ASSERT(tunnel_read_exact(served, got, 7));
        ASSERT(memcmp(got, "to-peer", 7) == 0);

        /* Peer → client: and back the other way. */
        ASSERT_EQ(platform_socket_send_nonblocking(served, "to-here", 7), 7);
        memset(got, 0, sizeof(got));
        for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS; i++) {
            tunnel_beat(&wire, 1);
            if (platform_socket_wait_readable(client, 0) > 0)
                break;
        }
        ASSERT(tunnel_read_exact(client, got, 7));
        ASSERT(memcmp(got, "to-here", 7) == 0);

        /* The listing shows one tunnel with one live connection, its ports
         * and the bytes it has carried each way. */
        struct mesh_tunnel_row rows[MESH_TUNNEL_LISTENERS_MAX];
        size_t total = 0;
        ASSERT_EQ(mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total),
                  (size_t)1);
        ASSERT_EQ(total, (size_t)1);
        ASSERT_EQ(rows[0].tunnel_id, tunnel_id);
        ASSERT_EQ(rows[0].local_port, local_port);
        ASSERT_EQ(rows[0].remote_port, target_port);
        ASSERT_EQ(rows[0].streams_open, UINT64_C(1));
        ASSERT_EQ(rows[0].streams_total, UINT64_C(1));
        ASSERT_EQ(rows[0].bytes_to_peer, UINT64_C(7));
        ASSERT_EQ(rows[0].bytes_from_peer, UINT64_C(7));
        ASSERT(strcmp(rows[0].peer, peer_b) == 0);
        ASSERT(tunnel_bulk_loopback(&wire, client, served, 1024u * 1024u));
        view = tunnel_credit_view();
        ASSERT(view.backed);
        ASSERT(view.max_capacity <= MESH_STREAM_EXTENDED_WINDOW);
        ASSERT(tunnel_budget_matches(view.total_capacity, 2));

        /* The local program hangs up: the stream closes, and the far
         * socket sees the same end. */
        tunnel_drop(&client);
        tunnel_beat(&wire, TUNNEL_TEST_SETTLE_ROUNDS);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)0);
        char tail[4];
        ASSERT(!tunnel_read_exact(served, tail, 1));
        tunnel_drop(&served);

        /* Closing the entrance takes the row out of the listing. */
        ASSERT(mesh_tunnel_close(tunnel_id));
        total = 0;
        ASSERT_EQ(mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total),
                  (size_t)0);
        ASSERT_EQ(total, (size_t)0);
        ASSERT(!mesh_tunnel_close(tunnel_id));
        PASS();
    }

    TEST("mesh tunnel: the sender never reads more from its socket than the "
         "credit it holds, and moves again once the reader catches up") {
        tunnel_drop(&target);
        target = tunnel_listen_local(&target_port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_allow(f.term_peer.pairing.pairing_id,
                                    target_port, "slow reader"),
                  MESH_TUNNEL_OK);

        uint64_t tunnel_id = 0;
        uint16_t local_port = 0;
        ASSERT_EQ(mesh_tunnel_listen(peer_b, target_port, 0, &tunnel_id,
                                     &local_port),
                  MESH_TUNNEL_OK);
        client = tunnel_dial_local(local_port);
        ASSERT(client != PLATFORM_SOCKET_INVALID);
        (void)platform_socket_set_send_buffer(client,
                                              TUNNEL_TEST_CLIENT_SNDBUF);
        /* The original receiver implements OPEN and ignores the feature offer. */
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        ASSERT_EQ(tunnel_pump_mode(a, a_queue, f.res_term, &mp, b, true), (size_t)1);
        tunnel_beat(&wire, 1);
        served = tunnel_accept_local(target);
        ASSERT(served != PLATFORM_SOCKET_INVALID);
        tunnel_beat(&wire, 2);
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)0);

        /* Write everything the local socket takes at once, so credit alone
         * decides what the tunnel moves. */
        atomic_store(&g_tunnel_relay_credit_us, INT64_C(1000000));
        platform_clock_set_source(&g_tunnel_relay_credit_clock);
        uint8_t *flood = zcl_calloc(1, TUNNEL_TEST_FLOOD_BYTES, "tunnel_flood");
        ASSERT(flood != NULL);
        memset(flood, 'z', TUNNEL_TEST_FLOOD_BYTES);
        size_t wrote = 0;
        while (wrote < TUNNEL_TEST_FLOOD_BYTES) {
            int n = platform_socket_send_nonblocking(
                client, flood + wrote, TUNNEL_TEST_FLOOD_BYTES - wrote);
            if (n <= 0)
                break;
            wrote += (size_t)n;
        }
        free(flood);
        ASSERT(wrote > (size_t)TUNNEL_TEST_CREDIT_ROUNDS * MESH_TUNNEL_WINDOW);

        /* One beat is one credit window: the sender spends the credit it
         * holds and no more, so after a fixed number of beats the bytes moved
         * are bounded by that many windows — back-pressure independent of
         * kernel buffer size. */
        tunnel_beat(&wire, TUNNEL_TEST_CREDIT_ROUNDS);
        struct mesh_tunnel_row rows[MESH_TUNNEL_LISTENERS_MAX];
        size_t total = 0;
        ASSERT_EQ(mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total),
                  (size_t)1);
        uint64_t paced = rows[0].bytes_to_peer;
        ASSERT(paced > 0);
        ASSERT(paced <= (uint64_t)TUNNEL_TEST_CREDIT_ROUNDS *
                            MESH_TUNNEL_WINDOW);
        ASSERT(paced < (uint64_t)wrote);

        /* Let the scheduled queue-pressure retry expire as the reader
         * catches up. The window still paces delivery of every byte. */
        size_t drained = 0;
        for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS && drained < wrote; i++) {
            atomic_fetch_add(&g_tunnel_relay_credit_us, INT64_C(1000));
            tunnel_beat(&wire, TUNNEL_TEST_SETTLE_ROUNDS);
            drained += tunnel_drain(served);
        }
        ASSERT_EQ(drained, wrote);
        ASSERT_EQ(mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total),
                  (size_t)1);
        ASSERT_EQ(rows[0].bytes_to_peer, (uint64_t)wrote);
        ASSERT_EQ(tunnel_credit_view().capacity, MESH_TUNNEL_WINDOW);
        ASSERT(tunnel_budget_matches(2u * MESH_TUNNEL_WINDOW, 2));
        platform_clock_clear_source();

        tunnel_drop(&client);
        tunnel_drop(&served);
        tunnel_beat(&wire, 4);
        ASSERT(mesh_tunnel_close(tunnel_id));
        PASS();
    }

    failures += tunnel_deny_live_case(&wire, peer_b);
    failures += tunnel_hint_case(&wire);
    failures += tunnel_health_flow_case(&wire, peer_b);
    failures += tunnel_health_inbound_case(&wire, peer_b);
    failures += tunnel_health_refused_case(&wire, peer_b);
    failures += tunnel_health_peer_case(&wire, peer_b);
    failures += tunnel_health_scan_case(&wire, peer_b);
    failures += tunnel_health_rpc_case(&wire, peer_b);
    failures += tunnel_open_ephemeral_rpc_case(peer_b);
    failures += tunnel_missing_db_live_case(&wire, peer_b, &dbsvc);
    failures += tunnel_peer_frame_case(&wire);
    failures += tunnel_changed_pairing_key_case(&wire, peer_b);
    failures += tunnel_listener_fairness_case(&wire, peer_b);
    failures += tunnel_listener_terminal_case(peer_b, POLLERR);
    failures += tunnel_listener_terminal_case(peer_b, POLLHUP | PLATFORM_SOCKET_POLL_READ);
    failures += tunnel_relay_continuation_case(&wire);
    failures += tunnel_readiness_worker_case(&wire, peer_b);
    failures += tunnel_stopped_case(&wire, peer_b);
    failures += tunnel_inline_data_case(&wire);
    failures += tunnel_final_data_case(&wire, false, 0,
        "mesh tunnel: writable socket receives final DATA before TCP EOF");
    failures += tunnel_final_data_case(&wire, false, 6,
        "mesh tunnel: peer CLOSE flushes a queued prefix and final DATA in order");
    failures += tunnel_final_data_case(&wire, true, 0,
        "mesh tunnel: queued final DATA drains before TCP EOF");
    failures += tunnel_stalled_drain_case(&wire, false);
    failures += tunnel_stalled_drain_case(&wire, true);
    failures += tunnel_initial_reservation_case(&wire);
    failures += tunnel_direct_burst_case(&wire);
    failures += tunnel_pinned_close_case(&wire);
    failures += tunnel_enqueue_pairing_case(&wire, TUNNEL_ENQUEUE_EXPIRE, NULL, false,
        "mesh tunnel: pairing expiry after reservation cancels unlocked DATA");
    failures += tunnel_enqueue_pairing_case(&wire, TUNNEL_ENQUEUE_ACTIVE_RECORD,
        f.term_peer.pairing.pairing_id, true,
        "mesh tunnel: unrelated peer revocation after reservation preserves unlocked DATA");
    failures += tunnel_enqueue_pairing_case(&wire, TUNNEL_ENQUEUE_ACTIVE_RECORD, peer_b, false,
        "mesh tunnel: ActiveRecord revocation after reservation cancels unlocked DATA");
    failures += tunnel_enqueue_pairing_case(&wire, TUNNEL_ENQUEUE_RAW_SAME, peer_b, false,
        "mesh tunnel: same-handle raw revocation after reservation cancels unlocked DATA");
    failures += tunnel_enqueue_pairing_case(&wire, TUNNEL_ENQUEUE_RAW_OTHER, peer_b, false,
        "mesh tunnel: cross-connection raw revocation after reservation cancels unlocked DATA");
    failures += tunnel_pairing_transactions_case(&wire);
    failures += tunnel_sink_backpressure_case(&wire);
    failures += tunnel_unpaired_inline_close_case(&wire);
    failures += tunnel_paired_clean_drain_case(&wire, peer_b, false);
    failures += tunnel_paired_clean_drain_case(&wire, peer_b, true);
    failures += tunnel_sink_close_case(&wire, false);
    failures += tunnel_sink_close_case(&wire, true);
    failures += tunnel_sink_invalidation_case(&wire, peer_b, false, false);
    failures += tunnel_sink_invalidation_case(&wire, peer_b, true, false);
    failures += tunnel_sink_invalidation_case(&wire, peer_b, false, true);
    failures += tunnel_sink_inline_revocation_case(&wire, peer_b, false);
    failures += tunnel_sink_inline_revocation_case(&wire, peer_b, true);
    failures += tunnel_seed_peer_pressure_case(&wire);
    failures += tunnel_ring_hysteresis_case(&wire);
    failures += tunnel_growth_case(&wire, true);
    failures += tunnel_growth_case(&wire, false);
    failures += tunnel_record_boundary_case(&f);
    /* Both revocation cases permanently retire one fixture pairing. */
    failures += tunnel_revoke_live_case(&wire, peer_b);
    failures += tunnel_revoked_entrance_case(&wire, peer_b);
    failures += tunnel_without_pairing_case(&wire,
        "mesh tunnel: revoked initiator pairing has the original credit ceiling");

_test_next:
    platform_clock_clear_source();
    tunnel_drop(&client);
    tunnel_drop(&served);
    tunnel_drop(&target);
    mesh_tunnel_test_reset();
    mesh_tunnel_test_bind(NULL);
    mesh_stream_test_reset();
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    tunnel_test_node_drop(a, a_queue);
    tunnel_test_node_drop(b, b_queue);
    free(a_queue);
    free(b_queue);
    if (nm.nodes) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
    }
    if (fixture_open)
        mesh_term_fixture_close(&f);
    test_rm_rf_recursive(dir);
    return failures;
}
