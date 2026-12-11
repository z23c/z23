/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "test/mesh_tunnel_fixture.h"

struct tunnel_allow_case {
    char path[512];
    char staging[544];
    char bytes[256];
    size_t bytes_len;
    uint16_t committed_port;
};
struct tunnel_revoke_probe {
    uint16_t port;
    struct tunnel_credit_view credit;
    bool attempted;
    bool sent;
};


static bool tunnel_allow_case_start(struct tunnel_allow_case *c,
                                    const char *dir, const char *peer,
                                    uint16_t target_port)
{
    int path_len = snprintf(c->path, sizeof(c->path), "%s/%s", dir,
                            MESH_TUNNEL_ALLOW_FILE);
    int staging_len = snprintf(c->staging, sizeof(c->staging), "%s.tmp",
                               c->path);
    if (path_len <= 0 || path_len >= (int)sizeof(c->path) ||
        staging_len <= 0 || staging_len >= (int)sizeof(c->staging))
        return false;
    c->committed_port = target_port == UINT16_MAX ? target_port - 1u
                                                 : target_port + 1u;
    if (mesh_tunnel_allow(peer, c->committed_port, "committed reason") !=
        MESH_TUNNEL_OK)
        return false;
    int bytes_len = snprintf(
        c->bytes, sizeof(c->bytes),
        "# <pairing id> <port> <why> — nothing is allowed without a row here\n"
        "%s %u committed reason\n", peer, (unsigned)c->committed_port);
    if (bytes_len <= 0 || bytes_len >= (int)sizeof(c->bytes))
        return false;
    c->bytes_len = (size_t)bytes_len;
    return tunnel_file_equals(c->path, c->bytes, c->bytes_len) &&
           platform_private_directory_create(c->staging);
}

static bool tunnel_allow_snapshot_matches(const struct tunnel_allow_case *c,
                                          const char *peer)
{
    struct mesh_tunnel_allow_row rows[MESH_TUNNEL_ALLOW_MAX];
    size_t total = SIZE_MAX;
    return mesh_tunnel_allow_list(rows, MESH_TUNNEL_ALLOW_MAX, &total) == 1 &&
           total == 1 && rows[0].port == c->committed_port &&
           strcmp(rows[0].peer, peer) == 0 &&
           strcmp(rows[0].why, "committed reason") == 0 &&
           tunnel_file_equals(c->path, c->bytes, c->bytes_len);
}

static bool tunnel_allow_recovery_matches(const struct tunnel_allow_case *c,
                                          const char *peer, uint16_t port)
{
    if (mesh_tunnel_allow(peer, port, "ordinary addition") != MESH_TUNNEL_OK ||
        mesh_tunnel_allow(peer, c->committed_port, "ordinary update") !=
            MESH_TUNNEL_OK)
        return false;
    struct mesh_tunnel_allow_row rows[MESH_TUNNEL_ALLOW_MAX];
    size_t total = SIZE_MAX;
    return mesh_tunnel_allow_list(rows, MESH_TUNNEL_ALLOW_MAX, &total) == 2 &&
           total == 2 && strcmp(rows[0].why, "ordinary update") == 0;
}

int tunnel_allow_transaction_case(struct tunnel_test_wire *wire,
                                         uint16_t port,
                                         platform_socket_t target,
                                         const char *dir)
{
    int failures = 0;
    struct tunnel_allow_case c = {0};
    bool collision = false;
    const char *peer = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: failed persistence never admits an owned target") {
        ASSERT(tunnel_allow_case_start(&c, dir, peer, port));
        collision = true;
        ASSERT_EQ(mesh_tunnel_allow(peer, port, "must not persist"),
                  MESH_TUNNEL_REFUSED_UNAVAILABLE);
        /* Production OPEN precedes every rollback list assertion. */
        ASSERT(tunnel_failed_open_refused(wire, port, 4, MESH_TUNNEL_CHUNK, target,
                                          MESH_STREAM_CLOSED_BY_SERVICE,
                                          "tunnel_target_not_allowed"));
        ASSERT(tunnel_allow_snapshot_matches(&c, peer));
        ASSERT_EQ(mesh_tunnel_allow(peer, c.committed_port, "changed reason"),
                  MESH_TUNNEL_REFUSED_UNAVAILABLE);
        ASSERT(tunnel_allow_snapshot_matches(&c, peer));
        ASSERT(platform_private_directory_remove_empty(c.staging));
        collision = false;
        ASSERT(tunnel_allow_recovery_matches(&c, peer, port));
        PASS();
    }
_test_next:
    if (collision && !platform_private_directory_remove_empty(c.staging)) {
        fprintf(stderr, "mesh tunnel: staging collision cleanup failed: %s\n",
                c.staging);
        failures++;
    }
    return failures;
}

#define TUNNEL_TEXT_PEER \
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define TUNNEL_TEXT_BEFORE TUNNEL_TEXT_PEER " 80 before\n"
#define TUNNEL_TEXT_AFTER TUNNEL_TEXT_PEER " 81 after\n"

int tunnel_allow_text_cases(void)
{
    int failures = 0;
    char dir[256], path[512];
    test_make_tmpdir(dir, sizeof(dir), "mesh_tunnel", "allow_text");
    snprintf(path, sizeof(path), "%s/%s", dir, MESH_TUNNEL_ALLOW_FILE);
    struct boot_svc_ctx svc = {0};
    svc.datadir = dir;
    TEST("mesh tunnel: missing allow file grants nothing") {
        mesh_tunnel_test_bind(&svc);
        size_t total = SIZE_MAX;
        ASSERT_EQ(mesh_tunnel_allow_list(NULL, 0, &total), (size_t)0);
        ASSERT_EQ(total, (size_t)0);
        PASS();
    }
    static const char hidden[] = TUNNEL_TEXT_BEFORE
        TUNNEL_TEXT_PEER " 22\0junk\n" TUNNEL_TEXT_AFTER;
    static const char partial[] = TUNNEL_TEXT_BEFORE TUNNEL_TEXT_PEER " 2";
    static const char partial_lf[] = TUNNEL_TEXT_BEFORE
        TUNNEL_TEXT_PEER " 2\n" TUNNEL_TEXT_AFTER;
    static const char leading[] = TUNNEL_TEXT_BEFORE
        "\0" TUNNEL_TEXT_PEER " 22\n" TUNNEL_TEXT_AFTER;
    static const char between[] = TUNNEL_TEXT_BEFORE "\0\n" TUNNEL_TEXT_AFTER;
    static const char space[] = TUNNEL_TEXT_BEFORE TUNNEL_TEXT_PEER " ";
    static const char valid[] = TUNNEL_TEXT_PEER " 80 \xc2\xa2\r\n"
        TUNNEL_TEXT_PEER " 81 \n";
    static const char final[] = TUNNEL_TEXT_PEER " 80 before";
    static const char final_empty[] = TUNNEL_TEXT_BEFORE
        TUNNEL_TEXT_PEER " 81 ";
    const struct {
        const char *bytes;
        size_t len, count;
    } cases[] = {
        {hidden, sizeof(hidden) - 1, 2},
        {partial, sizeof(partial) - 1, 1},
        {partial_lf, sizeof(partial_lf) - 1, 2},
        {leading, sizeof(leading) - 1, 2},
        {between, sizeof(between) - 1, 2},
        {space, sizeof(space) - 1, 1},
        {valid, sizeof(valid) - 1, 2},
        {final, sizeof(final) - 1, 1},
        {final_empty, sizeof(final_empty) - 1, 2},
        {"", 0, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        TEST("mesh tunnel: counted complete allow records") {
            FILE *fp = fopen(path, "wb");
            ASSERT(fp != NULL);
            size_t wrote = fwrite(cases[i].bytes, 1, cases[i].len, fp);
            int closed = fclose(fp);
            ASSERT_EQ(wrote, cases[i].len);
            ASSERT_EQ(closed, 0);
            mesh_tunnel_test_bind(&svc);
            struct mesh_tunnel_allow_row rows[3];
            size_t total = SIZE_MAX;
            ASSERT_EQ(mesh_tunnel_allow_list(rows, 3, &total), cases[i].count);
            ASSERT_EQ(total, cases[i].count);
            for (size_t j = 0; j < total; j++) {
                ASSERT_EQ(rows[j].port, 80u + j);
                ASSERT_STR_EQ(rows[j].peer, TUNNEL_TEXT_PEER);
            }
            PASS();
        }
    }
_test_next:
    mesh_tunnel_test_reset();
    mesh_tunnel_test_bind(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool tunnel_owner_row(struct mesh_term_fixture *f, const uint8_t key[32],
                             uint8_t owner, uint64_t mask, struct db_mesh_pairing *row)
{
    uint8_t local[32] = {owner};
    uint8_t secret[32], hash[32];
    int64_t now = (int64_t)platform_time_wall_time_t();
    return mesh_pairing_owner_invite_create(&f->ndb, local, mask, 0, now, secret, hash) &&
           mesh_pairing_owner_invite_accept(&f->ndb, secret, local, key, NULL, now, row);
}

int tunnel_owner_capability_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_live_conn c;
    tunnel_live_init(&c);
    struct mesh_term_fixture *f = wire->f;
    struct db_mesh_pairing row, responder;
    TEST("mesh tunnel: owner-key opt-in gates forwarding over loopback Noise TCP") {
        ASSERT(tunnel_noise_tcp_open());
        ASSERT(tunnel_owner_row(f, f->term_peer.noise_pub, 1, 0, &row));
        c.target = tunnel_listen_local(&c.port, 0);
        ASSERT(c.target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_allow(row.pairing_id, c.port, "owner default"),
                  MESH_TUNNEL_OK);
        ASSERT(tunnel_failed_open_refused(wire, c.port, 20, MESH_TUNNEL_CHUNK, c.target,
                                          MESH_STREAM_CLOSED_BY_SERVICE,
                                          "tunnel_capability_not_granted"));
        ASSERT(mesh_tunnel_deny(row.pairing_id, c.port));
        ASSERT(db_mesh_pairing_revoke(&f->ndb, row.pairing_id, row.paired_at));
        tunnel_drop(&c.target);
        ASSERT(tunnel_owner_row(f, f->term_peer.noise_pub, 2,
            MESH_PAIRING_CAP_OWNER_KNOWN, &row));
        ASSERT(tunnel_owner_row(f, f->resp_noise_pub, 3, 0, &responder));
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(row.pairing_id, responder.pairing_id, "owner opt-in", &c));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&c));
        ASSERT(tunnel_roundtrip(wire, c.client, c.served));
        ASSERT(mesh_tunnel_close(c.id));
        c.id = 0;
        tunnel_beat(wire, 2);
        ASSERT(mesh_tunnel_deny(row.pairing_id, c.port));
        ASSERT(db_mesh_pairing_revoke(&f->ndb, row.pairing_id, row.paired_at));
        ASSERT(db_mesh_pairing_revoke(&f->ndb, responder.pairing_id, responder.paired_at));
        PASS();
    }
_test_next:
    if (c.id)
        (void)mesh_tunnel_close(c.id);
    tunnel_live_drop(&c);
    tunnel_drop(&tunnel_noise_tcp[0]);
    tunnel_drop(&tunnel_noise_tcp[1]);
    mesh_stream_test_reset();
    return failures;
}

int tunnel_deny_live_case(struct tunnel_test_wire *wire,
                                 const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn c1, c2;
    platform_socket_t c1b = PLATFORM_SOCKET_INVALID;
    tunnel_live_init(&c1);
    tunnel_live_init(&c2);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: deny closes the live streams of exactly that peer "
         "and port before it returns") {
        /* The stream layer admits a bounded number of OPENs per peer per
         * second and the cases above spent it; a fresh table starts a fresh
         * window. */
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "deny-live one", &c1));
        ASSERT(tunnel_live_open(paired, peer_b, "deny-live two", &c2));
        ASSERT_EQ(mesh_tunnel_allow(TUNNEL_TEXT_PEER, c2.port, "other peer"),
                  MESH_TUNNEL_OK);
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&c1));
        ASSERT(tunnel_live_accept(&c2));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_roundtrip(wire, c1.client, c1.served));
        ASSERT(tunnel_roundtrip(wire, c2.client, c2.served));

        bool live_before =
            mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME) == 4;
        ASSERT(live_before);
        tunnel_beat(wire, 2);

        /* Another peer's row on the same port goes: nothing of ours moves. */
        bool other_peer_row_survives_deny =
            mesh_tunnel_deny(TUNNEL_TEXT_PEER, c2.port) &&
            tunnel_roundtrip(wire, c2.client, c2.served) &&
            mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME) == 4;
        ASSERT(other_peer_row_survives_deny);
        tunnel_beat(wire, 2);

        bool deny_returns_true = mesh_tunnel_deny(paired, c1.port);
        ASSERT(deny_returns_true);
        /* No beat ran: the acceptor stream of connection one is already
         * gone; its initiator twin waits for the CLOSE frame. */
        bool closed_before_return =
            mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME) == 3;
        ASSERT(closed_before_return);
        char tail[2];
        bool target_connection_shut = !tunnel_read_exact(c1.served, tail, 1);
        ASSERT(target_connection_shut);

        uint8_t answer[TUNNEL_TEST_WIRE_MAX];
        size_t answer_len = 0;
        bool close_frame_token = tunnel_take_close(
            wire, "tunnel_target_denied", answer, sizeof(answer),
            &answer_len);
        ASSERT(close_frame_token);
        ASSERT(mesh_stream_frame(wire->mp, wire->a, answer, answer_len, NULL));
        tunnel_beat(wire, 4);
        bool initiator_client_sees_end = !tunnel_read_exact(c1.client, tail, 1);
        ASSERT(initiator_client_sees_end);
        bool other_port_still_carries =
            tunnel_roundtrip(wire, c2.client, c2.served) &&
            mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME) == 2;
        ASSERT(other_port_still_carries);

        /* A new connection on the denied entrance is refused by name: the
         * OPEN gate and deny agree. Only the initiator half of the beat
         * runs, so the acceptor's refusal is still queued to be read. */
        c1b = tunnel_dial_local(c1.entrance);
        ASSERT(c1b != PLATFORM_SOCKET_INVALID);
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT + 1);
        (void)tunnel_pump(wire->a, wire->a_queue, wire->f->res_term, wire->mp,
                          wire->b);
        bool new_connection_refused_by_name = tunnel_take_close(
            wire, "tunnel_target_not_allowed", answer, sizeof(answer),
            &answer_len);
        ASSERT(new_connection_refused_by_name);
        ASSERT(mesh_stream_frame(wire->mp, wire->a, answer, answer_len, NULL));
        tunnel_beat(wire, 4);

        size_t live_now =
            mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME);
        bool deny_missing_row_is_false =
            !mesh_tunnel_deny(paired, c1.port) &&
            mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME) == live_now;
        ASSERT(deny_missing_row_is_false);

        tunnel_live_drop(&c1);
        tunnel_live_drop(&c2);
        tunnel_drop(&c1b);
        ASSERT(mesh_tunnel_close(c1.id));
        ASSERT(mesh_tunnel_close(c2.id));
        tunnel_beat(wire, 4);
        ASSERT(mesh_tunnel_deny(paired, c2.port));
        PASS();
    }
_test_next:
    tunnel_live_drop(&c1);
    tunnel_live_drop(&c2);
    tunnel_drop(&c1b);
    return failures;
}

/* Missing authority during a periodic check must end the admitted acceptor,
 * while local listener lifetime and the initiator remain separately owned. */
int tunnel_missing_db_live_case(struct tunnel_test_wire *wire,
                                       const char *peer_b,
                                       struct db_service *dbsvc)
{
    int failures = 0;
    struct tunnel_live_conn c;
    tunnel_live_init(&c);
    uint64_t idle_id = 0;
    uint16_t idle_port = 0;
    struct node_db *saved = dbsvc->node_db;
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: missing pairing database ends an admitted acceptor "
         "by name without closing local listeners") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "missing-db-live", &c));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&c));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_roundtrip(wire, c.client, c.served));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)2);
        ASSERT_EQ(mesh_tunnel_listen(peer_b, c.port, 0, &idle_id, &idle_port),
                  MESH_TUNNEL_OK);
        dbsvc->node_db = NULL;
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT + 1000);
        dbsvc->node_db = saved;
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)1);
        char tail[2];
        ASSERT(platform_socket_wait_readable(c.served,
                                             TUNNEL_TEST_IO_WAIT_MS) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(c.served, tail, 1), 0);
        uint8_t answer[TUNNEL_TEST_WIRE_MAX];
        size_t answer_len = 0;
        ASSERT(tunnel_take_close(wire, "tunnel_peer_unpaired", answer,
                                 sizeof(answer), &answer_len));
        struct mesh_tunnel_row rows[MESH_TUNNEL_LISTENERS_MAX];
        size_t total = 0;
        ASSERT_EQ(mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total),
                  (size_t)2);
        ASSERT_EQ(total, (size_t)2);
        ASSERT(mesh_stream_frame(wire->mp, wire->a, answer, answer_len, NULL));
        tunnel_beat(wire, 4);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)0);
        PASS();
    }
_test_next:
    dbsvc->node_db = saved;
    tunnel_live_drop(&c);
    (void)mesh_tunnel_close(c.id);
    (void)mesh_tunnel_close(idle_id);
    (void)mesh_tunnel_deny(paired, c.port);
    tunnel_beat(wire, 4);
    return failures;
}


static bool tunnel_revoke_credit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_revoke_probe *probe = ctx;
    const struct mesh_tunnel_session *s = st->service_state;
    if (!st->local_initiator && s && s->target_port == probe->port)
        return tunnel_read_credit(st, &probe->credit);
    return true;
}

static bool tunnel_revoke_send(struct mesh_stream *st, void *ctx)
{
    struct tunnel_revoke_probe *probe = ctx;
    if (st->local_initiator || st->id != probe->credit.id)
        return true;
    const uint8_t byte = 'x';
    probe->attempted = true;
    probe->sent = mesh_stream_send(st, &byte, 1);
    return false;
}

static bool tunnel_revoke_close(struct tunnel_test_wire *wire, uint64_t id)
{
    uint8_t frame[128], kind = 0;
    uint64_t closed_id = 0;
    bool more = false;
    size_t len = tunnel_take(wire->b, wire->b_queue, wire->f->term_peer.ini,
                             frame, sizeof(frame), &more);
    return more && len == TUNNEL_TEST_CLOSE_PAYLOAD &&
           mesh_stream_test_read_header(frame, len, &kind, &closed_id) &&
           kind == MESH_STREAM_KIND_CLOSE && closed_id == id &&
           frame[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u] ==
               MESH_STREAM_REFUSED_PEER_UNPAIRED &&
           wire->b_queue->next == NULL &&
           mesh_stream_frame(wire->mp, wire->a, frame, len, NULL);
}

static bool tunnel_revoke_sample(struct tunnel_test_wire *wire,
                                 platform_socket_t sender, platform_socket_t reader,
                                 uint32_t bytes, int64_t rtt_us)
{
    /* Single-byte deliveries delimit the sample even if TCP splits a bulk write. */
    if (!tunnel_bulk_loopback(wire, sender, reader, 1u) ||
        !tunnel_bulk_loopback(wire, sender, reader, bytes - 1u))
        return false;
    atomic_fetch_add(&g_tunnel_relay_credit_us, rtt_us);
    return tunnel_bulk_loopback(wire, sender, reader, 1u);
}

int tunnel_revoke_live_case(struct tunnel_test_wire *wire,
                                   const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn inbound, outbound;
    tunnel_live_init(&inbound);
    tunnel_live_init(&outbound);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    const uint32_t extended = 2u * 1024u * 1024u;
    const int64_t rtt_us = 20000;
    TEST("mesh tunnel: revoked pairing closes extended streams on DATA in either direction") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "revoke inbound", &inbound));
        ASSERT(tunnel_live_open(paired, peer_b, "revoke outbound", &outbound));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&inbound));
        ASSERT(tunnel_live_accept(&outbound));
        tunnel_beat(wire, 2);
        atomic_store(&g_tunnel_relay_credit_us, INT64_C(1000000));
        platform_clock_set_source(&g_tunnel_relay_credit_clock);
        wire->a->ping_usec_start = wire->b->ping_usec_start = INT64_C(1000000) - rtt_us;
        wire->a->ping_usec_time = wire->b->ping_usec_time = rtt_us;
        ASSERT(tunnel_revoke_sample(wire, inbound.client, inbound.served, extended / 2u, rtt_us));
        ASSERT(tunnel_revoke_sample(wire, outbound.served, outbound.client, extended / 2u, rtt_us));
        struct tunnel_revoke_probe rx = {.port = inbound.port, .credit.backed = true};
        struct tunnel_revoke_probe tx = {.port = outbound.port, .credit.backed = true};
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_revoke_credit, &rx);
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_revoke_credit, &tx);
        ASSERT_EQ(rx.credit.negotiated, (size_t)1);
        ASSERT_EQ(tx.credit.negotiated, (size_t)1);
        ASSERT(rx.credit.backed);
        ASSERT_EQ(rx.credit.recv_credit, rx.credit.capacity);
        ASSERT_EQ(rx.credit.recv_credit, extended);
        ASSERT_EQ(tx.credit.send_credit, extended);
        ASSERT(tunnel_budget_matches(2u * extended + 2u * TUNNEL_TEST_SEEDED_WINDOW, 4));
        ASSERT(wire->a_queue->next == NULL);
        ASSERT(wire->b_queue->next == NULL);

        ASSERT(db_mesh_pairing_revoke(&wire->f->ndb, paired, 2400));
        /* Drive DATA directly so neither a tick nor a WINDOW can detect
         * revocation before either operation. */
        uint8_t frame[32], byte = 'x';
        size_t len = mesh_stream_test_data_frame(rx.credit.id, &byte, 1,
                                                 frame, sizeof(frame));
        ASSERT(len != 0);
        ASSERT(mesh_stream_frame(wire->mp, wire->b, frame, len, NULL));
        ASSERT(tunnel_revoke_close(wire, rx.credit.id));
        ASSERT(platform_socket_wait_readable(inbound.served, TUNNEL_TEST_IO_WAIT_MS) > 0);
        ASSERT_EQ(platform_socket_receive_nonblocking(inbound.served, &byte, 1), 0);

        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_revoke_send, &tx);
        ASSERT(tx.attempted);
        ASSERT(!tx.sent);
        ASSERT(tunnel_revoke_close(wire, tx.credit.id));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)0);
        ASSERT(tunnel_budget_matches(0, 0));
        PASS();
    }
_test_next:
    platform_clock_clear_source();
    wire->a->ping_usec_start = wire->b->ping_usec_start = 0;
    wire->a->ping_usec_time = wire->b->ping_usec_time = 0;
    tunnel_live_drop(&inbound);
    tunnel_live_drop(&outbound);
    (void)mesh_tunnel_close(inbound.id);
    (void)mesh_tunnel_close(outbound.id);
    (void)mesh_tunnel_deny(paired, inbound.port);
    (void)mesh_tunnel_deny(paired, outbound.port);
    tunnel_beat(wire, 2);
    return failures;
}

int tunnel_peer_frame_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    uint16_t port = 0;
    const uint64_t stream_id = 2;
    const char *peer = wire->f->term_peer.pairing.pairing_id;
    platform_socket_t target = PLATFORM_SOCKET_INVALID;
    platform_socket_t served = PLATFORM_SOCKET_INVALID;
    TEST("mesh tunnel: peer identity binds DATA and malformed DATA closes "
         "the stream by name") {
        mesh_stream_test_reset();
        target = tunnel_listen_local(&port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_allow(peer, port, "frame binding"), MESH_TUNNEL_OK);
        uint8_t header[MESH_TUNNEL_OPEN_BYTES];
        uint8_t frame[64], delivered[64];
        size_t len = mesh_stream_test_open_frame(
            stream_id, MESH_TUNNEL_CHUNK, MESH_TUNNEL_SERVICE_NAME, header,
            tunnel_open_payload(port, header), frame, sizeof(frame));
        ASSERT(len != 0);
        ASSERT(mesh_stream_frame(wire->mp, wire->b, frame, len, NULL));
        served = tunnel_accept_local(target);
        ASSERT(served != PLATFORM_SOCKET_INVALID);
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);

        ASSERT(tunnel_feature_frame(wire, wire->b, stream_id,
                                    MESH_STREAM_KIND_FEATURE_ACK,
                                    MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M, false));
        ASSERT_EQ(tunnel_credit_view().negotiated, (size_t)0);
        ASSERT_EQ(tunnel_credit_view().recv_credit, MESH_TUNNEL_CHUNK);
        ASSERT(wire->b_queue->next == NULL);
        uint8_t byte = 'p';
        len = mesh_stream_test_data_frame(stream_id, &byte, 1, frame, sizeof(frame));
        ASSERT(len != 0);
        ASSERT(mesh_term_frame_roundtrip(wire->f->status_peer.ini,
                                         wire->f->res_status, frame, len,
                                         delivered, sizeof(delivered)));
        struct noise_transport *bound = wire->b->transport;
        wire->b->transport = wire->f->res_status;
        bool consumed = mesh_stream_frame(wire->mp, wire->b, delivered, len, NULL);
        wire->b->transport = bound;
        ASSERT(consumed);
        ASSERT_EQ(platform_socket_wait_readable(served, 0), 0);

        ASSERT(mesh_stream_frame(wire->mp, wire->b, frame, len, NULL));
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        char got = 0;
        ASSERT(tunnel_read_exact(served, &got, 1));
        ASSERT_EQ(got, 'p');
        tunnel_beat(wire, 1); /* Consume the WINDOW for that byte. */

        len = mesh_stream_test_data_frame(stream_id, NULL, 0, frame, sizeof(frame));
        ASSERT(len != 0);
        ASSERT(mesh_stream_frame(wire->mp, wire->b, frame, len, NULL));
        uint8_t answer[128];
        size_t answer_len = 0;
        ASSERT(tunnel_take_close(wire, "tunnel_malformed", answer,
                                 sizeof(answer), &answer_len));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)0);
        PASS();
    }
_test_next:
    tunnel_drop(&served);
    tunnel_drop(&target);
    mesh_stream_test_reset();
    (void)mesh_tunnel_deny(peer, port);
    return failures;
}

int tunnel_changed_pairing_key_case(struct tunnel_test_wire *wire,
                                           const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn c;
    tunnel_live_init(&c);
    const char *peer = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: a changed pairing key closes an established acceptor "
         "with tunnel_peer_identity_mismatch") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(peer, peer_b, "changed-pairing-key", &c));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&c));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_roundtrip(wire, c.client, c.served));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)2);

        mesh_tunnel_test_tick_with_changed_pairing_key(TUNNEL_TEST_PAIRED_AT +
                                                        1000);
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)1);
        uint8_t answer[TUNNEL_TEST_WIRE_MAX];
        size_t answer_len = 0;
        ASSERT(tunnel_take_close(wire, "tunnel_peer_identity_mismatch", answer,
                                 sizeof(answer), &answer_len));
        ASSERT(mesh_stream_frame(wire->mp, wire->a, answer, answer_len, NULL));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME),
                  (size_t)0);
        PASS();
    }
_test_next:
    tunnel_live_drop(&c);
    (void)mesh_tunnel_close(c.id);
    (void)mesh_tunnel_deny(peer, c.port);
    tunnel_beat(wire, 4);
    return failures;
}

int tunnel_record_boundary_case(struct mesh_term_fixture *f)
{
    int failures = 0;
    uint8_t *sealed = NULL, *wire = NULL, *plain = NULL;
    struct noise_transport *send = f->status_peer.ini;
    struct noise_transport *receive = f->res_status;
    TEST("mesh tunnel: Noise hands DATA to the next epoch and rejects a "
         "duplicate record") {
        uint8_t frame[64], delivered[64];
        uint8_t byte = 'r';
        size_t len = mesh_stream_test_data_frame(2, &byte, 1, frame,
                                                 sizeof(frame));
        ASSERT(len != 0);
        /* This independent, single-threaded fixture has no queued records. */
        send->rec.send_n = SESSION_REKEY_FRAME_LIMIT - 1;
        receive->rec.recv_n = SESSION_REKEY_FRAME_LIMIT - 1;
        uint32_t epoch = send->rec.send_epoch;
        ASSERT(mesh_term_frame_roundtrip(send, receive, frame, len, delivered,
                                         sizeof(delivered)));
        ASSERT_EQ(receive->rec.recv_epoch, epoch);
        ASSERT_EQ(receive->rec.recv_n, SESSION_REKEY_FRAME_LIMIT);

        size_t sealed_len = 0, wire_len = 0, plain_len = 0;
        ASSERT(noise_transport_write(send, frame, len, &sealed, &sealed_len));
        ASSERT(noise_transport_feed(receive, sealed, sealed_len, &wire,
                                    &wire_len, &plain, &plain_len));
        ASSERT_EQ(wire_len, (size_t)0);
        ASSERT_EQ(plain_len, len);
        ASSERT(memcmp(plain, frame, len) == 0);
        ASSERT_EQ(send->rec.send_epoch, epoch + 1);
        ASSERT_EQ(receive->rec.recv_epoch, epoch + 1);
        ASSERT_EQ(receive->rec.recv_n, UINT64_C(1));
        free(wire);
        free(plain);
        wire = NULL;
        plain = NULL;
        ASSERT(!noise_transport_feed(receive, sealed, sealed_len, &wire,
                                     &wire_len, &plain, &plain_len));
        ASSERT_EQ(plain_len, (size_t)0);
        ASSERT_EQ(receive->state, NOISE_FAILED);
        ASSERT_EQ(receive->rec.recv_n, UINT64_C(1));
        PASS();
    }
_test_next:
    free(sealed);
    free(wire);
    free(plain);
    return failures;
}

int tunnel_revoked_entrance_case(struct tunnel_test_wire *wire,
                                        const char *peer_b)
{
    int failures = 0;
    uint64_t id = 0;
    uint16_t entrance = 0;
    platform_socket_t client = PLATFORM_SOCKET_INVALID;
    struct mesh_tunnel_row row;
    TEST("mesh tunnel: a listener refuses new connections after its pairing "
         "is revoked") {
        ASSERT_EQ(mesh_tunnel_listen(peer_b, 22, 0, &id, &entrance),
                  MESH_TUNNEL_OK);
        ASSERT(db_mesh_pairing_revoke(&wire->f->ndb, peer_b, 2400));
        client = tunnel_dial_local(entrance);
        ASSERT(client != PLATFORM_SOCKET_INVALID);
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        ASSERT(tunnel_row_of(id, &row));
        ASSERT_EQ(row.streams_total, UINT64_C(0));
        ASSERT_EQ(row.streams_failed_total, UINT64_C(1));
        ASSERT(strcmp(row.last_stream_end_reason, "tunnel_peer_unpaired") == 0);
        ASSERT(wire->a_queue->next == NULL);
        PASS();
    }
_test_next:
    tunnel_drop(&client);
    (void)mesh_tunnel_close(id);
    return failures;
}

int tunnel_open_ephemeral_rpc_case(const char *peer_b)
{
    int failures = 0;
    TEST("mesh tunnel rpc: local_port=0 allocates an ephemeral port; remote_port=0 refuses") {
        struct rpc_table *tbl = zcl_calloc(1, sizeof(*tbl), "tun_rpc_zero");
        ASSERT(tbl != NULL);
        rpc_table_init(tbl);
        mesh_tunnel_register_rpc(tbl);
        const struct rpc_command *open_cmd =
            rpc_table_find(tbl, "mesh_tunnel_open");
        const struct rpc_command *close_cmd =
            rpc_table_find(tbl, "mesh_tunnel_close");
        ASSERT(open_cmd != NULL && close_cmd != NULL);

        struct json_value params = {0}, obj = {0}, res = {0};
        json_set_array(&params);
        json_set_object(&obj);
        json_push_kv_str(&obj, "peer", peer_b);
        json_push_kv_int(&obj, "remote_port", 2222);
        json_push_kv_int(&obj, "local_port", 0);
        json_push_back(&params, &obj);
        ASSERT(open_cmd->actor(&params, false, &res));
        const struct json_value *ok_v = json_get(&res, "ok");
        const struct json_value *lp_v = json_get(&res, "local_port");
        const struct json_value *tid_v = json_get(&res, "tunnel_id");
        ASSERT(ok_v && ok_v->type == JSON_BOOL && json_get_bool(ok_v));
        ASSERT(lp_v && lp_v->type == JSON_INT && json_get_int(lp_v) > 0);
        ASSERT(tid_v && tid_v->type == JSON_INT && json_get_int(tid_v) > 0);
        int64_t tid = json_get_int(tid_v);
        json_free(&params);
        json_free(&obj);
        json_free(&res);

        json_set_array(&params);
        json_set_object(&obj);
        json_push_kv_int(&obj, "tunnel_id", tid);
        json_push_back(&params, &obj);
        ASSERT(close_cmd->actor(&params, false, &res));
        json_free(&params);
        json_free(&obj);
        json_free(&res);

        json_set_array(&params);
        json_set_object(&obj);
        json_push_kv_str(&obj, "peer", peer_b);
        json_push_kv_int(&obj, "remote_port", 0);
        json_push_kv_int(&obj, "local_port", 0);
        json_push_back(&params, &obj);
        ASSERT(open_cmd->actor(&params, false, &res));
        const struct json_value *rok = json_get(&res, "ok");
        const struct json_value *rref = json_get(&res, "refusal");
        ASSERT(rok && rok->type == JSON_BOOL && !json_get_bool(rok));
        ASSERT(rref && rref->type == JSON_STR &&
               strcmp(json_get_str(rref), "tunnel_malformed") == 0);
        json_free(&params);
        json_free(&obj);
        json_free(&res);
        free(tbl);
        PASS();
    } _test_next:;
    return failures;
}
