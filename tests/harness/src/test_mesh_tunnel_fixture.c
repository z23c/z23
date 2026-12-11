/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "test/mesh_tunnel_fixture.h"

struct send_segment *tunnel_sentinel(struct p2p_node *node)
{
    struct send_segment *sentinel =
        zcl_calloc(1, sizeof(*sentinel), "tunnel_test_sentinel");
    node->send_head = sentinel;
    node->send_tail = sentinel;
    node->send_offset = 0;
    return sentinel;
}

thread_local platform_socket_t tunnel_noise_tcp[2] = {
    PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID,
};


static bool tunnel_noise_tcp_transfer(const struct p2p_node *from,
                                      const struct send_segment *seg,
                                      uint8_t *received, size_t cap)
{
    unsigned side = from->inbound ? 1u : 0u;
    return seg->size <= cap &&
           platform_socket_send(tunnel_noise_tcp[side], seg->data, seg->size) ==
               (int)seg->size &&
           tunnel_read_exact(tunnel_noise_tcp[1u - side], (char *)received, seg->size);
}

size_t tunnel_take(struct p2p_node *from, struct send_segment *sentinel,
                          struct noise_transport *to_transport, uint8_t *out,
                          size_t out_cap, bool *more)
{
    *more = false;
    struct send_segment *seg = sentinel->next;
    if (!seg)
        return 0;
    *more = true;
    sentinel->next = seg->next;
    if (from->send_tail == seg)
        from->send_tail = sentinel;
    if (from->send_size >= seg->size)
        from->send_size -= seg->size;
    else
        from->send_size = 0;
    from->send_offset = 0;

    uint8_t *wire = NULL, *plain = NULL;
    size_t wire_len = 0, plain_len = 0, moved = 0;
    uint8_t received[TUNNEL_TEST_WIRE_MAX];
    const uint8_t *ciphertext = seg->data;
    if (tunnel_noise_tcp[0] != PLATFORM_SOCKET_INVALID) {
        if (!tunnel_noise_tcp_transfer(from, seg, received, sizeof(received))) {
            send_segment_free(seg);
            return 0;
        }
        ciphertext = received;
    }
    if (noise_transport_feed(to_transport, ciphertext, seg->size, &wire,
                             &wire_len, &plain, &plain_len) &&
        wire_len == 0 && plain_len > MSG_HEADER_SIZE &&
        memcmp(plain + MESSAGE_START_SIZE, "zpkgswm", 7) == 0) {
        size_t payload_len = plain_len - MSG_HEADER_SIZE;
        if (payload_len <= out_cap) {
            memcpy(out, plain + MSG_HEADER_SIZE, payload_len);
            moved = payload_len;
        }
    }
    free(wire);
    free(plain);
    send_segment_free(seg);
    return moved;
}

size_t tunnel_pump_mode(struct p2p_node *from, struct send_segment *sentinel,
                               struct noise_transport *to_transport,
                               struct msg_processor *mp, struct p2p_node *to,
                               bool legacy_receiver)
{
    size_t frames = 0;
    for (;;) {
        uint8_t frame[TUNNEL_TEST_WIRE_MAX];
        bool more = false;
        size_t n = tunnel_take(from, sentinel, to_transport, frame,
                               sizeof(frame), &more);
        if (!more)
            break;
        if (n > MESH_STREAM_FRAME_PREFIX_LEN && legacy_receiver &&
            frame[MESH_STREAM_FRAME_PREFIX_LEN] == MESH_STREAM_KIND_FEATURE_OFFER)
            continue;
        if (n && mesh_stream_frame(mp, to, frame, n, NULL))
            frames++;
    }
    return frames;
}

size_t tunnel_pump(struct p2p_node *from, struct send_segment *sentinel,
                          struct noise_transport *to_transport,
                          struct msg_processor *mp, struct p2p_node *to)
{
    return tunnel_pump_mode(from, sentinel, to_transport, mp, to, false);
}

/* ── Real loopback sockets ───────────────────────────────────────────── */

platform_socket_t tunnel_listen_local(uint16_t *port, int rcvbuf)
{
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (sock == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    if (rcvbuf)
        (void)platform_socket_set_receive_buffer(sock, rcvbuf);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (platform_socket_bind(sock, (struct sockaddr *)&addr, sizeof(addr)) !=
            0 ||
        platform_socket_listen(sock, 4) != 0) {
        (void)platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    struct sockaddr_in got;
    size_t got_len = sizeof(got);
    memset(&got, 0, sizeof(got));
    if (platform_socket_local_address(sock, (struct sockaddr *)&got,
                                      &got_len) != 0) {
        (void)platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    *port = ntohs(got.sin_port);
    return sock;
}

platform_socket_t tunnel_dial_local(uint16_t port)
{
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (sock == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (platform_socket_connect(sock, (struct sockaddr *)&addr,
                                sizeof(addr)) != 0) {
        (void)platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    (void)platform_socket_set_nonblocking(sock, true);
    return sock;
}

platform_socket_t tunnel_accept_local(platform_socket_t listener)
{
    if (platform_socket_wait_readable(listener, TUNNEL_TEST_IO_WAIT_MS) <= 0)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in from;
    size_t from_len = sizeof(from);
    memset(&from, 0, sizeof(from));
    platform_socket_t got =
        platform_socket_accept(listener, (struct sockaddr *)&from, &from_len);
    if (got != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_set_nonblocking(got, true);
    return got;
}

void tunnel_drop(platform_socket_t *sock)
{
    if (*sock == PLATFORM_SOCKET_INVALID)
        return;
    (void)platform_socket_close(*sock);
    *sock = PLATFORM_SOCKET_INVALID;
}

/* Read exactly `want` bytes, waiting between attempts. False when the
 * bytes never arrive, which is the failure this test is looking for. */
bool tunnel_read_exact(platform_socket_t sock, char *out, size_t want)
{
    size_t got = 0;
    while (got < want) {
        if (platform_socket_wait_readable(sock, TUNNEL_TEST_IO_WAIT_MS) <= 0)
            return false;
        int n = platform_socket_receive_nonblocking(sock, out + got,
                                                    want - got);
        if (n <= 0)
            return false;
        got += (size_t)n;
    }
    return true;
}

/* Everything the socket has right now, thrown away; returns the count. */
size_t tunnel_drain(platform_socket_t sock)
{
    size_t total = 0;
    for (;;) {
        char buf[8192];
        if (platform_socket_wait_readable(sock, 50) <= 0)
            return total;
        int n = platform_socket_receive_nonblocking(sock, buf, sizeof(buf));
        if (n <= 0)
            return total;
        total += (size_t)n;
    }
}

/* ── The fixture's two sides, and the beats that move them ───────────── */



bool tunnel_read_credit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_credit_view *v = ctx;
    const struct mesh_tunnel_session *s = st->service_state;
    if (st->ended || !s)
        return true;
    v->streams++;
    v->id = st->id;
    v->negotiated += st->negotiated_features == MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M;
    v->capacity = s->receive_capacity;
    v->total_capacity += s->receive_capacity;
    v->target = s->target_bytes;
    if (v->max_capacity < s->receive_capacity)
        v->max_capacity = s->receive_capacity;
    v->recv_credit = st->recv_credit;
    v->send_credit = st->send_credit;
    v->backed = v->backed &&
        s->receive_lease.reserved_bytes >= s->receive_capacity &&
        s->receive_capacity >= st->recv_credit + s->pending_len;
    return true;
}

struct tunnel_credit_view tunnel_credit_view(void)
{
    struct tunnel_credit_view view = {.backed = true};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_read_credit, &view);
    return view;
}

bool tunnel_budget_matches(size_t bytes, size_t leases)
{
    struct mesh_buffer_budget_stats stats;
    return mesh_tunnel_test_budget_stats(&stats) &&
           stats.bulk_reserved_bytes == bytes &&
           stats.interactive_reserved_bytes == 0 &&
           stats.active_leases == leases;
}

bool tunnel_feature_frame(struct tunnel_test_wire *w,
                                 struct p2p_node *receiver, uint64_t id,
                                 uint8_t kind, uint32_t value, bool short_body)
{
    uint8_t frame[32];
    size_t len = mesh_stream_test_window_frame(id, value, frame, sizeof(frame));
    if (!len)
        return false;
    frame[MESH_STREAM_FRAME_PREFIX_LEN] = kind;
    return mesh_stream_frame(w->mp, receiver, frame, len - short_body, NULL);
}

/* One production beat on both sides plus one frame exchange each way: the
 * listener accepts, each live stream copies, and the frames land. */
void tunnel_beat(struct tunnel_test_wire *w, int rounds)
{
    for (int i = 0; i < rounds; i++) {
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT + i);
        (void)tunnel_pump(w->a, w->a_queue, w->f->res_term, w->mp, w->b);
        (void)tunnel_pump(w->b, w->b_queue, w->f->term_peer.ini, w->mp, w->a);
    }
}

bool tunnel_bulk_loopback(struct tunnel_test_wire *wire,
                                 platform_socket_t sender, platform_socket_t reader,
                                 size_t bytes)
{
    const char payload[4096] = {"paired bulk loopback"};
    char received[sizeof(payload)];
    for (size_t offset = 0; offset < bytes; offset += sizeof(payload)) {
        size_t chunk = bytes - offset < sizeof(payload) ? bytes - offset : sizeof(payload);
        size_t sent = 0, got = 0;
        for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS && got < chunk; i++) {
            if (sent < chunk) {
                int n = platform_socket_send_nonblocking(
                    sender, payload + sent, chunk - sent);
                if (n > 0)
                    sent += (size_t)n;
                else if (n == 0 || !mesh_tcp_socket_retry_later())
                    return false;
            }
            tunnel_beat(wire, 1);
            if (platform_socket_wait_readable(reader, 10) > 0) {
                int n = platform_socket_receive_nonblocking(
                    reader, received + got, chunk - got);
                if (n > 0)
                    got += (size_t)n;
                else if (n == 0 || !mesh_tcp_socket_retry_later())
                    return false;
            }
        }
        if (got != chunk || memcmp(received, payload, chunk) != 0)
            return false;
    }
    tunnel_beat(wire, 1);
    return true;
}

/* The pairing row that lets side A name side B — the fixture files rows
 * for its peers, and the responder identity needs one too. */
bool tunnel_pair_responder(struct mesh_term_fixture *f, char out[65])
{
    struct db_mesh_pairing row;
    memset(&row, 0, sizeof(row));
    memcpy(row.network_genesis, f->genesis, 32);
    memcpy(row.peer_master_pubkey, f->resp_master_pub, 32);
    memcpy(row.peer_noise_pubkey, f->resp_noise_pub, 32);
    row.capability_mask = MESH_PAIRING_CAP_STATUS_READ;
    row.delegation_sequence = 1;
    row.paired_at = TUNNEL_TEST_PAIRED_AT;
    row.expires_at = TUNNEL_TEST_EXPIRES;
    if (!mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                row.peer_noise_pubkey, row.pairing_id) ||
        !db_mesh_pairing_insert(&f->ndb, &row))
        return false;
    snprintf(out, 65, "%s", row.pairing_id);
    return true;
}

/* The OPEN payload a legitimate initiator composes: "ZTUN", version,
 * reserved, port. Built by hand so the refusal cases drive the production
 * decoder with bytes this test chose. */
size_t tunnel_open_payload(uint16_t port, uint8_t out[8])
{
    memcpy(out, "ZTUN", 4);
    out[4] = 1;
    out[5] = 0;
    out[6] = (uint8_t)(port >> 8);
    out[7] = (uint8_t)(port & 0xffu);
    return 8u;
}

bool tunnel_file_equals(const char *path, const char *expected,
                               size_t expected_len)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    char actual[1024];
    size_t got = fread(actual, 1, sizeof(actual), file);
    bool read_ok = !ferror(file);
    bool close_ok = fclose(file) == 0;
    bool ok = read_ok && close_ok && got == expected_len &&
              memcmp(actual, expected, expected_len) == 0;
    return ok;
}

bool tunnel_inject_open(struct tunnel_test_wire *wire, uint16_t port,
                               uint64_t stream_id, uint32_t window)
{
    uint8_t payload[8], frame[128];
    size_t payload_len = tunnel_open_payload(port, payload);
    size_t frame_len = mesh_stream_test_open_frame(
        stream_id, window, MESH_TUNNEL_SERVICE_NAME, payload,
        payload_len, frame, sizeof(frame));
    return frame_len && mesh_stream_frame(wire->mp, wire->b, frame, frame_len, NULL);
}

bool tunnel_failed_open_refused(struct tunnel_test_wire *wire,
                                       uint16_t port, uint64_t stream_id, uint32_t window,
                                       platform_socket_t target,
                                       enum mesh_stream_refusal reason,
                                       const char *token)
{
    if (!tunnel_inject_open(wire, port, stream_id, window))
        return false;
    uint8_t answer[TUNNEL_TEST_WIRE_MAX];
    bool more = false;
    size_t answer_len = tunnel_take(wire->b, wire->b_queue,
                                    wire->f->term_peer.ini, answer,
                                    sizeof(answer), &more);
    uint8_t kind = 0;
    if (!more || answer_len < TUNNEL_TEST_CLOSE_PAYLOAD + strlen(token) ||
        !mesh_stream_test_read_header(answer, answer_len, &kind, NULL))
        return false;
    return kind == MESH_STREAM_KIND_CLOSE &&
           answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u] ==
               reason &&
           memcmp(answer + TUNNEL_TEST_CLOSE_PAYLOAD, token,
                  strlen(token)) == 0 &&
           mesh_stream_test_live_count(MESH_TUNNEL_SERVICE_NAME) == 0 &&
           platform_socket_wait_readable(target, 0) <= 0;
}

void tunnel_test_node_drop(struct p2p_node *node,
                                  struct send_segment *queue)
{
    if (!node)
        return;
    while (queue && queue->next) {
        struct send_segment *seg = queue->next;
        queue->next = seg->next;
        send_segment_free(seg);
    }
    node->send_head = NULL;
    node->send_tail = NULL;
    node->transport = NULL; /* owned by the fixture */
    p2p_node_free(node);
}

/* One byte each way through the tunnel: the proof a connection still
 * carries traffic. Beats run until the byte lands or the rounds run out. */
bool tunnel_roundtrip(struct tunnel_test_wire *wire,
                             platform_socket_t client,
                             platform_socket_t served)
{
    char got[2] = {0};
    if (platform_socket_send_nonblocking(client, "x", 1) != 1)
        return false;
    for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS; i++) {
        tunnel_beat(wire, 1);
        if (platform_socket_wait_readable(served, 0) > 0)
            break;
    }
    if (!tunnel_read_exact(served, got, 1) || got[0] != 'x')
        return false;
    if (platform_socket_send_nonblocking(served, "y", 1) != 1)
        return false;
    for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS; i++) {
        tunnel_beat(wire, 1);
        if (platform_socket_wait_readable(client, 0) > 0)
            break;
    }
    return tunnel_read_exact(client, got, 1) && got[0] == 'y';
}

/* Take the acceptor's next frame and report whether it is a CLOSE from
 * the service carrying exactly `token`. The frame stays in `answer` so the
 * caller can deliver it onward. */
bool tunnel_take_close(struct tunnel_test_wire *wire,
                              const char *token, uint8_t *answer,
                              size_t answer_cap, size_t *answer_len)
{
    bool more = false;
    *answer_len = tunnel_take(wire->b, wire->b_queue,
                              wire->f->term_peer.ini, answer, answer_cap,
                              &more);
    uint8_t kind = 0;
    size_t want = strlen(token);
    return more && *answer_len >= TUNNEL_TEST_CLOSE_PAYLOAD + want &&
           mesh_stream_test_read_header(answer, *answer_len, &kind, NULL) &&
           kind == MESH_STREAM_KIND_CLOSE &&
           answer[MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u] ==
               MESH_STREAM_CLOSED_BY_SERVICE &&
           memcmp(answer + TUNNEL_TEST_CLOSE_PAYLOAD, token, want) == 0;
}

/* One tunnelled connection's four ends: the target stand-in, the entrance's
 * client, the target's accepted socket, and the entrance itself. */

void tunnel_live_init(struct tunnel_live_conn *c)
{
    memset(c, 0, sizeof(*c));
    c->target = PLATFORM_SOCKET_INVALID;
    c->client = PLATFORM_SOCKET_INVALID;
    c->served = PLATFORM_SOCKET_INVALID;
}

void tunnel_live_drop(struct tunnel_live_conn *c)
{
    tunnel_drop(&c->client);
    tunnel_drop(&c->served);
    tunnel_drop(&c->target);
}

/* Allow one fresh loopback target for this peer, open an entrance onto it
 * and dial the entrance. The accept half waits for the beats in between. */
bool tunnel_live_open(const char *paired, const char *peer_b,
                             const char *why, struct tunnel_live_conn *c)
{
    c->target = tunnel_listen_local(&c->port, 0);
    if (c->target == PLATFORM_SOCKET_INVALID ||
        mesh_tunnel_allow(paired, c->port, why) != MESH_TUNNEL_OK ||
        mesh_tunnel_listen(peer_b, c->port, 0, &c->id, &c->entrance) !=
            MESH_TUNNEL_OK)
        return false;
    c->client = tunnel_dial_local(c->entrance);
    return c->client != PLATFORM_SOCKET_INVALID;
}

bool tunnel_live_accept(struct tunnel_live_conn *c)
{
    c->served = tunnel_accept_local(c->target);
    return c->served != PLATFORM_SOCKET_INVALID;
}

/* Deny removes the rows of one peer and port; the streams that row
 * admitted end before it returns, and nothing else does. */
bool tunnel_noise_tcp_open(void)
{
    uint16_t port;
    platform_socket_t listener = tunnel_listen_local(&port, 0);
    if (listener == PLATFORM_SOCKET_INVALID)
        return false;
    tunnel_noise_tcp[0] = tunnel_dial_local(port);
    if (tunnel_noise_tcp[0] != PLATFORM_SOCKET_INVALID)
        tunnel_noise_tcp[1] = tunnel_accept_local(listener);
    tunnel_drop(&listener);
    return tunnel_noise_tcp[1] != PLATFORM_SOCKET_INVALID;
}

_Atomic int64_t g_tunnel_relay_credit_us;

static int64_t tunnel_relay_credit_monotonic(void *ctx)
{
    (void)ctx;
    return atomic_load(&g_tunnel_relay_credit_us);
}

static int64_t tunnel_relay_credit_wall(void *ctx)
{
    (void)ctx;
    const clock_iface_t *clock = clock_default();
    return clock->now_wall_ms(clock->self) / 1000;
}

struct platform_clock_source g_tunnel_relay_credit_clock = {
    .monotonic_us = tunnel_relay_credit_monotonic,
    .wall_unix = tunnel_relay_credit_wall,
};

/* Fill a real send buffer while the other end is deliberately idle.
 * Wait briefly on EAGAIN so loopback ACKs cannot leave room for the test DATA. */
size_t tunnel_fill_socket(platform_socket_t sock)
{
    const char filler[4096] = {0};
    size_t total = 0;
    while (total < TUNNEL_TEST_FLOOD_BYTES) {
        int n = platform_socket_send(sock, filler, sizeof(filler));
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        if (n == 0 || !mesh_tcp_socket_retry_later())
            return 0;
        int writable = platform_socket_wait_writable(sock, 50);
        if (writable <= 0)
            return writable == 0 ? total : 0;
    }
    return 0;
}

bool tunnel_receive_data(struct tunnel_test_wire *wire, uint64_t id,
                                const char *data, size_t data_len)
{
    uint8_t frame[MESH_TUNNEL_CHUNK + 128u];
    size_t len = mesh_stream_test_data_frame(id, (const uint8_t *)data,
                                             data_len, frame, sizeof(frame));
    return len && mesh_stream_frame(wire->mp, wire->a, frame, len, NULL);
}

bool tunnel_receive_close(struct tunnel_test_wire *wire, uint64_t id)
{
    uint8_t frame[128];
    const char *token = mesh_tunnel_refusal_string(MESH_TUNNEL_ENDED_LOCAL_CLOSE);
    size_t len = mesh_stream_test_close_frame(id, MESH_STREAM_CLOSED_BY_SERVICE,
                                              (const uint8_t *)token, strlen(token),
                                              frame, sizeof(frame));
    return len && mesh_stream_frame(wire->mp, wire->a, frame, len, NULL);
}

bool tunnel_receive_final_data(struct tunnel_test_wire *wire, uint64_t id,
                                      const char *data, size_t data_len)
{
    return tunnel_receive_data(wire, id, data, data_len) &&
           tunnel_receive_close(wire, id);
}

bool tunnel_read_filler(platform_socket_t sock, size_t remaining)
{
    while (remaining > 0) {
        char got[4096], zeros[4096] = {0};
        size_t take = remaining < sizeof(got) ? remaining : sizeof(got);
        if (!tunnel_read_exact(sock, got, take) || memcmp(got, zeros, take) != 0)
            return false;
        remaining -= take;
    }
    return true;
}


static bool tunnel_final_connect(struct tunnel_final_conn *c, bool backpressure,
                                 uint16_t *port)
{
    c->listener = tunnel_listen_local(port, backpressure ? 4096 : 0);
    if (c->listener == PLATFORM_SOCKET_INVALID)
        return false;
    c->sender = tunnel_dial_local(*port);
    if (c->sender == PLATFORM_SOCKET_INVALID)
        return false;
    c->reader = tunnel_accept_local(c->listener);
    if (c->reader == PLATFORM_SOCKET_INVALID)
        return false;
    if (backpressure) {
        if (platform_socket_set_send_buffer(c->sender, 4096) != 0 ||
            !platform_socket_set_nonblocking(c->sender, true))
            return false;
        c->filler = tunnel_fill_socket(c->sender);
        if (c->filler == 0)
            return false;
    }
    return true;
}

bool tunnel_final_open(struct tunnel_test_wire *wire,
                              struct tunnel_final_conn *c, bool backpressure,
                              const char *prefix, size_t prefix_len)
{
    uint16_t port = 0;
    if (!tunnel_final_connect(c, backpressure, &port) ||
        mesh_tunnel_attach_socket(wire->f->resp_noise_pub, port, c->sender,
                                   (const uint8_t *)prefix, prefix_len,
                                   &c->id) != MESH_TUNNEL_OK)
        return false;
    c->attached = c->sender;
    c->sender = PLATFORM_SOCKET_INVALID;
    return true;
}

/* Exercise the legacy stream ceiling below route admission. The session
 * selector requires live pairing once the route policy is enabled. */
bool tunnel_final_open_unpaired(struct tunnel_test_wire *wire,
                                       struct tunnel_final_conn *c)
{
    uint16_t port = 0;
    struct noise_transport_snapshot snap;
    if (!tunnel_final_connect(c, false, &port) ||
        !platform_socket_set_nonblocking(c->sender, true) ||
        !p2p_node_noise_snapshot(wire->a, &snap))
        return false;
    struct mesh_tunnel_session *session = mesh_tunnel_session_alloc();
    if (!session)
        return false;
    session->sock = c->sender;
    uint8_t payload[8];
    size_t len = tunnel_open_payload(port, payload);
    if (!mesh_tunnel_reserve_initial(session, snap.remote_static,
                                     MESH_BUFFER_TIER_UNPAIRED, MESH_TUNNEL_WINDOW) ||
        mesh_stream_open_bound(MESH_TUNNEL_SERVICE_NAME, snap.remote_static,
                               &snap, MESH_TUNNEL_WINDOW, payload, len,
                               session, &c->id) != MESH_STREAM_OK) {
        mesh_tunnel_lock();
        mesh_tunnel_session_free(session);
        mesh_tunnel_unlock();
        return false;
    }
    c->attached = c->sender;
    c->sender = PLATFORM_SOCKET_INVALID;
    return true;
}

void tunnel_final_drop(struct tunnel_test_wire *wire,
                              struct tunnel_final_conn *c)
{
    mesh_tunnel_shutdown();
    mesh_tunnel_test_bind(mesh_stream_test_context());
    tunnel_drop(&c->sender);
    tunnel_drop(&c->reader);
    tunnel_drop(&c->listener);

    /* Discard synthetic OPEN/WINDOW records from the sender. This fixture
     * injects the remote frames directly and has no remote stream slot. */
    uint8_t frame[128];
    bool more;
    do {
        (void)tunnel_take(wire->a, wire->a_queue, wire->f->res_term,
                          frame, sizeof(frame), &more);
    } while (more);
}

bool tunnel_take_word(struct tunnel_test_wire *wire, uint8_t kind,
                              uint64_t id, uint32_t *value)
{
    uint8_t frame[128], actual_kind = 0;
    uint64_t actual_id = 0;
    bool more = false;
    size_t len = tunnel_take(wire->a, wire->a_queue, wire->f->res_term,
                             frame, sizeof(frame), &more);
    size_t head = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u;
    if (!more || len < head + 4u ||
        (kind != MESH_STREAM_KIND_OPEN && len != head + 4u) ||
        !mesh_stream_test_read_header(frame, len, &actual_kind, &actual_id) ||
        actual_kind != kind || actual_id != id)
        return false;
    *value = zcl_read_u32_le(frame + head);
    return true;
}
