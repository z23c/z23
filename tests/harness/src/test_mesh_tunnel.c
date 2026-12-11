/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Proves the TCP tunnel service over a two-peer loopback: two real p2p
 * nodes at each end of the shared fixture's in-process Noise pair, the
 * production stream encoder and decoder carrying every frame, and real
 * loopback sockets at both ends. Covers the two admission gates (an unpaired
 * peer never reaches the service; a port no allow row names is refused by
 * that name), bytes both ways, the credit window stopping a sender whose
 * reader stopped, the listing, and close in both directions. Every refusal is
 * checked by the token on the wire.
 */

#include "test/test_core.h"

#include "config/boot_internal.h"
#include "../../../engine/composition/src/boot_mesh_status_internal.h"
#include "../../../engine/composition/src/mesh_relay_internal.h"
#include "../../../engine/composition/src/mesh_tcp_poll.h"
#include "../../../engine/composition/src/mesh_tunnel_internal.h"
#include "config/mesh_stream.h"
#include "config/mesh_tunnel.h"
#include "config/runtime.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_term_fixture.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "chain/chainparams.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "net/protocol.h"
#include "platform/private_directory.h"
#include "platform/socket_compat.h"
#include "services/p2p_node_noise.h"
#include "platform/time_compat.h"
#include "rpc/server.h"
#include "json/json.h"
#include "config/mesh_relay.h"
#include "config/mesh_stream_e2e.h"
#include "platform/rng.h"
#include "../../../engine/composition/src/mesh_tunnel_internal.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

bool mesh_tunnel_test_io_start(void);
void mesh_tunnel_test_listener_event(short events);

#define TUNNEL_TEST_WIRE_MAX 65536u
/* A pairing window that brackets any clock this test could read. */
#define TUNNEL_TEST_PAIRED_AT INT64_C(1)
#define TUNNEL_TEST_EXPIRES INT64_C(4102444800)
/* The offset of a CLOSE frame's service payload: prefix, kind, id, reason,
 * length. The stream layer composes it; this test reads it back. */
#define TUNNEL_TEST_CLOSE_PAYLOAD (MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 3u)
/* Enough ticks for one loopback round trip to settle, and short enough
 * that a wedged copy fails the assertion instead of the group. */
#define TUNNEL_TEST_SETTLE_ROUNDS 40
#define TUNNEL_TEST_IO_WAIT_MS 2000
/* Far more than the beats that follow it may carry, so a sender that
 * ignored its credit would be caught pushing the rest. */
#define TUNNEL_TEST_FLOOD_BYTES (size_t)(512u * 1024u)
#define TUNNEL_TEST_CLIENT_SNDBUF (1024 * 1024)
#define TUNNEL_TEST_CREDIT_ROUNDS 3

/* ── The loopback wire (the stream fixture's, one service further on) ─── */

static struct send_segment *tunnel_sentinel(struct p2p_node *node)
{
    struct send_segment *sentinel =
        zcl_calloc(1, sizeof(*sentinel), "tunnel_test_sentinel");
    node->send_head = sentinel;
    node->send_tail = sentinel;
    node->send_offset = 0;
    return sentinel;
}

static thread_local platform_socket_t tunnel_noise_tcp[2] = {
    PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID,
};

static bool tunnel_read_exact(platform_socket_t sock, char *out, size_t want);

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

static size_t tunnel_take(struct p2p_node *from, struct send_segment *sentinel,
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

static size_t tunnel_pump_mode(struct p2p_node *from, struct send_segment *sentinel,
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

static size_t tunnel_pump(struct p2p_node *from, struct send_segment *sentinel,
                          struct noise_transport *to_transport,
                          struct msg_processor *mp, struct p2p_node *to)
{
    return tunnel_pump_mode(from, sentinel, to_transport, mp, to, false);
}

/* ── Real loopback sockets ───────────────────────────────────────────── */

static platform_socket_t tunnel_listen_local(uint16_t *port, int rcvbuf)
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

static platform_socket_t tunnel_dial_local(uint16_t port)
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

static platform_socket_t tunnel_accept_local(platform_socket_t listener)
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

static void tunnel_drop(platform_socket_t *sock)
{
    if (*sock == PLATFORM_SOCKET_INVALID)
        return;
    (void)platform_socket_close(*sock);
    *sock = PLATFORM_SOCKET_INVALID;
}

/* Read exactly `want` bytes, waiting between attempts. False when the
 * bytes never arrive, which is the failure this test is looking for. */
static bool tunnel_read_exact(platform_socket_t sock, char *out, size_t want)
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
static size_t tunnel_drain(platform_socket_t sock)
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

struct tunnel_test_wire {
    struct msg_processor *mp;
    struct p2p_node *a;
    struct p2p_node *b;
    struct send_segment *a_queue;
    struct send_segment *b_queue;
    struct mesh_term_fixture *f;
};

struct tunnel_credit_view {
    uint64_t id;
    uint32_t capacity;
    uint32_t recv_credit;
    uint32_t send_credit;
    uint32_t max_capacity;
    size_t streams;
    size_t negotiated;
    bool backed;
};

static bool tunnel_read_credit(struct mesh_stream *st, void *ctx)
{
    struct tunnel_credit_view *v = ctx;
    const struct mesh_tunnel_session *s = st->service_state;
    if (st->ended || !s)
        return true;
    v->streams++;
    v->id = st->id;
    v->negotiated += st->negotiated_features == MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M;
    v->capacity = s->receive_capacity;
    if (v->max_capacity < s->receive_capacity)
        v->max_capacity = s->receive_capacity;
    v->recv_credit = st->recv_credit;
    v->send_credit = st->send_credit;
    v->backed = v->backed &&
        s->receive_capacity >= s->receive_lease.reserved_bytes &&
        s->receive_lease.reserved_bytes >= st->recv_credit + s->pending_len;
    return true;
}

static struct tunnel_credit_view tunnel_credit_view(void)
{
    struct tunnel_credit_view view = {.backed = true};
    mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_read_credit, &view);
    return view;
}

static bool tunnel_budget_matches(size_t bytes, size_t leases)
{
    struct mesh_buffer_budget_stats stats;
    return mesh_tunnel_test_budget_stats(&stats) &&
           stats.bulk_reserved_bytes == bytes &&
           stats.interactive_reserved_bytes == 0 &&
           stats.active_leases == leases;
}

static bool tunnel_feature_frame(struct tunnel_test_wire *w,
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
static void tunnel_beat(struct tunnel_test_wire *w, int rounds)
{
    for (int i = 0; i < rounds; i++) {
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT + i);
        (void)tunnel_pump(w->a, w->a_queue, w->f->res_term, w->mp, w->b);
        (void)tunnel_pump(w->b, w->b_queue, w->f->term_peer.ini, w->mp, w->a);
    }
}

static bool tunnel_bulk_loopback(struct tunnel_test_wire *wire,
                                 platform_socket_t sender, platform_socket_t reader,
                                 size_t bytes)
{
    const char payload[4096] = {"paired bulk loopback"};
    char received[sizeof(payload)];
    for (size_t offset = 0; offset < bytes; offset += sizeof(payload)) {
        size_t sent = 0, got = 0;
        for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS && got < sizeof(received); i++) {
            if (sent < sizeof(payload)) {
                int n = platform_socket_send_nonblocking(
                    sender, payload + sent, sizeof(payload) - sent);
                if (n > 0)
                    sent += (size_t)n;
                else if (n == 0 || !mesh_tcp_socket_retry_later())
                    return false;
            }
            tunnel_beat(wire, 1);
            if (platform_socket_wait_readable(reader, 10) > 0) {
                int n = platform_socket_receive_nonblocking(
                    reader, received + got, sizeof(received) - got);
                if (n > 0)
                    got += (size_t)n;
                else if (n == 0 || !mesh_tcp_socket_retry_later())
                    return false;
            }
        }
        if (got != sizeof(received) || memcmp(received, payload, sizeof(received)) != 0)
            return false;
    }
    tunnel_beat(wire, 1);
    return true;
}

/* The pairing row that lets side A name side B — the fixture files rows
 * for its peers, and the responder identity needs one too. */
static bool tunnel_pair_responder(struct mesh_term_fixture *f, char out[65])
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
static size_t tunnel_open_payload(uint16_t port, uint8_t out[8])
{
    memcpy(out, "ZTUN", 4);
    out[4] = 1;
    out[5] = 0;
    out[6] = (uint8_t)(port >> 8);
    out[7] = (uint8_t)(port & 0xffu);
    return 8u;
}

static bool tunnel_file_equals(const char *path, const char *expected,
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

static bool tunnel_failed_open_refused(struct tunnel_test_wire *wire,
                                       uint16_t port, uint64_t stream_id,
                                       platform_socket_t target,
                                       enum mesh_stream_refusal reason,
                                       const char *token)
{
    uint8_t payload[8], frame[TUNNEL_TEST_WIRE_MAX];
    size_t payload_len = tunnel_open_payload(port, payload);
    size_t frame_len = mesh_stream_test_open_frame(
        stream_id, MESH_TUNNEL_CHUNK, MESH_TUNNEL_SERVICE_NAME, payload,
        payload_len, frame, sizeof(frame));
    if (!frame_len || !mesh_stream_frame(wire->mp, wire->b, frame, frame_len,
                                         NULL))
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

struct tunnel_allow_case {
    char path[512];
    char staging[544];
    char bytes[256];
    size_t bytes_len;
    uint16_t committed_port;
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

static int tunnel_allow_transaction_case(struct tunnel_test_wire *wire,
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
        ASSERT(tunnel_failed_open_refused(wire, port, 4, target,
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

static int tunnel_allow_text_cases(void)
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

static void tunnel_test_node_drop(struct p2p_node *node,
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
static bool tunnel_roundtrip(struct tunnel_test_wire *wire,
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
static bool tunnel_take_close(struct tunnel_test_wire *wire,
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
struct tunnel_live_conn {
    platform_socket_t target;
    platform_socket_t client;
    platform_socket_t served;
    uint64_t id;
    uint16_t port;
    uint16_t entrance;
};

static void tunnel_live_init(struct tunnel_live_conn *c)
{
    memset(c, 0, sizeof(*c));
    c->target = PLATFORM_SOCKET_INVALID;
    c->client = PLATFORM_SOCKET_INVALID;
    c->served = PLATFORM_SOCKET_INVALID;
}

static void tunnel_live_drop(struct tunnel_live_conn *c)
{
    tunnel_drop(&c->client);
    tunnel_drop(&c->served);
    tunnel_drop(&c->target);
}

/* Allow one fresh loopback target for this peer, open an entrance onto it
 * and dial the entrance. The accept half waits for the beats in between. */
static bool tunnel_live_open(const char *paired, const char *peer_b,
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

static bool tunnel_live_accept(struct tunnel_live_conn *c)
{
    c->served = tunnel_accept_local(c->target);
    return c->served != PLATFORM_SOCKET_INVALID;
}

/* Deny removes the rows of one peer and port; the streams that row
 * admitted end before it returns, and nothing else does. */
static bool tunnel_owner_row(struct mesh_term_fixture *f, const uint8_t key[32],
                             uint8_t owner, uint64_t mask, struct db_mesh_pairing *row)
{
    uint8_t local[32] = {owner};
    uint8_t secret[32], hash[32];
    int64_t now = (int64_t)platform_time_wall_time_t();
    return mesh_pairing_owner_invite_create(&f->ndb, local, mask, 0, now, secret, hash) &&
           mesh_pairing_owner_invite_accept(&f->ndb, secret, local, key, NULL, now, row);
}

static bool tunnel_noise_tcp_open(void)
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

static int tunnel_owner_capability_case(struct tunnel_test_wire *wire)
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
        ASSERT(tunnel_failed_open_refused(wire, c.port, 20, c.target,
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
        ok = rng_host_fill(credential.secret, sizeof(credential.secret)) &&
             db_mesh_pairing_relay_install(&f->ndb, &row, &credential);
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

struct tunnel_relay_test_rx {
    const uint8_t *expected;
    size_t total;
    bool ack;
    bool fin;
};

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

static int tunnel_relay_readiness_case(void)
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

static int tunnel_relay_idle_shutdown_case(void)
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

struct relay_credit_view {
    uint32_t receive;
    uint32_t features;
    unsigned live;
};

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

static _Atomic int64_t g_tunnel_relay_credit_us;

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

static struct platform_clock_source g_tunnel_relay_credit_clock = {
    .monotonic_us = tunnel_relay_credit_monotonic,
    .wall_unix = tunnel_relay_credit_wall,
};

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

static int tunnel_relay_credit_case(bool negotiate)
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

static int tunnel_deny_live_case(struct tunnel_test_wire *wire,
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
static int tunnel_missing_db_live_case(struct tunnel_test_wire *wire,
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

struct tunnel_revoke_probe {
    uint16_t port;
    struct tunnel_credit_view credit;
    bool attempted;
    bool sent;
};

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

static int tunnel_revoke_live_case(struct tunnel_test_wire *wire,
                                   const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn inbound, outbound;
    tunnel_live_init(&inbound);
    tunnel_live_init(&outbound);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    const uint32_t extended = 2u * 1024u * 1024u;
    TEST("mesh tunnel: revoked pairing closes extended streams on DATA in either direction") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "revoke inbound", &inbound));
        ASSERT(tunnel_live_open(paired, peer_b, "revoke outbound", &outbound));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&inbound));
        ASSERT(tunnel_live_accept(&outbound));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_bulk_loopback(wire, inbound.client, inbound.served, extended / 2u));
        ASSERT(tunnel_bulk_loopback(wire, outbound.served, outbound.client, extended / 2u));
        struct tunnel_revoke_probe rx = {.port = inbound.port, .credit.backed = true};
        struct tunnel_revoke_probe tx = {.port = outbound.port, .credit.backed = true};
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_revoke_credit, &rx);
        mesh_stream_visit(MESH_TUNNEL_SERVICE_NAME, tunnel_revoke_credit, &tx);
        ASSERT_EQ(rx.credit.negotiated, (size_t)1);
        ASSERT_EQ(tx.credit.negotiated, (size_t)1);
        ASSERT(rx.credit.backed);
        ASSERT_EQ(rx.credit.recv_credit, extended);
        ASSERT_EQ(tx.credit.send_credit, extended);
        ASSERT(tunnel_budget_matches(2u * extended + 2u * MESH_TUNNEL_WINDOW, 4));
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
    tunnel_live_drop(&inbound);
    tunnel_live_drop(&outbound);
    (void)mesh_tunnel_close(inbound.id);
    (void)mesh_tunnel_close(outbound.id);
    (void)mesh_tunnel_deny(paired, inbound.port);
    (void)mesh_tunnel_deny(paired, outbound.port);
    tunnel_beat(wire, 2);
    return failures;
}

/* ── The list reports health ─────────────────────────────────────────── */

/* Fixed stamps the health cases pin the tunnel clock to, so every
 * timestamp is asserted exactly. Distinct values, so a swap fails. */
#define TUNNEL_TEST_STAMP_ACTIVITY INT64_C(1000)
#define TUNNEL_TEST_STAMP_END INT64_C(2000)

/* The list row of one entrance, as the operator verb would render it. */
static bool tunnel_row_of(uint64_t id, struct mesh_tunnel_row *out)
{
    struct mesh_tunnel_row rows[MESH_TUNNEL_LISTENERS_MAX];
    size_t total = 0;
    size_t n = mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total);
    for (size_t i = 0; i < n; i++)
        if (rows[i].tunnel_id == id) {
            *out = rows[i];
            return true;
        }
    return false;
}

/* Beat until the socket has bytes to read, or the rounds run out. */
static void tunnel_beat_until_readable(struct tunnel_test_wire *wire,
                                       platform_socket_t sock)
{
    for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS; i++) {
        tunnel_beat(wire, 1);
        if (platform_socket_wait_readable(sock, 0) > 0)
            return;
    }
}

/* Beat until the entrance's newest stream has ended, or the rounds run out.
 * A hang-up reaches the tunnel's socket when the kernel delivers it, which
 * is not inside a fixed number of beats on every host; the outcome waited
 * on is the row naming the end, and between beats the served socket (shut
 * when the far side ends) gets a short readable wait so a slow delivery
 * has real time to land. */
static void tunnel_beat_until_ended(struct tunnel_test_wire *wire,
                                    uint64_t id, platform_socket_t served)
{
    struct mesh_tunnel_row row;
    for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS; i++) {
        tunnel_beat(wire, 1);
        if (tunnel_row_of(id, &row) && row.streams_open == 0 &&
            row.last_stream_end_unix != 0)
            return;
        (void)platform_socket_wait_readable(served, 10);
    }
}

/* Close one finished entrance and take its allow row away. */
static bool tunnel_live_finish(struct tunnel_test_wire *wire,
                               struct tunnel_live_conn *c, const char *paired)
{
    tunnel_live_drop(c);
    bool closed = mesh_tunnel_close(c->id);
    tunnel_beat(wire, 4);
    return mesh_tunnel_deny(paired, c->port) && closed;
}

/* A fresh entrance reads zero and live; bytes toward the peer stamp the
 * activity; a clean end keeps the activity and names itself clean. */
static int tunnel_health_flow_case(struct tunnel_test_wire *wire,
                                   const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn c;
    struct mesh_tunnel_row row;
    tunnel_live_init(&c);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: the list reports a fresh entrance as idle and live, "
         "stamps activity, and names a clean end") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "health-flow", &c));
        /* C-fresh-1 */
        bool c_fresh_1 =
            tunnel_row_of(c.id, &row) && row.last_activity_unix == 0 &&
            row.last_stream_end_reason[0] == '\0' &&
            row.last_stream_end_unix == 0 && row.streams_failed_total == 0;
        ASSERT(c_fresh_1);
        /* C-fresh-2 */
        bool c_fresh_2 = row.peer_session == MESH_TUNNEL_PEER_SESSION_LIVE;
        ASSERT(c_fresh_2);
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&c));
        tunnel_beat(wire, 2);

        /* C-act-out: only the client side wrote. */
        mesh_tunnel_test_set_now(TUNNEL_TEST_STAMP_ACTIVITY);
        ASSERT(platform_socket_send_nonblocking(c.client, "to-peer", 7) == 7);
        tunnel_beat_until_readable(wire, c.served);
        char got[8];
        ASSERT(tunnel_read_exact(c.served, got, 7));
        bool c_act_out = tunnel_row_of(c.id, &row) &&
                         row.last_activity_unix == TUNNEL_TEST_STAMP_ACTIVITY;
        ASSERT(c_act_out);

        /* C-clean: the client hangs up, later. */
        mesh_tunnel_test_set_now(TUNNEL_TEST_STAMP_END);
        tunnel_drop(&c.client);
        tunnel_beat(wire, 4);
        tunnel_beat_until_ended(wire, c.id, c.served);
        bool c_clean =
            tunnel_row_of(c.id, &row) && row.streams_open == 0 &&
            row.streams_failed_total == 0 &&
            strcmp(row.last_stream_end_reason,
                   mesh_tunnel_refusal_string(MESH_TUNNEL_ENDED_LOCAL_CLOSE)) ==
                0 &&
            row.last_stream_end_unix == TUNNEL_TEST_STAMP_END;
        ASSERT(c_clean);
        /* The retired stream's activity outlives it, unchanged by the end. */
        bool c_clean_activity =
            row.last_activity_unix == TUNNEL_TEST_STAMP_ACTIVITY;
        ASSERT(c_clean_activity);
        ASSERT(tunnel_live_finish(wire, &c, paired));
        PASS();
    }
_test_next:
    mesh_tunnel_test_set_now(0);
    tunnel_live_drop(&c);
    (void)mesh_tunnel_close(c.id);
    return failures;
}

/* Bytes arriving from the peer stamp the activity on their own. */
static int tunnel_health_inbound_case(struct tunnel_test_wire *wire,
                                      const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn c;
    struct mesh_tunnel_row row;
    tunnel_live_init(&c);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: bytes from the peer alone stamp the entrance's "
         "activity") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "health-inbound", &c));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&c));
        tunnel_beat(wire, 2);
        mesh_tunnel_test_set_now(TUNNEL_TEST_STAMP_ACTIVITY);
        ASSERT(platform_socket_send_nonblocking(c.served, "to-here", 7) == 7);
        tunnel_beat_until_readable(wire, c.client);
        char got[8];
        ASSERT(tunnel_read_exact(c.client, got, 7));
        /* C-act-in */
        bool c_act_in = tunnel_row_of(c.id, &row) &&
                        row.last_activity_unix == TUNNEL_TEST_STAMP_ACTIVITY;
        ASSERT(c_act_in);
        ASSERT(tunnel_live_finish(wire, &c, paired));
        PASS();
    }
_test_next:
    mesh_tunnel_test_set_now(0);
    (void)mesh_tunnel_close(c.id);
    tunnel_live_drop(&c);
    return failures;
}

/* An entrance whose far side has no allow row: the refusal token names the
 * end and the end counts as failed. */
static int tunnel_health_refused_case(struct tunnel_test_wire *wire,
                                      const char *peer_b)
{
    int failures = 0;
    platform_socket_t target = PLATFORM_SOCKET_INVALID;
    platform_socket_t client = PLATFORM_SOCKET_INVALID;
    uint64_t id = 0;
    bool open = false;
    struct mesh_tunnel_row row;
    TEST("mesh tunnel: a remote refusal is the named last end and counts "
         "as failed") {
        mesh_stream_test_reset();
        uint16_t port = 0, entrance = 0;
        target = tunnel_listen_local(&port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_listen(peer_b, port, 0, &id, &entrance),
                  MESH_TUNNEL_OK);
        open = true;
        client = tunnel_dial_local(entrance);
        ASSERT(client != PLATFORM_SOCKET_INVALID);
        mesh_tunnel_test_set_now(TUNNEL_TEST_STAMP_END);
        tunnel_beat(wire, 6);
        /* C-fail-remote */
        bool c_fail_remote =
            tunnel_row_of(id, &row) && row.streams_failed_total == 1 &&
            strcmp(row.last_stream_end_reason,
                   mesh_tunnel_refusal_string(
                       MESH_TUNNEL_REFUSED_TARGET_NOT_ALLOWED)) == 0 &&
            row.last_stream_end_unix == TUNNEL_TEST_STAMP_END;
        ASSERT(c_fail_remote);
        tunnel_drop(&client);
        tunnel_drop(&target);
        ASSERT(mesh_tunnel_close(id));
        open = false;
        tunnel_beat(wire, 4);
        PASS();
    }
_test_next:
    mesh_tunnel_test_set_now(0);
    tunnel_drop(&client);
    tunnel_drop(&target);
    if (open)
        (void)mesh_tunnel_close(id);
    return failures;
}

/* The peer's session is gone, or this node cannot say: the row says so. */
static int tunnel_health_peer_case(struct tunnel_test_wire *wire,
                                   const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn c;
    struct mesh_tunnel_row row;
    struct net_manager *nm = wire->mp->net_mgr;
    size_t nodes_saved = nm->num_nodes;
    tunnel_live_init(&c);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: a missing session reads absent with the open "
         "refusal named, and missing context reads unknown") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "health-peer", &c));
        mesh_tunnel_test_set_now(TUNNEL_TEST_STAMP_END);
        nm->num_nodes = 0;
        tunnel_beat(wire, 2);
        /* C-fail-open */
        bool c_fail_open =
            tunnel_row_of(c.id, &row) &&
            row.peer_session == MESH_TUNNEL_PEER_SESSION_ABSENT &&
            row.streams_failed_total == 1 &&
            strcmp(row.last_stream_end_reason,
                   mesh_stream_refusal_string(
                       MESH_STREAM_REFUSED_PEER_NOT_CONNECTED)) == 0 &&
            row.last_stream_end_unix == TUNNEL_TEST_STAMP_END;
        ASSERT(c_fail_open);
        nm->num_nodes = nodes_saved;

        /* C-unknown */
        ASSERT_EQ((int)MESH_TUNNEL_PEER_SESSION_UNKNOWN, 0);
        wire->mp->net_mgr = NULL;
        bool c_unknown = tunnel_row_of(c.id, &row) &&
                         row.peer_session == MESH_TUNNEL_PEER_SESSION_UNKNOWN;
        wire->mp->net_mgr = nm;
        ASSERT(c_unknown);
        ASSERT(tunnel_live_finish(wire, &c, paired));
        PASS();
    }
_test_next:
    mesh_tunnel_test_set_now(0);
    wire->mp->net_mgr = nm;
    (void)mesh_tunnel_close(c.id);
    nm->num_nodes = nodes_saved;
    tunnel_live_drop(&c);
    return failures;
}

/* Ready nodes that share the fixture's responder transport, whose peer is
 * not the paired one: readable non-matches. One more than a single capture
 * holds, so the scan cases can cross both the 64-node mark and the bound. */
#define TUNNEL_TEST_FILLERS (BOOT_MESH_OBSERVE_MAX_READY + 1u)
#define TUNNEL_TEST_PAST_64 70u

static void tunnel_fillers_free(struct p2p_node **fill, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (!fill[i])
            continue;
        fill[i]->transport = NULL; /* shared with the fixture */
        p2p_node_free(fill[i]);
        fill[i] = NULL;
    }
}

static struct p2p_node *tunnel_ready_node(struct net_manager *nm,
                                          struct noise_transport *transport)
{
    struct net_address addr;
    memset(&addr, 0, sizeof(addr));
    addr.svc.port = 18035;
    struct p2p_node *node =
        p2p_node_create(nm, ZCL_INVALID_SOCKET, &addr, "tunnel-fill", false);
    if (!node)
        return NULL;
    node->transport = transport;
    node->state = PEER_HANDSHAKE_COMPLETE;
    return node;
}

/* The list's session reading comes from one snapshot of every ready node: a
 * match anywhere in it is live, a node holding no session is a non-match,
 * and absent is claimed only when every ready node was captured and read. */
static int tunnel_health_scan_case(struct tunnel_test_wire *wire,
                                   const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn c;
    struct mesh_tunnel_row row;
    struct net_manager *nm = wire->mp->net_mgr;
    struct p2p_node **nodes_saved = nm->nodes;
    size_t num_saved = nm->num_nodes;
    struct p2p_node *fill[TUNNEL_TEST_FILLERS] = {0};
    struct p2p_node *table[TUNNEL_TEST_FILLERS + 1] = {0};
    struct p2p_node *unread = NULL;
    struct noise_transport *unread_transport = NULL;
    uint8_t key[32];
    const unsigned char magic[4] = {0x5a, 0x32, 0x33, 0x01};
    memset(key, 0x42, sizeof(key));
    tunnel_live_init(&c);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: the session reading scans every ready node, and "
         "claims absent only when all were read") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "health-scan", &c));
        for (size_t i = 0; i < TUNNEL_TEST_FILLERS; i++) {
            fill[i] = tunnel_ready_node(nm, wire->b->transport);
            ASSERT(fill[i] != NULL);
            table[i] = fill[i];
        }
        table[TUNNEL_TEST_PAST_64] = wire->a;
        nm->nodes = table;

        /* C-beyond-64-live: the paired peer sits past the first batch. */
        nm->num_nodes = TUNNEL_TEST_PAST_64 + 1;
        bool c_beyond_64_live =
            tunnel_row_of(c.id, &row) &&
            row.peer_session == MESH_TUNNEL_PEER_SESSION_LIVE;
        ASSERT(c_beyond_64_live);

        /* C-unestablished-is-absent: a ready node whose transport holds no
         * established session (a fresh responder, still detecting) is a
         * definite non-match, and nothing else matches. */
        unread_transport = noise_transport_begin(false, key, magic, NULL, NULL);
        ASSERT(unread_transport != NULL);
        unread = tunnel_ready_node(nm, unread_transport);
        ASSERT(unread != NULL);
        table[0] = fill[0];
        table[1] = unread;
        nm->num_nodes = 2;
        bool c_unestablished_is_absent =
            tunnel_row_of(c.id, &row) &&
            row.peer_session == MESH_TUNNEL_PEER_SESSION_ABSENT;
        ASSERT(c_unestablished_is_absent);
        table[1] = fill[1];

        /* C-complete-absent: a few readable non-matches. */
        nm->num_nodes = 3;
        bool c_complete_absent =
            tunnel_row_of(c.id, &row) &&
            row.peer_session == MESH_TUNNEL_PEER_SESSION_ABSENT;
        ASSERT(c_complete_absent);

        /* C-beyond-64-absent: more than one batch, none matches. */
        nm->num_nodes = TUNNEL_TEST_PAST_64;
        bool c_beyond_64_absent =
            tunnel_row_of(c.id, &row) &&
            row.peer_session == MESH_TUNNEL_PEER_SESSION_ABSENT;
        ASSERT(c_beyond_64_absent);

        /* C-over-bound-unknown: more ready non-matches than one capture
         * holds. The surplus was never read, so absent cannot be claimed. */
        for (size_t i = 0; i < TUNNEL_TEST_FILLERS; i++)
            table[i] = fill[i];
        nm->num_nodes = TUNNEL_TEST_FILLERS;
        bool c_over_bound_unknown =
            tunnel_row_of(c.id, &row) &&
            row.peer_session == MESH_TUNNEL_PEER_SESSION_UNKNOWN;
        ASSERT(c_over_bound_unknown);

        /* C-over-bound-live: the same crowd with the match captured first. */
        table[0] = wire->a;
        for (size_t i = 0; i < TUNNEL_TEST_FILLERS; i++)
            table[i + 1] = fill[i];
        nm->num_nodes = TUNNEL_TEST_FILLERS + 1;
        bool c_over_bound_live =
            tunnel_row_of(c.id, &row) &&
            row.peer_session == MESH_TUNNEL_PEER_SESSION_LIVE;
        ASSERT(c_over_bound_live);

        nm->nodes = nodes_saved;
        nm->num_nodes = num_saved;
        ASSERT(tunnel_live_finish(wire, &c, paired));
        PASS();
    }
_test_next:
    nm->nodes = nodes_saved;
    nm->num_nodes = num_saved;
    (void)mesh_tunnel_close(c.id);
    if (c.port)
        (void)mesh_tunnel_deny(paired, c.port);
    tunnel_live_drop(&c);
    if (unread) {
        unread->transport = NULL;
        p2p_node_free(unread);
    }
    noise_transport_free(unread_transport);
    tunnel_fillers_free(fill, TUNNEL_TEST_FILLERS);
    return failures;
}

static bool tunnel_json_str_is(const struct json_value *row, const char *key,
                               const char *want)
{
    const struct json_value *v = json_get(row, key);
    return v && v->type == JSON_STR && strcmp(json_get_str(v), want) == 0;
}

static bool tunnel_json_int_is(const struct json_value *row, const char *key,
                               int64_t want)
{
    const struct json_value *v = json_get(row, key);
    return v && v->type == JSON_INT && json_get_int(v) == want;
}

/* The operator verb renders the same five keys the list holds. */
static int tunnel_health_rpc_case(struct tunnel_test_wire *wire,
                                  const char *peer_b)
{
    int failures = 0;
    struct tunnel_live_conn c;
    struct mesh_tunnel_row row;
    struct json_value params = {0}, result = {0};
    struct rpc_table *table = NULL;
    tunnel_live_init(&c);
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: the list verb renders the health keys of the row") {
        mesh_stream_test_reset();
        ASSERT(tunnel_live_open(paired, peer_b, "health-rpc", &c));
        tunnel_beat(wire, 2);
        ASSERT(tunnel_live_accept(&c));
        tunnel_beat(wire, 2);
        mesh_tunnel_test_set_now(TUNNEL_TEST_STAMP_ACTIVITY);
        ASSERT(platform_socket_send_nonblocking(c.client, "to-peer", 7) == 7);
        tunnel_beat_until_readable(wire, c.served);
        ASSERT(tunnel_row_of(c.id, &row));
        ASSERT(row.last_activity_unix == TUNNEL_TEST_STAMP_ACTIVITY);

        table = zcl_calloc(1, sizeof(*table), "tunnel_test_rpc_table");
        ASSERT(table != NULL);
        rpc_table_init(table);
        mesh_tunnel_register_rpc(table);
        const struct rpc_command *cmd =
            rpc_table_find(table, "mesh_tunnel_list");
        ASSERT(cmd != NULL);
        json_set_array(&params);
        ASSERT(cmd->actor(&params, false, &result));
        const struct json_value *list = json_get(&result, "tunnels");
        const struct json_value *r0 = list ? json_at(list, 0) : NULL;
        /* C-rpc */
        bool c_rpc =
            r0 &&
            tunnel_json_int_is(r0, "last_activity_unix",
                               TUNNEL_TEST_STAMP_ACTIVITY) &&
            tunnel_json_str_is(r0, "last_stream_end_reason", "") &&
            tunnel_json_int_is(r0, "last_stream_end_unix", 0) &&
            tunnel_json_int_is(r0, "streams_failed_total", 0) &&
            tunnel_json_str_is(r0, "peer_session", "live");
        ASSERT(c_rpc);
        ASSERT(tunnel_live_finish(wire, &c, paired));
        PASS();
    }
_test_next:
    mesh_tunnel_test_set_now(0);
    json_free(&params);
    (void)mesh_tunnel_close(c.id);
    json_free(&result);
    free(table);
    tunnel_live_drop(&c);
    return failures;
}

static int tunnel_peer_frame_case(struct tunnel_test_wire *wire)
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

static int tunnel_changed_pairing_key_case(struct tunnel_test_wire *wire,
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

static int tunnel_record_boundary_case(struct mesh_term_fixture *f)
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

static int tunnel_revoked_entrance_case(struct tunnel_test_wire *wire,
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

static int tunnel_open_ephemeral_rpc_case(const char *peer_b)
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

static int tunnel_listener_fairness_case(struct tunnel_test_wire *wire,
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

static int tunnel_listener_terminal_case(const char *peer, short events)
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

static int tunnel_relay_continuation_case(struct tunnel_test_wire *wire)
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

static int tunnel_readiness_worker_case(struct tunnel_test_wire *wire,
                                        const char *listen_peer)
{
    int failures = 0;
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

static int tunnel_stopped_case(struct tunnel_test_wire *wire,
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
        ASSERT(tunnel_failed_open_refused(wire, port, 2, target,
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

/* Fill a real TCP send buffer while the other end is deliberately idle.
 * Wait briefly on EAGAIN so loopback ACKs cannot leave room for the test DATA. */
static size_t tunnel_fill_socket(platform_socket_t sock)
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

static bool tunnel_receive_data(struct tunnel_test_wire *wire, uint64_t id,
                                const char *data, size_t data_len)
{
    uint8_t frame[MESH_TUNNEL_CHUNK + 128u];
    size_t len = mesh_stream_test_data_frame(id, (const uint8_t *)data,
                                             data_len, frame, sizeof(frame));
    return len && mesh_stream_frame(wire->mp, wire->a, frame, len, NULL);
}

static bool tunnel_receive_close(struct tunnel_test_wire *wire, uint64_t id)
{
    uint8_t frame[128];
    const char *token = mesh_tunnel_refusal_string(MESH_TUNNEL_ENDED_LOCAL_CLOSE);
    size_t len = mesh_stream_test_close_frame(id, MESH_STREAM_CLOSED_BY_SERVICE,
                                              (const uint8_t *)token, strlen(token),
                                              frame, sizeof(frame));
    return len && mesh_stream_frame(wire->mp, wire->a, frame, len, NULL);
}

static bool tunnel_receive_final_data(struct tunnel_test_wire *wire, uint64_t id,
                                      const char *data, size_t data_len)
{
    return tunnel_receive_data(wire, id, data, data_len) &&
           tunnel_receive_close(wire, id);
}

static bool tunnel_read_filler(platform_socket_t sock, size_t remaining)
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

struct tunnel_final_conn {
    platform_socket_t listener;
    platform_socket_t sender;
    platform_socket_t reader;
    platform_socket_t attached;
    size_t filler;
    uint64_t id;
};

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

static bool tunnel_final_open(struct tunnel_test_wire *wire,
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
static bool tunnel_final_open_unpaired(struct tunnel_test_wire *wire,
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
                                     MESH_BUFFER_TIER_UNPAIRED) ||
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

static void tunnel_final_drop(struct tunnel_test_wire *wire,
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

static bool tunnel_take_word(struct tunnel_test_wire *wire, uint8_t kind,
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

static int tunnel_without_pairing_case(struct tunnel_test_wire *wire,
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

static int tunnel_growth_case(struct tunnel_test_wire *wire, bool pressure)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    const uint32_t limit = pressure ? 3u * MESH_TUNNEL_WINDOW
                                    : MESH_STREAM_EXTENDED_WINDOW;
    const uint32_t feature = MESH_STREAM_FEAT_PAIRED_BULK_WINDOW_4M;
    TEST(pressure ? "mesh tunnel: partial grants and allocation failure keep backed credit"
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

        if (pressure)
            zcl_alloc_fault_fail_next("mesh_tunnel_receive_ring");
        for (int i = 0; i < 7; i++)
            ASSERT(tunnel_transfer_small(wire, &c));
        uint32_t initial_growth = pressure ? MESH_TUNNEL_WINDOW : 2u * MESH_TUNNEL_WINDOW;
        ASSERT_EQ(tunnel_credit_view().capacity, initial_growth);
        ASSERT(tunnel_budget_matches(initial_growth, 1));

        for (size_t sent = 0; sent < limit + MESH_TUNNEL_WINDOW; sent += 4096u) {
            ASSERT(tunnel_transfer_small(wire, &c));
            while (wire->a_queue->next)
                ASSERT(tunnel_take_word(wire, MESH_STREAM_KIND_WINDOW, c.id, &value));
        }
        mesh_tunnel_test_tick(TUNNEL_TEST_PAIRED_AT);
        struct tunnel_credit_view view = tunnel_credit_view();
        ASSERT(view.backed);
        ASSERT_EQ(view.capacity, limit);
        ASSERT_EQ(view.recv_credit, limit);
        ASSERT(tunnel_budget_matches(limit, 1));
        struct mesh_buffer_budget_stats stats;
        ASSERT(mesh_tunnel_test_budget_stats(&stats));
        ASSERT_EQ(stats.grants_partial > 0, pressure);
        ASSERT_EQ(stats.refusals > 0, pressure);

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
    tunnel_final_drop(wire, &c);
    return failures;
}

static int tunnel_initial_reservation_case(struct tunnel_test_wire *wire)
{
    int failures = 0;
    struct tunnel_final_conn c = {
        .listener = PLATFORM_SOCKET_INVALID, .sender = PLATFORM_SOCKET_INVALID,
        .reader = PLATFORM_SOCKET_INVALID, .attached = PLATFORM_SOCKET_INVALID,
    };
    uint16_t port = 0;
    platform_socket_t target = PLATFORM_SOCKET_INVALID;
    const char *paired = wire->f->term_peer.pairing.pairing_id;
    TEST("mesh tunnel: initial reservation or allocation failure refuses OPEN without a lease") {
        mesh_stream_test_reset();
        ASSERT(mesh_tunnel_test_budget_limit(MESH_TUNNEL_WINDOW - 1u));
        ASSERT(!tunnel_final_open(wire, &c, false, NULL, 0));
        ASSERT(c.sender != PLATFORM_SOCKET_INVALID);
        ASSERT(wire->a_queue->next == NULL);
        ASSERT(tunnel_budget_matches(0, 0));

        target = tunnel_listen_local(&port, 0);
        ASSERT(target != PLATFORM_SOCKET_INVALID);
        ASSERT_EQ(mesh_tunnel_allow(paired, port, "initial reservation"), MESH_TUNNEL_OK);
        ASSERT(tunnel_failed_open_refused(wire, port, 2, target,
                                           MESH_STREAM_CLOSED_BY_SERVICE, "tunnel_cap"));
        ASSERT(tunnel_budget_matches(0, 0));
        ASSERT(mesh_tunnel_test_budget_limit(MESH_BUFFER_BUDGET_BULK_DEFAULT));
        zcl_alloc_fault_fail_next("mesh_tunnel_receive_ring");
        ASSERT(tunnel_failed_open_refused(wire, port, 4, target,
                                           MESH_STREAM_CLOSED_BY_SERVICE, "tunnel_cap"));
        ASSERT(tunnel_budget_matches(0, 0));
        PASS();
    }
_test_next:
    (void)mesh_tunnel_deny(paired, port);
    tunnel_drop(&target);
    tunnel_final_drop(wire, &c);
    return failures;
}

static int tunnel_inline_data_case(struct tunnel_test_wire *wire)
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

static int tunnel_final_data_case(struct tunnel_test_wire *wire, bool backpressure,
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

static int tunnel_stalled_drain_case(struct tunnel_test_wire *wire, bool shutdown)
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
        ASSERT_EQ(view.recv_credit, MESH_TUNNEL_WINDOW);
        ASSERT(view.backed);
        ASSERT(tunnel_budget_matches(2u * MESH_TUNNEL_WINDOW, 2));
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
        ASSERT_EQ(tunnel_credit_view().max_capacity, 2u * 1024u * 1024u);
        ASSERT(tunnel_budget_matches(2u * 1024u * 1024u + MESH_TUNNEL_WINDOW, 2));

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

        /* The reader catches up, and every byte written arrives — the
         * window paces the copy, it never drops any of it. */
        size_t drained = 0;
        for (int i = 0; i < TUNNEL_TEST_SETTLE_ROUNDS && drained < wrote; i++) {
            tunnel_beat(&wire, TUNNEL_TEST_SETTLE_ROUNDS);
            drained += tunnel_drain(served);
        }
        ASSERT_EQ(drained, wrote);
        ASSERT_EQ(mesh_tunnel_list(rows, MESH_TUNNEL_LISTENERS_MAX, &total),
                  (size_t)1);
        ASSERT_EQ(rows[0].bytes_to_peer, (uint64_t)wrote);
        ASSERT_EQ(tunnel_credit_view().capacity, MESH_TUNNEL_WINDOW);
        ASSERT(tunnel_budget_matches(2u * MESH_TUNNEL_WINDOW, 2));

        tunnel_drop(&client);
        tunnel_drop(&served);
        tunnel_beat(&wire, 4);
        ASSERT(mesh_tunnel_close(tunnel_id));
        PASS();
    }

    failures += tunnel_deny_live_case(&wire, peer_b);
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
    failures += tunnel_growth_case(&wire, true);
    failures += tunnel_growth_case(&wire, false);
    failures += tunnel_record_boundary_case(&f);
    /* Both revocation cases permanently retire one fixture pairing. */
    failures += tunnel_revoke_live_case(&wire, peer_b);
    failures += tunnel_revoked_entrance_case(&wire, peer_b);
    failures += tunnel_without_pairing_case(&wire,
        "mesh tunnel: revoked initiator pairing has the original credit ceiling");

_test_next:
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
