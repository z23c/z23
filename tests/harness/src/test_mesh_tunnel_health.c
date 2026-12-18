/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "test/mesh_tunnel_fixture.h"

/* Distinct stamps let the health cases detect swapped timestamps. */
#define TUNNEL_TEST_STAMP_ACTIVITY INT64_C(1000)
#define TUNNEL_TEST_STAMP_END INT64_C(2000)

/* The list row of one entrance, as the operator verb would render it. */
bool tunnel_row_of(uint64_t id, struct mesh_tunnel_row *out)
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
int tunnel_health_flow_case(struct tunnel_test_wire *wire,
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
int tunnel_health_inbound_case(struct tunnel_test_wire *wire,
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
int tunnel_health_refused_case(struct tunnel_test_wire *wire,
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
int tunnel_health_peer_case(struct tunnel_test_wire *wire,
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
int tunnel_health_scan_case(struct tunnel_test_wire *wire,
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
int tunnel_health_rpc_case(struct tunnel_test_wire *wire,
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
