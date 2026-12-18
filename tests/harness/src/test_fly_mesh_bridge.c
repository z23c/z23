/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Exercise admitted Flyover matches and their local and peer transport. */

#include "test/test_core.h"

#include "chain/chainparams.h"
#include "codec/cursor.h"
#include "config/boot_internal.h"
#include "config/fly_game_bridge.h"
#include "config/mesh_stream.h"
#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "platform/rng.h"
#include "test/directlink_simnet.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"

#include <stdlib.h>
#include <string.h>

#define GAME_TEST_WINDOW 8192u
#define GAME_TEST_PAIRED_AT INT64_C(1)
#define GAME_TEST_EXPIRES INT64_C(4102444800)
#define GAME_TEST_CLOSE_PAYLOAD_AT (MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 3u)

static struct msg_processor *g_mp;
static struct p2p_node *g_b;
static struct send_segment *g_b_queue;
static struct noise_transport *g_to_peer;

static size_t game_take(uint8_t *out, size_t out_cap, bool *more)
{
    return mesh_loop_take(g_b, g_b_queue, g_to_peer, out, out_cap, more);
}

static void game_drain(void)
{
    mesh_loop_discard(g_b, g_b_queue, g_to_peer);
}

/* The service's own token out of the CLOSE payload, or "" when the node
 * answered nothing or answered something that is not a CLOSE. */
static const char *game_close_token(void)
{
    static char token[MESH_STREAM_SERVICE_REPLY_MAX];
    uint8_t frame[MESH_LOOP_WIRE_MAX];
    uint8_t kind = 0;
    bool more = false;
    size_t len;

    token[0] = '\0';
    do {
        len = game_take(frame, sizeof(frame), &more);
        if (!more || !mesh_stream_test_read_header(frame, len, &kind, NULL))
            return token;
    } while (kind == MESH_STREAM_KIND_WINDOW);
    if (kind != MESH_STREAM_KIND_CLOSE || len <= GAME_TEST_CLOSE_PAYLOAD_AT)
        return token;
    len -= GAME_TEST_CLOSE_PAYLOAD_AT;
    if (len >= sizeof(token))
        len = sizeof(token) - 1u;
    memcpy(token, frame + GAME_TEST_CLOSE_PAYLOAD_AT, len);
    token[len] = '\0';
    return token;
}

/* One composed game frame into one ZSTRM frame, through the production
 * decoder on the node under test. */
static bool game_send(uint64_t id, bool as_open,
                      const struct mesh_game_frame *frame)
{
    uint8_t body[MESH_GAME_FRAME_MAX + 1u];
    uint8_t wire[MESH_LOOP_WIRE_MAX];
    size_t body_len = mesh_game_compose(frame, body, sizeof(body));
    size_t wire_len;

    if (!body_len)
        return false;
    if (as_open)
        body[body_len++] = 2u; /* Opt into the node-side observation lifecycle. */
    wire_len = as_open
                   ? mesh_stream_test_open_frame(id, GAME_TEST_WINDOW,
                                                 MESH_GAME_SERVICE_NAME, body,
                                                 body_len, wire, sizeof(wire))
                   : mesh_stream_test_data_frame(id, body, body_len, wire,
                                                 sizeof(wire));
    if (!wire_len)
        return false;
    return mesh_stream_frame(g_mp, g_b, wire, wire_len, NULL);
}

/* Raw bytes as a DATA frame, for the shapes no composer will build. */
static bool game_send_raw(uint64_t id, const uint8_t *body, size_t body_len)
{
    uint8_t wire[MESH_LOOP_WIRE_MAX];
    size_t wire_len = mesh_stream_test_data_frame(id, body, body_len, wire,
                                                  sizeof(wire));

    return wire_len && mesh_stream_frame(g_mp, g_b, wire, wire_len, NULL);
}

static void game_hello(struct mesh_game_frame *out, const uint8_t zid[32])
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_HELLO;
    memcpy(out->body.hello.zid, zid, 32);
    memset(out->body.hello.roster_digest, 0xa5, 32);
}

static void game_roster(struct mesh_game_frame *out, const uint8_t zid[32],
                        uint8_t rows)
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_ROSTER;
    memcpy(out->body.roster.zid, zid, 32);
    out->body.roster.asset_count = 2u; /* airship, escort */
    out->body.roster.row_count = rows;
    for (uint8_t i = 0; i < rows; i++) {
        memset(out->body.roster.rows[i].noise_fingerprint, (int)(i + 1u), 32);
        out->body.roster.rows[i].reachable = (i == 0);
        out->body.roster.rows[i].assets[0] = (i == 0) ? 1u : 0u;
    }
}

static void game_match_open(struct mesh_game_frame *out, uint8_t airships)
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_MATCH_OPEN;
    out->body.match_open.seed = UINT64_C(0x5eed);
    out->body.match_open.airships = airships;
}

static void game_match_state(struct mesh_game_frame *out, uint32_t tick,
                             uint8_t airships)
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_MATCH_STATE;
    out->body.match_state.tick = tick;
    out->body.match_state.airships = airships;
    for (uint8_t i = 0; i < airships; i++)
        memset(out->body.match_state.poses[i], (int)i, MESH_GAME_POSE_BYTES);
}

static void game_events_drain(void)
{
    struct mesh_game_event event;
    while (mesh_game_poll(&event)) {}
}

static bool game_forward(struct p2p_node *from, struct send_segment *queue,
                         struct p2p_node *to)
{
    uint8_t wire[MESH_LOOP_WIRE_MAX];
    bool more;
    size_t len = mesh_loop_take(from, queue, to->transport, wire, sizeof(wire),
                                &more);
    return more && len && mesh_stream_frame(g_mp, to, wire, len, NULL);
}

static bool game_exchange(struct p2p_node *a, struct send_segment *queue,
                          uint64_t handle, const struct mesh_game_frame *frame)
{
    return mesh_game_send(handle, frame) == MESH_GAME_OK &&
           game_forward(a, queue, g_b) && game_forward(g_b, g_b_queue, a);
}

static bool game_pair_responder(struct mesh_term_fixture *f)
{
    struct db_mesh_pairing row = f->term_peer.pairing;
    memcpy(row.peer_master_pubkey, f->resp_master_pub, 32);
    memcpy(row.peer_noise_pubkey, f->resp_noise_pub, 32);
    return mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                  row.peer_noise_pubkey, row.pairing_id) &&
           db_mesh_pairing_insert(&f->ndb, &row);
}

static uint8_t game_bridge_poll(struct fly_game_bridge *bridge,
    struct fly_bridge_record *reply)
{
    const uint8_t poll[FLY_BRIDGE_HEADER] = {FLY_BRIDGE_VERSION, FLY_BRIDGE_STATUS};
    fly_game_bridge_exchange(bridge, poll, sizeof poll, reply);
    return reply->bytes[1];
}

static int game_bridge_local(const struct mesh_game_event *match)
{
    int failures = 0;
    TEST_CASE("Flyover local bridge: negotiated roster, queue, refusal and leave") {
        /* GameLink input delivery is proved in gamelink_ops. Here the real
         * paired stream supplies the accepted match and the bridge owns admission. */
        struct fly_game_link link = {.link = {.open = true}};
        struct fly_game_bridge bridge = {0};
        ASSERT(fly_game_bridge_open(&bridge, match, &link, 19, 1, 0));
        struct fly_bridge_record reply = {0};
        uint8_t raw[FLY_BRIDGE_RECORD + 1] = {FLY_BRIDGE_VERSION, FLY_BRIDGE_JOIN};
        fly_game_bridge_exchange(&bridge, raw, FLY_BRIDGE_HEADER, &reply);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_VERSION_REFUSED);
        ASSERT(!bridge.joined && !bridge.negotiated);

        const uint8_t hello[FLY_BRIDGE_HEADER + 1] = {0, FLY_BRIDGE_HELLO, 1,
            [FLY_BRIDGE_HEADER] = FLY_BRIDGE_VERSION};
        fly_game_bridge_exchange(&bridge, hello, sizeof hello, &reply);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_OK);
        fly_game_bridge_exchange(&bridge, raw, FLY_BRIDGE_HEADER, &reply);
        ASSERT_EQ(reply.len, FLY_BRIDGE_HEADER + 12u);
        ASSERT_EQ(reply.bytes[1], FLY_BRIDGE_ROSTER);
        ASSERT_EQ(reply.bytes[4], 19u);
        const uint8_t roster[] = {1, 0, 0, 0, 0xed, 0x5e, 0, 0, 60, 2, 0, 1};
        ASSERT(memcmp(reply.bytes + FLY_BRIDGE_HEADER, roster, sizeof roster) == 0);

        raw[0] = FLY_BRIDGE_VERSION + 1;
        raw[1] = FLY_BRIDGE_LEAVE;
        raw[4] = 19;
        fly_game_bridge_exchange(&bridge, raw, FLY_BRIDGE_HEADER, &reply);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_VERSION_REFUSED);
        raw[0] = FLY_BRIDGE_VERSION;
        fly_game_bridge_exchange(&bridge, raw, sizeof raw, &reply);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_TOO_LARGE);
        raw[2] = UINT8_MAX;
        raw[3] = UINT8_MAX;
        fly_game_bridge_exchange(&bridge, raw, FLY_BRIDGE_HEADER, &reply);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_TOO_LARGE);
        ASSERT(bridge.joined && bridge.negotiated);
        ASSERT_EQ(bridge.count, 0u);

        struct mesh_game_event pose = {
            .handle = match->handle, .frame.kind = MESH_GAME_KIND_MATCH_STATE,
            .frame.body.match_state = {.tick = 1, .airships = 1},
        };
        ASSERT_EQ(fly_game_bridge_observe(&bridge, &pose), FLY_BRIDGE_OK);
        pose.frame.body.match_state.tick = 2;
        pose.frame.body.match_state.poses[0][63] = 42;
        ASSERT_EQ(fly_game_bridge_observe(&bridge, &pose), FLY_BRIDGE_OK);
        ASSERT_EQ(bridge.count, 1u);
        ASSERT_EQ(fly_game_bridge_checkpoint(&bridge, 2, 91), FLY_BRIDGE_OK);
        pose.frame.body.match_state.tick = 3;
        ASSERT_EQ(fly_game_bridge_observe(&bridge, &pose), FLY_BRIDGE_OK);
        ASSERT_EQ(fly_game_bridge_checkpoint(&bridge, 3, 17), FLY_BRIDGE_OK);
        ASSERT_EQ(fly_game_bridge_checkpoint(&bridge, 4, 18), FLY_BRIDGE_FULL);

        ASSERT_EQ(game_bridge_poll(&bridge, &reply), FLY_BRIDGE_POSE);
        ASSERT_EQ(reply.bytes[8], 2u);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], 1u);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER + 64u], 42u);
        ASSERT_EQ(fly_game_bridge_checkpoint(&bridge, 4, 18), FLY_BRIDGE_FULL);
        ASSERT_EQ(game_bridge_poll(&bridge, &reply), FLY_BRIDGE_CHECKPOINT);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], 91u);
        ASSERT_EQ(game_bridge_poll(&bridge, &reply), FLY_BRIDGE_POSE);
        ASSERT_EQ(reply.bytes[8], 3u);
        ASSERT_EQ(game_bridge_poll(&bridge, &reply), FLY_BRIDGE_CHECKPOINT);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], 17u);
        ASSERT_EQ(game_bridge_poll(&bridge, &reply), FLY_BRIDGE_STATUS);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_FULL);

        raw[2] = 0;
        raw[3] = 0;
        fly_game_bridge_exchange(&bridge, raw, FLY_BRIDGE_HEADER, &reply);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_LEFT);
        ASSERT(!bridge.joined);
        raw[1] = FLY_BRIDGE_JOIN;
        raw[4] = 0;
        fly_game_bridge_exchange(&bridge, raw, FLY_BRIDGE_HEADER, &reply);
        ASSERT(bridge.joined);

        struct mesh_game_event refused = {.handle = match->handle,
            .transport_end = MESH_STREAM_CLOSED_BY_SERVICE,
            .refusal = MESH_GAME_PEER_UNPAIRED,
        };
        ASSERT_EQ(fly_game_bridge_observe(&bridge, &refused), FLY_BRIDGE_PEER_REFUSED);
        ASSERT_EQ(game_bridge_poll(&bridge, &reply), FLY_BRIDGE_STATUS);
        ASSERT_EQ(reply.bytes[FLY_BRIDGE_HEADER], FLY_BRIDGE_PEER_REFUSED);
        ASSERT(!bridge.joined);
        fly_game_bridge_disconnect(&bridge);
        ASSERT(!bridge.negotiated);

        ASSERT(fly_game_bridge_open(&bridge, match, &link, 20, 1, 0));
        refused.transport_end = MESH_STREAM_ENDED_SESSION_LOST;
        refused.refusal = MESH_GAME_UNAVAILABLE;
        ASSERT_EQ(fly_game_bridge_observe(&bridge, &refused), FLY_BRIDGE_DISCONNECTED);
    } TEST_END;
    return failures;
}


static int game_initiator_fixture(struct mesh_term_fixture *f,
                                  struct net_manager *nm)
{
    int failures = 0;
    struct p2p_node *a = NULL;
    struct send_segment *queue = NULL;
    struct net_address addr = {0};
    struct mesh_game_frame frame;
    struct mesh_game_event event;
    struct noise_transport_snapshot session;
    uint64_t handle = 0;

    TEST("mesh game: paired initiator and acceptor deliver one bounded match") {
        mesh_stream_test_reset();
        game_events_drain();
        ASSERT(game_pair_responder(f));
        addr.svc.port = 18035;
        a = p2p_node_create(nm, ZCL_INVALID_SOCKET, &addr, "game-a", false);
        ASSERT(a != NULL);
        a->transport = f->term_peer.ini;
        a->state = PEER_HANDSHAKE_COMPLETE;
        queue = mesh_loop_sentinel(a);
        ASSERT(queue != NULL);
        nm->nodes[1] = a;
        nm->num_nodes = 2;
        ASSERT(noise_transport_snapshot(a->transport, &session));
        const uint8_t *zid = f->term_peer.pairing.peer_master_pubkey;
        game_hello(&frame, zid);
        session.connection_generation++;
        ASSERT_EQ(mesh_game_open(&session, &frame.body.hello, &handle),
                  MESH_STREAM_REFUSED_PEER_NOT_CONNECTED);
        ASSERT_EQ(handle, 0u);
        session.connection_generation--;
        ASSERT_EQ(mesh_game_open(&session, &frame.body.hello, &handle),
                  MESH_STREAM_OK);
        ASSERT(handle != 0);
        ASSERT(game_forward(a, queue, g_b));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_GAME_SERVICE_NAME), 2u);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_HELLO);
        ASSERT(memcmp(event.peer_zid, zid, 32) == 0);
        uint64_t accepted = event.handle;
        ASSERT(accepted != 0 && accepted != handle);

        game_roster(&frame, zid, MESH_GAME_ROSTER_ROWS_MAX);
        ASSERT(game_exchange(a, queue, handle, &frame));
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.handle, accepted);
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_ROSTER);
        ASSERT_EQ(event.frame.body.roster.row_count, MESH_GAME_ROSTER_ROWS_MAX);

        game_match_open(&frame, MESH_GAME_AIRSHIPS_MAX);
        ASSERT(game_exchange(a, queue, handle, &frame));
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.handle, accepted);
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_MATCH_OPEN);
        ASSERT_EQ(event.frame.body.match_open.seed, UINT64_C(0x5eed));
        failures += game_bridge_local(&event);
        ASSERT_EQ(event.frame.body.match_open.airships, MESH_GAME_AIRSHIPS_MAX);

        /* Hold WINDOWs until the initiator exhausts its initial credit. */
        const uint32_t window_ticks = MESH_STREAM_INITIAL_WINDOW /
                                      MESH_GAME_FRAME_MAX;
        for (uint32_t tick = 1; tick <= window_ticks; tick++) {
            game_match_state(&frame, tick, MESH_GAME_AIRSHIPS_MAX);
            ASSERT_EQ(mesh_game_send(handle, &frame), MESH_GAME_OK);
            ASSERT(game_forward(a, queue, g_b));
            ASSERT(mesh_game_poll(&event));
            ASSERT_EQ(event.handle, accepted);
            ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_MATCH_STATE);
            ASSERT_EQ(event.frame.body.match_state.tick, tick);
            ASSERT_EQ(event.frame.body.match_state.poses[31][63], 31u);
        }
        game_match_state(&frame, window_ticks + 1u, MESH_GAME_AIRSHIPS_MAX);
        ASSERT_EQ(mesh_game_send(handle, &frame), MESH_GAME_BACKPRESSURE);
        ASSERT(queue->next == NULL);
        ASSERT(!mesh_game_poll(&event));
        for (uint32_t tick = 1; tick <= window_ticks; tick++)
            ASSERT(game_forward(g_b, g_b_queue, a));
        ASSERT(game_exchange(a, queue, handle, &frame));
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.handle, accepted);
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_MATCH_STATE);
        ASSERT_EQ(event.frame.body.match_state.tick, window_ticks + 1u);

        frame = (struct mesh_game_frame){ .kind = MESH_GAME_KIND_MATCH_CLOSE,
            .body.match_close = { .reason_len = 4u, .reason = "over" } };
        ASSERT(game_exchange(a, queue, handle, &frame));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_GAME_SERVICE_NAME), 0u);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.handle, accepted);
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_MATCH_CLOSE);
        ASSERT(strcmp(event.frame.body.match_close.reason, "over") == 0);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.handle, handle);
        ASSERT_EQ(event.frame.kind, 0);
        ASSERT_EQ(event.transport_end, MESH_STREAM_CLOSED_BY_SERVICE);
        ASSERT_EQ(event.refusal, MESH_GAME_OK);
        ASSERT(memcmp(event.peer_zid, f->resp_master_pub, 32) == 0);
        ASSERT(!mesh_game_poll(&event));
        ASSERT_EQ(mesh_game_send(handle, &frame), MESH_GAME_UNAVAILABLE);

        game_hello(&frame, f->resp_master_pub);
        ASSERT_EQ(mesh_game_open(&session, &frame.body.hello, &handle),
                  MESH_STREAM_OK);
        ASSERT(game_forward(a, queue, g_b));
        ASSERT(game_forward(g_b, g_b_queue, a));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_GAME_SERVICE_NAME), 0u);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.handle, handle);
        ASSERT_EQ(event.transport_end, MESH_STREAM_REFUSED_MALFORMED);
        ASSERT_EQ(event.refusal, MESH_GAME_UNAVAILABLE);
        ASSERT(!mesh_game_poll(&event));
        PASS();
    }

_test_next:
    mesh_stream_test_reset();
    game_events_drain();
    nm->num_nodes = 1;
    nm->nodes[1] = NULL;
    if (a) {
        mesh_loop_free_queue(a, queue);
        a->transport = NULL; /* owned by the fixture */
        p2p_node_free(a);
    }
    free(queue);
    return failures;
}

static int game_consumer_negative(const uint8_t zid[32])
{
    int failures = 0;
    struct mesh_game_frame frame;
    struct mesh_game_event event;
    const uint64_t id = 12;

    TEST("mesh game: second greeting ends the session without another event") {
        mesh_stream_test_reset();
        game_events_drain();
        game_hello(&frame, zid);
        ASSERT(game_send(id, true, &frame));
        ASSERT(game_send(id, false, &frame));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_GAME_SERVICE_NAME), 0u);
        ASSERT(strcmp(game_close_token(), "game_sequence") == 0);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_HELLO);
        uint64_t accepted = event.handle;
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.handle, accepted);
        ASSERT_EQ(event.frame.kind, 0);
        ASSERT_EQ(event.refusal, MESH_GAME_SEQUENCE);
        ASSERT(!mesh_game_poll(&event));
        PASS();
    }

    TEST("mesh game: a stalled consumer gets a terminal event and refuses OPEN") {
        mesh_stream_test_reset();
        game_hello(&frame, zid);
        ASSERT(game_send(id, true, &frame));
        game_roster(&frame, zid, 1u);
        ASSERT(game_send(id, false, &frame));
        game_match_open(&frame, 1u);
        ASSERT(game_send(id, false, &frame));
        for (uint32_t tick = 1; tick <= MESH_GAME_EVENTS_MAX - 3u; tick++) {
            game_match_state(&frame, tick, 1u);
            ASSERT(game_send(id, false, &frame));
        }
        ASSERT_EQ(mesh_stream_test_live_count(MESH_GAME_SERVICE_NAME), 0u);
        ASSERT(strcmp(game_close_token(), "game_unavailable") == 0);
        game_hello(&frame, zid);
        ASSERT(game_send(id + 2u, true, &frame));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_GAME_SERVICE_NAME), 0u);
        uint8_t wire[MESH_LOOP_WIRE_MAX];
        bool more;
        size_t len = game_take(wire, sizeof(wire), &more);
        uint8_t kind;
        ASSERT(more && len == GAME_TEST_CLOSE_PAYLOAD_AT);
        ASSERT(mesh_stream_test_read_header(wire, len, &kind, NULL));
        ASSERT_EQ(kind, MESH_STREAM_KIND_CLOSE);
        ASSERT_EQ(wire[len - 3u], MESH_STREAM_REFUSED_UNAVAILABLE);
        for (size_t i = 0; i < MESH_GAME_EVENTS_MAX; i++)
            ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.frame.kind, 0);
        ASSERT_EQ(event.refusal, MESH_GAME_UNAVAILABLE);
        ASSERT(!mesh_game_poll(&event));
        PASS();
    }

    TEST("mesh game: a status-only pair cannot send input after MATCH_OPEN") {
        mesh_stream_test_reset();
        game_hello(&frame, zid);
        ASSERT(game_send(id, true, &frame));
        game_roster(&frame, zid, 1u);
        ASSERT(game_send(id, false, &frame));
        game_match_open(&frame, 1u);
        ASSERT(game_send(id, false, &frame));
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_HELLO);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_ROSTER);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.frame.kind, MESH_GAME_KIND_MATCH_OPEN);

        const uint8_t input[] = { 0x06, 0x00 };
        ASSERT(game_send_raw(id, input, sizeof(input)));
        ASSERT_EQ(mesh_stream_test_live_count(MESH_GAME_SERVICE_NAME), 0u);
        ASSERT(strcmp(game_close_token(), "game_unknown_kind") == 0);
        ASSERT(mesh_game_poll(&event));
        ASSERT_EQ(event.frame.kind, 0);
        ASSERT_EQ(event.refusal, MESH_GAME_UNKNOWN_KIND);
        ASSERT(!mesh_game_poll(&event));
        PASS();
    }

_test_next:
    mesh_stream_test_reset();
    game_events_drain();
    game_drain();
    return failures;
}

static int game_codec_capacity(void)
{
    int failures = 0;
    TEST("mesh game: the largest match state round trips at exact capacity") {
        struct mesh_game_frame in, out;
        uint8_t wire[MESH_GAME_FRAME_MAX];
        const uint32_t tick = UINT32_C(0x12345678);

        game_match_state(&in, tick, MESH_GAME_AIRSHIPS_MAX);
        for (size_t pose = 0; pose < MESH_GAME_AIRSHIPS_MAX; pose++) {
            for (size_t byte = 0; byte < MESH_GAME_POSE_BYTES; byte++)
                in.body.match_state.poses[pose][byte] += (uint8_t)(byte + 1u);
        }

        ASSERT_EQ(mesh_game_compose(&in, wire, sizeof(wire) - 1u), (size_t)0);
        size_t len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT_EQ(len, sizeof(wire));
        ASSERT_EQ(len, (size_t)2054);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT_EQ(out.kind, MESH_GAME_KIND_MATCH_STATE);
        ASSERT_EQ(out.body.match_state.tick, tick);
        ASSERT_EQ(out.body.match_state.airships, MESH_GAME_AIRSHIPS_MAX);
        ASSERT(memcmp(out.body.match_state.poses, in.body.match_state.poses,
                      sizeof(in.body.match_state.poses)) == 0);
        ASSERT_EQ(mesh_game_parse(wire, len - 1u, &out), MESH_GAME_MALFORMED);
        PASS();
    }
_test_next:
    return failures;
}

static int game_mesh_lifecycle(void)
{
    int failures = 0;
    char dir[256];
    struct mesh_term_fixture f;
    struct net_manager nm = {0};
    struct msg_processor mp = {0};
    struct p2p_node *nodes[2] = {0};
    struct boot_svc_ctx svc = {0};
    struct db_service dbsvc = {0};
    struct app_runtime_context runtime = {0};
    struct net_address addr = {0};
    bool fixture_open = false;
    bool mutexes_open = false;
    bool service_registered = false;

    TEST("Flyover mesh fixture admits a status-only pairing") {
        test_make_tmpdir(dir, sizeof(dir), "fly_mesh_bridge", "loopback");
        ASSERT(mesh_term_fixture_open(&f, dir));
        fixture_open = true;
        zcl_mutex_init(&nm.cs_nodes);
        zcl_mutex_init(&nm.cs_last_node_id);
        mutexes_open = true;

        addr.svc.port = 18034;
        g_b = p2p_node_create(&nm, ZCL_INVALID_SOCKET, &addr, "fly-mesh-b", true);
        ASSERT(g_b != NULL);
        g_b->transport = f.res_term;
        g_b->state = PEER_HANDSHAKE_COMPLETE;
        nodes[0] = g_b;
        nm.nodes = nodes;
        nm.num_nodes = 1;
        g_b_queue = mesh_loop_sentinel(g_b);
        ASSERT(g_b_queue != NULL);
        g_to_peer = f.term_peer.ini;

        mp.net_mgr = &nm;
        mp.params = chain_params_get();
        ASSERT(mp.params != NULL);
        svc.msg_processor = &mp;
        g_mp = &mp;
        dbsvc.node_db = &f.ndb;
        dbsvc.started = true;
        runtime.db_service = &dbsvc;
        app_runtime_set_current(&runtime);

        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        ASSERT(boot_mesh_game_register_service());
        service_registered = true;
        ASSERT(mesh_term_pair_row(&f, &f.term_peer, MESH_PAIRING_CAP_STATUS_READ,
                                  GAME_TEST_PAIRED_AT, GAME_TEST_EXPIRES));
        PASS();
    }

_test_next:
    if (!failures) {
        failures += game_initiator_fixture(&f, &nm);
        failures += game_consumer_negative(f.term_peer.pairing.peer_master_pubkey);
    }
    if (service_registered) {
        mesh_stream_test_reset();
        game_events_drain();
        mesh_stream_service_unregister(MESH_GAME_SERVICE_NAME);
    }
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    if (g_b) {
        mesh_loop_free_queue(g_b, g_b_queue);
        g_b->transport = NULL; /* owned by the fixture */
        p2p_node_free(g_b);
    }
    free(g_b_queue);
    g_b_queue = NULL;
    g_b = NULL;
    g_mp = NULL;
    g_to_peer = NULL;
    if (mutexes_open) {
        zcl_mutex_destroy(&nm.cs_nodes);
        zcl_mutex_destroy(&nm.cs_last_node_id);
    }
    if (fixture_open)
        mesh_term_fixture_close(&f);
    test_rm_rf_recursive(dir);
    return failures;
}

struct glo_frame {
    uint8_t data[GAMELINK_DPLPMTUD_MAX];
    size_t len;
};

struct glo_v2_end {
    struct glo_frame tx;
    struct glo_frame rx;
    uint8_t source[4];
    uint8_t destination[4];
    uint16_t source_port;
    uint16_t destination_port;
    bool too_large;
};

static int glo_v2_send(void *ctx, const uint8_t addr[4], uint16_t port,
                        const void *data, size_t len)
{
    struct glo_v2_end *end = ctx;
    if (len > sizeof end->tx.data)
        return -1;
    memcpy(end->tx.data, data, len);
    end->tx.len = len;
    memcpy(end->destination, addr, 4);
    end->destination_port = port;
    if (end->too_large)
        return GAMELINK_NET_EMSGSIZE;
    return (int)len;
}

static int glo_v2_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                        uint16_t *port)
{
    struct glo_v2_end *end = ctx;
    size_t len = end->rx.len;
    end->rx.len = 0;
    if (!len || len > cap)
        return 0;
    memcpy(data, end->rx.data, len);
    memcpy(addr, end->source, 4);
    *port = end->source_port;
    return (int)len;
}

struct glo_fly_owner {
    struct fly_game_link_handoff handoff;
    size_t udp_limit;
    size_t shrink_to;
    uint16_t path_port;
    bool paired;
};

static bool glo_fly_handoff(void *ctx, struct fly_game_link_handoff *out)
{
    const struct glo_fly_owner *owner = ctx;
    if (!owner->paired)
        return false;
    *out = owner->handoff;
    return true;
}

static size_t glo_fly_udp_limit(void *ctx, const uint8_t addr[4], uint16_t port)
{
    struct glo_fly_owner *owner = ctx;
    size_t limit = owner->udp_limit;
    (void)addr;
    owner->path_port = port;
    if (owner->shrink_to) {
        owner->udp_limit = owner->shrink_to;
        owner->shrink_to = 0;
    }
    return limit;
}

static struct fly_game_link_owner glo_fly_owner(
    struct glo_fly_owner *pair, struct glo_v2_end *net, const clock_iface_t *clock)
{
    return (struct fly_game_link_owner){
        .handoff = glo_fly_handoff,
        .udp_payload_limit = glo_fly_udp_limit,
        .ctx = pair,
        .net = {.send = glo_v2_send, .recv = glo_v2_recv, .ctx = net},
        .clock = clock,
    };
}

struct glo_fly_sink {
    struct znetplay_input_bundle last;
    unsigned count;
};

static void glo_fly_collect(void *ctx, const struct znetplay_input_bundle *input)
{
    struct glo_fly_sink *sink = ctx;
    sink->last = *input;
    sink->count++;
}

static bool glo_fly_local_send(struct fly_game_link *host)
{
    struct mesh_game_event match = {
        .handle = 7, .frame.kind = MESH_GAME_KIND_MATCH_OPEN,
        .frame.body.match_open = {.seed = 7, .airships = 2},
    };
    struct fly_game_bridge bridge = {0};
    struct fly_bridge_record reply = {0};
    if (!fly_game_bridge_open(&bridge, &match, host, 53, 0, 0))
        return false;
    const uint8_t hello[] = {0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const uint8_t join[] = {1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const uint8_t input[] = {
        1, 4, 8, 0, 53, 0, 0, 0, 42, 0, 0, 0, 1, 128, 0, 0, 0, 0, 1, 1,
    };
    fly_game_bridge_exchange(&bridge, hello, sizeof hello, &reply);
    if (reply.len != 13 || reply.bytes[12] != FLY_BRIDGE_OK)
        return false;
    fly_game_bridge_exchange(&bridge, join, sizeof join, &reply);
    if (reply.len != 24 || reply.bytes[1] != FLY_BRIDGE_ROSTER)
        return false;
    fly_game_bridge_exchange(&bridge, input, sizeof input, &reply);
    if (reply.len != 13 || reply.bytes[12] != FLY_BRIDGE_OK)
        return false;

    uint64_t next_nonce = host->link.send_seq;
    fly_game_bridge_exchange(&bridge, input, sizeof input, &reply);
    return reply.len == 13 && reply.bytes[12] == FLY_BRIDGE_STALE &&
           host->link.send_seq == next_nonce;
}

static int glo_case_fly_input(void)
{
    int failures = 0;
    struct fly_game_link host = {0}, joiner = {0};
    TEST_CASE("Flyover GameLink: paired inputs, path shrink and fresh epoch") {
        struct ns net;
        ns_init(&net, 7, 0);
        clock_iface_t clock = simnet_clock(&net);
        struct glo_v2_end wire_host = {.source = {127, 0, 0, 2}, .source_port = 5002};
        struct glo_v2_end wire_joiner = {.source = {127, 0, 0, 1}, .source_port = 5001};
        struct glo_fly_owner ph = {
            .handoff = {.key_epoch = 1, .role = FLY_GAME_LINK_HOST,
                        .peer_addr = {127, 0, 0, 2}, .peer_port = 5002},
            .udp_limit = 1200,
        };
        struct glo_fly_owner pj = {
            .handoff = {.key_epoch = 1, .role = FLY_GAME_LINK_JOINER,
                        .peer_addr = {127, 0, 0, 1}, .peer_port = 5001},
            .udp_limit = 1200, .paired = true,
        };
        ASSERT(rng_fill(ph.handoff.material, sizeof ph.handoff.material));
        memcpy(pj.handoff.material, ph.handoff.material, sizeof pj.handoff.material);
        const struct fly_game_link_owner oh = glo_fly_owner(&ph, &wire_host, &clock);
        const struct fly_game_link_owner oj = glo_fly_owner(&pj, &wire_joiner, &clock);
        struct znetplay_input_bundle input = {
            .count = 1, .inputs = {{.tick = 42, .input = UINT64_C(0x0101000000008001)}},
        };
        struct glo_fly_sink sink = {0};

        ASSERT_EQ(fly_game_link_open(&host, NULL), FLY_GAME_LINK_PAIRING_UNAVAILABLE);
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_PAIRING_UNAVAILABLE);
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_CLOSED);
        ASSERT_EQ(wire_host.tx.len, (size_t)0);
        ph.paired = true;
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_OK);
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_IN_USE);
        ASSERT_EQ(fly_game_link_open(&joiner, &oj), FLY_GAME_LINK_OK);
        ASSERT(glo_fly_local_send(&host));
        struct glo_frame old = wire_host.tx;
        wire_joiner.rx = old;
        ASSERT_EQ(fly_game_link_poll(&joiner, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 1u);
        ASSERT_EQ(sink.last.inputs[0].tick, input.inputs[0].tick);
        ASSERT_EQ(sink.last.inputs[0].input, input.inputs[0].input);
        ASSERT_EQ(wire_host.destination_port, 5002u);
        ASSERT(memcmp(wire_host.destination, ph.handoff.peer_addr, 4) == 0);
        ph.udp_limit = old.len - 1;
        uint64_t next_nonce = host.link.send_seq;
        wire_host.tx.len = 0;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        ASSERT_EQ(host.link.send_seq, next_nonce);
        ASSERT_EQ(wire_host.tx.len, (size_t)0);
        ph.udp_limit = old.len;
        ph.shrink_to = old.len - 1;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        ASSERT_EQ(wire_host.tx.len, (size_t)0);
        ph.udp_limit = old.len;
        wire_host.too_large = true;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        wire_host.too_large = false;
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_OK);
        ASSERT_EQ(wire_host.tx.len, ph.udp_limit);
        wire_joiner.rx = wire_host.tx;
        ns_advance(&net, 17);
        ASSERT_EQ(fly_game_link_poll(&joiner, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 2u);
        ASSERT_EQ(sink.last.inputs[0].tick, 42u);
        ASSERT_EQ(sink.last.inputs[0].input, input.inputs[0].input);
        input.inputs[0].input = 2;
        ASSERT_EQ(fly_game_link_send_input(&joiner, &input), FLY_GAME_LINK_OK);
        ASSERT_EQ(wire_joiner.destination_port, 5001u);
        wire_host.rx = wire_joiner.tx;
        wire_host.source_port = 5003;
        ASSERT_EQ(fly_game_link_poll(&host, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 3u);
        ASSERT_EQ(sink.last.inputs[0].input, UINT64_C(2));
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_TOO_LARGE);
        ASSERT_EQ(ph.path_port, 5003u);
        ASSERT_EQ(wire_host.tx.len, ph.udp_limit);

        fly_game_link_close(&host);
        fly_game_link_close(&joiner);
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_CLOSED);
        ASSERT_EQ(fly_game_link_poll(&host, glo_fly_collect, &sink), FLY_GAME_LINK_CLOSED);
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_EPOCH_REUSED);
        ++ph.handoff.key_epoch;
        ++pj.handoff.key_epoch;
        ASSERT_EQ(fly_game_link_open(&host, &oh), FLY_GAME_LINK_OK);
        ASSERT_EQ(fly_game_link_open(&joiner, &oj), FLY_GAME_LINK_OK);
        wire_joiner.rx = old;
        ASSERT_EQ(fly_game_link_poll(&joiner, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 3u);
        ASSERT_EQ(fly_game_link_send_input(&host, &input), FLY_GAME_LINK_OK);
        wire_joiner.rx = wire_host.tx;
        ASSERT_EQ(fly_game_link_poll(&joiner, glo_fly_collect, &sink), FLY_GAME_LINK_OK);
        ASSERT_EQ(sink.count, 4u);
        ASSERT_EQ(sink.last.inputs[0].input, UINT64_C(2));
    } TEST_END;
    fly_game_link_close(&host);
    fly_game_link_close(&joiner);
    return failures;
}

static int test_fly_direct_cases(void);

int test_fly_mesh_bridge(void);
int test_fly_mesh_bridge(void)
{
    int failures = 0;
    failures += game_codec_capacity();
    failures += game_mesh_lifecycle();
    failures += glo_case_fly_input();
    failures += test_fly_direct_cases();
    return failures;
}

/* Route policy fixtures recovered from Flyover C01. */
struct fly_route_fixture {
    struct fly_route_match match;
    enum directlink_channel_state candidate_state;
    unsigned candidate_calls;
    unsigned withdrawals;
};

static void fly_test_route_read(void *ctx, uint64_t handle, struct fly_route_match *out)
{
    struct fly_route_fixture *fixture = ctx;
    if (handle == 19)
        *out = fixture->match;
}

static enum directlink_channel_state fly_test_route_candidate(void *ctx, uint64_t handle,
    const struct directlink_policy *policy, const struct directlink_peer *peer)
{
    struct fly_route_fixture *fixture = ctx;
    ++fixture->candidate_calls;
    if (handle != 19 || peer->identity[0] != 7 ||
        directlink_policy_decide(policy, peer) != DIRECTLINK_ALLOW)
        return DIRECTLINK_CHANNEL_FALLBACK;
    return fixture->candidate_state;
}

static void fly_test_route_withdraw(void *ctx, uint64_t handle)
{
    struct fly_route_fixture *fixture = ctx;
    if (handle == 19)
        ++fixture->withdrawals;
}

static struct fly_route_owner fly_test_route_owner(struct fly_route_fixture *fixture)
{
    return (struct fly_route_owner){
        .ctx = fixture, .read = fly_test_route_read, .candidate = fly_test_route_candidate,
        .withdraw = fly_test_route_withdraw,
    };
}

static int dlp_case_fly_route_gate(void)
{
    int failures = 0;
    TEST_CASE("Flyover only calls the candidate provider with scoped paired consent") {
        static const struct {
            enum directlink_scope scope;
            bool intra, inter, active, paired, joining;
            uint8_t identity;
            enum directlink_refusal refusal;
        } cases[] = {
            {DIRECTLINK_SCOPE_INTRA_FLEET, false, false, true, true, false, 7,
             DIRECTLINK_REFUSE_SCOPE_OFF},
            {DIRECTLINK_SCOPE_INTER_FLEET, true, false, true, true, false, 7,
             DIRECTLINK_REFUSE_SCOPE_OFF},
            {DIRECTLINK_SCOPE_INTRA_FLEET, true, false, true, false, true, 7,
             DIRECTLINK_REFUSE_JOIN_IN_PROGRESS},
            {DIRECTLINK_SCOPE_INTRA_FLEET, true, false, false, true, false, 7,
             DIRECTLINK_REFUSE_NOT_PAIRED},
            {DIRECTLINK_SCOPE_INTRA_FLEET, true, false, true, true, false, 0,
             DIRECTLINK_REFUSE_INVALID},
            {DIRECTLINK_SCOPE_INTRA_FLEET, true, false, true, true, false, 7,
             DIRECTLINK_ALLOW},
            {DIRECTLINK_SCOPE_INTER_FLEET, false, true, true, true, false, 7,
             DIRECTLINK_ALLOW},
        };
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
            struct fly_route_fixture f = {
                .match = {
                    .policy.scope_setting = {cases[i].intra, cases[i].inter},
                    .peer = {.identity = {cases[i].identity}, .scope = cases[i].scope,
                             .paired = cases[i].paired, .join_in_progress = cases[i].joining},
                    .match_active = cases[i].active, .approved_available = true,
                    .direct_supported = true,
                },
                .candidate_state = DIRECTLINK_CHANNEL_CONFIRMING,
            };
            struct fly_route_owner owner = fly_test_route_owner(&f);
            struct fly_route_status_record status = fly_route_policy_update(&owner, 19, true);
            const bool allowed = cases[i].refusal == DIRECTLINK_ALLOW;
            ASSERT_EQ(f.candidate_calls, allowed ? 1u : 0u);
            ASSERT_EQ(status.refusal, cases[i].refusal);
            ASSERT_EQ(status.active, FLY_ROUTE_APPROVED);
            ASSERT_EQ(status.direct, allowed ? FLY_ROUTE_DIRECT_PENDING : FLY_ROUTE_DIRECT_POLICY);
        }
    } TEST_END;
    return failures;
}

static struct fly_route_fixture fly_test_route_permitted(void)
{
    return (struct fly_route_fixture){
        .match = {
            .policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_DIRECT_ALLOWED,
            .peer = {.identity = {7}, .paired = true},
            .match_active = true, .approved_available = true, .direct_supported = true,
        },
        .candidate_state = DIRECTLINK_CHANNEL_OPEN,
    };
}

static int dlp_case_fly_route_status(void)
{
    int failures = 0;
    TEST_CASE("Flyover keeps the incumbent during unsupported and failed upgrades") {
        struct fly_route_fixture f = fly_test_route_permitted();
        struct fly_route_owner owner = fly_test_route_owner(&f);
        f.match.direct_supported = false;
        struct fly_route_status_record status = fly_route_policy_update(&owner, 19, true);
        ASSERT_EQ(status.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(status.direct, FLY_ROUTE_DIRECT_UNSUPPORTED);
        ASSERT_EQ(f.candidate_calls, 0u);

        f.match.direct_supported = true;
        status = fly_route_policy_update(&owner, 19, false);
        ASSERT_EQ(status.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(status.direct, FLY_ROUTE_DIRECT_IDLE);
        ASSERT_EQ(f.candidate_calls, 0u);

        f.candidate_state = DIRECTLINK_CHANNEL_FALLBACK;
        status = fly_route_policy_update(&owner, 19, true);
        ASSERT_EQ(status.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(status.direct, FLY_ROUTE_DIRECT_UNAVAILABLE);
        ASSERT_EQ(f.candidate_calls, 1u);
    } TEST_END;
    return failures;
}

static int dlp_case_fly_route_revoked(void)
{
    int failures = 0;
    TEST_CASE("Flyover selects a confirmed direct path and withdraws it on revocation") {
        struct fly_route_fixture f = fly_test_route_permitted();
        struct fly_route_owner owner = fly_test_route_owner(&f);
        struct fly_route_status_record status = fly_route_policy_update(&owner, 19, true);
        ASSERT_EQ(status.active, FLY_ROUTE_DIRECT);
        ASSERT_EQ(status.direct, FLY_ROUTE_DIRECT_CONFIRMED);
        ASSERT_EQ(f.withdrawals, 0u);

        f.match.policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_OFF;
        status = fly_route_policy_update(&owner, 19, true);
        ASSERT_EQ(status.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(status.direct, FLY_ROUTE_DIRECT_POLICY);
        ASSERT_EQ(f.candidate_calls, 1u);
        ASSERT_EQ(f.withdrawals, 1u);

        f.match.approved_available = false;
        status = fly_route_policy_update(&owner, 19, true);
        ASSERT_EQ(status.active, FLY_ROUTE_DISCONNECTED);
        ASSERT_EQ(f.candidate_calls, 1u);
    } TEST_END;
    return failures;
}

/* The C02 in-process network keeps the original 20 ms one-way latency.
 * A tap can hold up to eight sends without delivering them to its peer. */
enum { FLY_TEST_STEP_MS = 10, FLY_TEST_HELD_MAX = 8, FLY_TEST_SECRET_LEN = 32 };

struct fly_test_tap {
    struct simnet_end end;
    size_t held_n;
    bool hold;
};

static int fly_test_send(void *ctx, const uint8_t addr[4], uint16_t port,
    const void *data, size_t len)
{
    struct fly_test_tap *tap = ctx;
    if (tap->hold && tap->held_n < FLY_TEST_HELD_MAX && len <= NS_PKT) {
        ++tap->held_n;
        return (int)len;
    }
    return simnet_send(&tap->end, addr, port, data, len);
}

static int fly_test_recv(void *ctx, void *data, size_t cap, uint8_t addr[4], uint16_t *port)
{
    struct fly_test_tap *tap = ctx;
    return simnet_recv(&tap->end, data, cap, addr, port);
}

struct fly_test_sink {
    uint32_t count;
    uint8_t last[32];
};

static void fly_test_collect(void *user, const uint8_t *payload, size_t len)
{
    struct fly_test_sink *sink = user;
    ++sink->count;
    memcpy(sink->last, payload, len < sizeof sink->last ? len : sizeof sink->last);
}

struct fly_test_world {
    struct ns net;
    clock_iface_t clock;
    struct fly_test_tap tap[2];
    struct fly_test_sink sink[2];
    struct directlink_addr host[2];
};

static void fly_test_world_init(struct fly_test_world *w)
{
    ns_init(&w->net, 961, 0);
    w->clock = simnet_clock(&w->net);
    for (unsigned i = 0; i < 2; ++i) {
        w->host[i] = ns_ip4(45, 10, 100, (uint8_t)(10 + 10 * i), 5000);
        w->tap[i].end = (struct simnet_end){
            .net = &w->net, .node = ns_add_public(&w->net, w->host[i], 20),
        };
    }
}

struct fly_test_peer {
    struct fly_direct_session session;
    struct fly_test_world *world;
    struct fly_test_peer *peer;
    struct directlink_policy policy;
    uint8_t id[32], offer[DIRECTLINK_OFFER_MAX_BYTES];
    size_t offer_len;
    unsigned handoffs, offers;
    int who;
    int64_t ttl;
    bool approved;
};

struct fly_test_pair {
    struct fly_test_world world;
    struct fly_test_peer end[2];
};

static void fly_test_read(void *ctx, uint64_t match, struct fly_route_match *out,
                     struct directlink_policy *remote, unsigned *available)
{
    struct fly_test_peer *e = ctx;
    if (match != 19)
        return;
    *out = (struct fly_route_match){
        .policy = e->policy, .match_active = true, .approved_available = e->approved,
        .direct_supported = true, .peer = {.paired = true, .scope = DIRECTLINK_SCOPE_INTRA_FLEET},
    };
    memcpy(out->peer.identity, e->peer->id, 32);
    *remote = e->peer->policy;
    *available = DIRECTLINK_PATH_WAN;
}

static bool fly_test_handoff(void *ctx, uint64_t match, const uint8_t *id,
                        struct fly_direct_handoff *out)
{
    struct fly_test_peer *e = ctx;
    if (match != 19)
        return false;
    unsigned n = ++e->handoffs;
    *out = (struct fly_direct_handoff){
        .handshake_len = FLY_TEST_SECRET_LEN, .scope = DIRECTLINK_SCOPE_INTRA_FLEET,
        .local_policy = e->policy, .peer_policy = e->peer->policy, .candidate_count = 1,
        .candidate = {{.kind = DIRECTLINK_CANDIDATE_HOST, .addr = e->world->host[e->who]}},
        .deadline_ms = e->world->net.now_ms + e->ttl,
    };
    memcpy(out->local_id, e->id, 32);
    memcpy(out->peer_id, e->peer->id, 32);
    memset(out->attempt_id, (int)n, sizeof out->attempt_id);
    memset(out->handshake_secret, (int)(0x35 + n), FLY_TEST_SECRET_LEN);
    memset(out->pairing_secret, 0x41, sizeof out->pairing_secret);
    return !id || memcmp(id, out->attempt_id, sizeof out->attempt_id) == 0;
}

static bool fly_test_offer(void *ctx, uint64_t match, const uint8_t peer_id[32],
                      const uint8_t *bytes, size_t len)
{
    struct fly_test_peer *e = ctx;
    if (match != 19 || memcmp(peer_id, e->peer->id, 32) != 0 || len > sizeof e->offer)
        return false;
    memcpy(e->offer, bytes, len);
    e->offer_len = len;
    e->offers++;
    return true;
}

static bool fly_test_pair_init(struct fly_test_pair *p, int64_t ttl)
{
    memset(p, 0, sizeof *p);
    fly_test_world_init(&p->world);
    for (int i = 0; i < 2; i++) {
        struct fly_test_peer *e = &p->end[i];
        e->world = &p->world;
        e->who = i;
        e->peer = &p->end[1 - i];
        e->approved = true;
        e->ttl = ttl;
        e->policy.network = DIRECTLINK_NETWORK_WAN;
        e->policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_DIRECT_ALLOWED;
        memset(e->id, 0x51 + i, sizeof e->id);
        struct fly_direct_session_owner owner = {
            .ctx = e, .read = fly_test_read, .handoff = fly_test_handoff, .transmit_offer = fly_test_offer,
            .net = {.send = fly_test_send, .recv = fly_test_recv, .ctx = &p->world.tap[i]},
            .clock = &p->world.clock,
        };
        if (!fly_direct_session_init(&e->session, &owner, 19, i == 0))
            return false;
    }
    return true;
}

static enum directlink_status fly_test_deliver_offer(struct fly_test_peer *from)
{
    return fly_direct_session_on_offer(&from->peer->session, from->id,
                                       from->offer, from->offer_len);
}

static bool fly_test_exchange(struct fly_test_pair *p)
{
    (void)fly_direct_session_step(&p->end[1].session, true);
    (void)fly_direct_session_step(&p->end[0].session, true);
    return fly_test_deliver_offer(&p->end[0]) == DIRECTLINK_OK &&
           fly_test_deliver_offer(&p->end[1]) == DIRECTLINK_OK;
}

static bool fly_test_clean(const struct fly_direct_session *s)
{
    static const struct fly_direct_handoff zero_handoff;
    static const uint8_t zero_key[32];
    return memcmp(&s->handoff, &zero_handoff, sizeof zero_handoff) == 0 &&
           !s->channel.link.open && !s->waiting && !s->have_offer &&
           memcmp(s->channel.material, zero_key, sizeof zero_key) == 0 &&
           memcmp(s->channel.punch.cfg.key, zero_key, sizeof zero_key) == 0;
}

static void fly_test_tick(struct fly_test_pair *p)
{
    for (int i = 0; i < 2; i++) {
        struct fly_direct_session *s = &p->end[i].session;
        (void)fly_direct_session_step(s, true);
        (void)fly_direct_session_poll(s, fly_test_collect, &p->world.sink[i]);
    }
    ns_advance(&p->world.net, p->world.net.now_ms + FLY_TEST_STEP_MS);
}

static bool fly_test_await_confirmation(struct fly_test_pair *p, bool *saw_confirming)
{
    for (unsigned tick = 0; tick < 100; tick++) {
        unsigned confirmed = 0;
        for (int i = 0; i < 2; i++) {
            struct fly_direct_session *s = &p->end[i].session;
            if (s->channel.state == DIRECTLINK_CHANNEL_OPEN) {
                confirmed += s->status.route.active == FLY_ROUTE_DIRECT;
            } else {
                *saw_confirming |= s->channel.state == DIRECTLINK_CHANNEL_CONFIRMING;
                if (s->status.route.active != FLY_ROUTE_APPROVED ||
                    fly_direct_session_send(s, (const uint8_t *)"early", 5) !=
                        DIRECTLINK_CHANNEL_NOT_OPEN)
                    return false;
            }
        }
        if (confirmed == 2)
            return true;
        fly_test_tick(p);
    }
    return false;
}

static int dlc_case_flyover_play(void)
{
    int failures = 0;
    struct fly_test_pair *p = malloc(sizeof *p);
    TEST_CASE("Flyover selects confirmed direct data and withdraws during play") {
        ASSERT(p != NULL);
        ASSERT(fly_test_pair_init(p, 1500));
        ASSERT(fly_test_exchange(p));
        ASSERT_EQ(fly_test_deliver_offer(&p->end[1]), DIRECTLINK_ERR_REPLAY);
        ASSERT_EQ(fly_test_deliver_offer(&p->end[0]), DIRECTLINK_ERR_REPLAY);
        fly_test_tick(p);
        struct fly_direct_session *a = &p->end[0].session, *b = &p->end[1].session;
        ASSERT_EQ(a->channel.state, DIRECTLINK_CHANNEL_PUNCHING);
        static const uint8_t zero_secret[DIRECTLINK_CHANNEL_HANDSHAKE_MAX];
        ASSERT(memcmp(a->handoff.handshake_secret, zero_secret, sizeof zero_secret) == 0);
        bool saw_confirming = false;
        ASSERT(fly_test_await_confirmation(p, &saw_confirming));
        ASSERT(saw_confirming);
        ASSERT_EQ(fly_direct_session_send(a, (const uint8_t *)"input", 5),
                  DIRECTLINK_CHANNEL_OK);
        ns_advance(&p->world.net, p->world.net.now_ms + 100);
        ASSERT_EQ(fly_direct_session_poll(b, fly_test_collect, &p->world.sink[1]), 1u);
        ASSERT_EQ(p->world.sink[1].count, 1u);
        ASSERT(memcmp(p->world.sink[1].last, "input", 5) == 0);

        p->end[0].policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_OFF;
        uint32_t sent = p->world.tap[0].end.sent;
        ASSERT_EQ(fly_direct_session_send(a, (const uint8_t *)"input", 5),
                  DIRECTLINK_CHANNEL_NOT_OPEN);
        ASSERT_EQ(fly_direct_session_poll(b, fly_test_collect, &p->world.sink[1]), 0u);
        ASSERT_EQ(p->world.tap[0].end.sent, sent);
        ASSERT(fly_test_clean(a) && fly_test_clean(b));
        struct fly_direct_session_status status = fly_direct_session_status(a);
        ASSERT_EQ(status.route.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(status.route_changes, 3u);
        ASSERT_EQ(status.continuity_breaks, 0u);

        p->end[0].approved = false;
        status = fly_direct_session_step(a, true);
        ASSERT_EQ(status.route.active, FLY_ROUTE_DISCONNECTED);
        ASSERT_EQ(status.continuity_breaks, 1u);
        fly_direct_session_close(a);
        fly_direct_session_close(b);
        ASSERT(fly_test_clean(a) && fly_test_clean(b));
    } TEST_END;
    free(p);
    return failures;
}

static int dlc_case_flyover_offer_admission(void)
{
    int failures = 0;
    struct fly_test_pair *p = malloc(sizeof *p);
    TEST_CASE("Flyover authenticates each offer and refuses scope changes") {
        ASSERT(p != NULL);
        ASSERT(fly_test_pair_init(p, 1500));
        struct fly_test_peer *a = &p->end[0], *b = &p->end[1];
        (void)fly_direct_session_step(&b->session, true);
        (void)fly_direct_session_step(&a->session, true);
        ASSERT_EQ(a->offers, 1u);
        const uint8_t no_peer[32] = {0};
        ASSERT_EQ(fly_direct_session_on_offer(&b->session, no_peer, a->offer, a->offer_len),
                  DIRECTLINK_ERR_ARGUMENT);
        ASSERT_EQ(fly_direct_session_on_offer(&b->session, b->id, a->offer, a->offer_len),
                  DIRECTLINK_ERR_ARGUMENT);
        a->offer[1] = DIRECTLINK_SCOPE_INTER_FLEET;
        ASSERT_EQ(fly_test_deliver_offer(a), DIRECTLINK_ERR_SCOPE);
        a->offer[1] = DIRECTLINK_SCOPE_INTRA_FLEET;
        ASSERT_EQ(b->handoffs, 0u);
        ASSERT_EQ(fly_test_deliver_offer(a), DIRECTLINK_OK);
        ASSERT_EQ(b->handoffs, 1u);
        ASSERT_EQ(fly_test_deliver_offer(a), DIRECTLINK_ERR_REPLAY);

        ASSERT(a->session.handoff.handshake_secret[0] != 0);
        struct fly_direct_session_status status = fly_direct_session_step(&a->session, false);
        ASSERT_EQ(status.route.active, FLY_ROUTE_APPROVED);
        ASSERT(fly_test_clean(&a->session));
        ASSERT_EQ(fly_test_deliver_offer(b), DIRECTLINK_ERR_POLICY);
        ASSERT_EQ(p->world.tap[0].end.sent, 0u);
        fly_direct_session_close(&a->session);
        fly_direct_session_close(&b->session);
        ASSERT(fly_test_clean(&b->session));
    } TEST_END;
    free(p);
    return failures;
}

static int dlc_case_flyover_confirm_and_receive(void)
{
    int failures = 0;
    struct fly_test_pair *p = malloc(sizeof *p);
    TEST_CASE("Flyover delivers input queued behind the final confirmation") {
        ASSERT(p != NULL);
        ASSERT(fly_test_pair_init(p, 1500));
        ASSERT(fly_test_exchange(p));
        struct fly_direct_session *a = &p->end[0].session, *b = &p->end[1].session;
        while (b->channel.state != DIRECTLINK_CHANNEL_CONFIRMING && p->world.net.now_ms < 200)
            fly_test_tick(p);
        ASSERT_EQ(b->channel.state, DIRECTLINK_CHANNEL_CONFIRMING);
        ns_advance(&p->world.net, p->world.net.now_ms + 100);
        (void)fly_direct_session_poll(a, fly_test_collect, &p->world.sink[0]);
        ASSERT_EQ(a->status.route.active, FLY_ROUTE_DIRECT);
        ASSERT_EQ(b->status.route.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(fly_direct_session_send(a, (const uint8_t *)"input", 5),
                  DIRECTLINK_CHANNEL_OK);
        ns_advance(&p->world.net, p->world.net.now_ms + 100);
        (void)fly_direct_session_step(b, true);
        ASSERT_EQ(fly_direct_session_poll(b, fly_test_collect, &p->world.sink[1]), 1u);
        ASSERT_EQ(b->status.route.active, FLY_ROUTE_DIRECT);
        ASSERT_EQ(p->world.sink[1].count, 1u);
        ASSERT(memcmp(p->world.sink[1].last, "input", 5) == 0);
        fly_direct_session_close(a);
        fly_direct_session_close(b);
    } TEST_END;
    free(p);
    return failures;
}

static int dlc_case_flyover_setup_withdraw(enum directlink_channel_state phase)
{
    int failures = 0;
    struct fly_test_pair *p = malloc(sizeof *p);
    TEST_CASE("Flyover revokes in-flight probes or confirmations before UDP output") {
        ASSERT(p != NULL);
        ASSERT(fly_test_pair_init(p, 1500));
        ASSERT(fly_test_exchange(p));
        struct fly_direct_session *a = &p->end[0].session;
        while (a->channel.state != phase && p->world.net.now_ms < 200)
            fly_test_tick(p);
        ASSERT_EQ(a->channel.state, phase);
        ASSERT_EQ(a->status.route.active, FLY_ROUTE_APPROVED);
        uint32_t sent = p->world.tap[0].end.sent;
        p->end[0].policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_OFF;
        for (unsigned i = 0; i < 20; i++)
            fly_test_tick(p);
        ASSERT_EQ(a->status.route.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(a->status.continuity_breaks, 0u);
        ASSERT_EQ(p->world.tap[0].end.sent, sent);
        ASSERT_EQ(p->end[0].offers, 1u);
        ASSERT(fly_test_clean(a));
        fly_direct_session_close(a);
        fly_direct_session_close(&p->end[1].session);
    } TEST_END;
    free(p);
    return failures;
}

static int dlc_case_flyover_timeout(void)
{
    int failures = 0;
    struct fly_test_pair *p = malloc(sizeof *p);
    TEST_CASE("Flyover stops at the attempt deadline and bounds fresh retries") {
        ASSERT(p != NULL);
        ASSERT(fly_test_pair_init(p, 100));
        struct fly_test_peer *a = &p->end[0], *b = &p->end[1];
        p->world.tap[0].hold = true;
        p->world.tap[1].hold = true;
        (void)fly_direct_session_step(&a->session, true);
        (void)fly_direct_session_step(&b->session, true);
        ns_advance(&p->world.net, 30);
        ASSERT_EQ(fly_test_deliver_offer(a), DIRECTLINK_OK);
        ASSERT_EQ(fly_test_deliver_offer(b), DIRECTLINK_OK);
        fly_test_tick(p);
        ASSERT_EQ(a->session.channel.state, DIRECTLINK_CHANNEL_PUNCHING);
        ns_advance(&p->world.net, 100);
        size_t sent = p->world.tap[0].held_n;
        (void)fly_direct_session_step(&a->session, true);
        ASSERT_EQ(a->session.status.route.active, FLY_ROUTE_APPROVED);
        ASSERT(fly_test_clean(&a->session));
        ASSERT_EQ(p->world.tap[0].held_n, sent);
        ASSERT_EQ(b->session.channel.state, DIRECTLINK_CHANNEL_PUNCHING);
        uint8_t old[DIRECTLINK_OFFER_MAX_BYTES];
        size_t old_len = a->offer_len;
        memcpy(old, a->offer, old_len);
        ASSERT(fly_test_exchange(p));
        ASSERT_EQ(fly_direct_session_on_offer(&b->session, a->id, old, old_len),
                  DIRECTLINK_ERR_REPLAY);
        ASSERT_EQ(a->offers, 2u);
        ASSERT_EQ(b->offers, 2u);
        for (unsigned i = 0; i < 100; i++)
            fly_test_tick(p);
        ASSERT(fly_test_clean(&a->session) && fly_test_clean(&b->session));
        ASSERT_EQ(a->session.status.route.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(a->session.status.continuity_breaks, 0u);
        ASSERT_EQ(a->handoffs, FLY_DIRECT_MAX_ATTEMPTS);
        ASSERT_EQ(b->handoffs, FLY_DIRECT_MAX_ATTEMPTS);
        ASSERT_EQ(a->offers, FLY_DIRECT_MAX_ATTEMPTS);
        ASSERT_EQ(b->offers, FLY_DIRECT_MAX_ATTEMPTS);
        fly_direct_session_close(&a->session);
        fly_direct_session_close(&b->session);
    } TEST_END;
    free(p);
    return failures;
}

/* Match replay and route asymmetry fixtures recovered from Flyover C03. */
/* In-process loopback. Each accepted send moves the shared clock one
 * millisecond, so a ping and its pong are a 2 ms round trip. */
#define FLY_TEST_LOOP_CAP 8u

struct fly_test_ticks {
    int64_t ns;
};

struct fly_test_loop_slot {
    uint8_t bytes[GAMELINK_MAX_DATAGRAM];
    size_t len;
    uint8_t addr[4];
    uint16_t port;
};

struct fly_test_loop_q {
    struct fly_test_loop_slot slot[FLY_TEST_LOOP_CAP];
    size_t head;
    size_t count;
};

struct fly_test_loop_end {
    struct fly_test_loop_q *rx;
    struct fly_test_loop_q *tx;
    struct fly_test_ticks *clock;
    uint8_t self_addr[4];
    uint16_t self_port;
    bool blackhole;
};

static int64_t fly_test_ticks_ns(void *self)
{
    return ((struct fly_test_ticks *)self)->ns;
}

static int64_t fly_test_ticks_wall(void *self)
{
    return ((struct fly_test_ticks *)self)->ns / INT64_C(1000000);
}

static int fly_test_loop_send(void *ctx, const uint8_t addr[4], uint16_t port,
                           const void *data, size_t len)
{
    struct fly_test_loop_end *end = ctx;
    struct fly_test_loop_q *q;
    struct fly_test_loop_slot *slot;
    (void)addr;
    (void)port;
    if (!end || !end->tx || !data || len > GAMELINK_MAX_DATAGRAM ||
        len > (size_t)INT_MAX)
        return -1;
    if (end->clock)
        end->clock->ns += INT64_C(1000000);
    if (end->blackhole)
        return (int)len;
    q = end->tx;
    if (q->count >= FLY_TEST_LOOP_CAP)
        return -1;
    slot = &q->slot[(q->head + q->count) % FLY_TEST_LOOP_CAP];
    memcpy(slot->bytes, data, len);
    slot->len = len;
    memcpy(slot->addr, end->self_addr, sizeof slot->addr);
    slot->port = end->self_port;
    q->count++;
    return (int)len;
}

static int fly_test_loop_recv(void *ctx, void *data, size_t cap, uint8_t addr[4],
                           uint16_t *port)
{
    struct fly_test_loop_end *end = ctx;
    struct fly_test_loop_q *q;
    struct fly_test_loop_slot *slot;
    size_t n;
    if (!end || !end->rx || !data || !addr || !port)
        return 0;
    q = end->rx;
    if (q->count == 0u)
        return 0;
    slot = &q->slot[q->head];
    n = slot->len;
    if (n > cap)
        return 0;
    memcpy(data, slot->bytes, n);
    memcpy(addr, slot->addr, sizeof slot->addr);
    *port = slot->port;
    q->head = (q->head + 1u) % FLY_TEST_LOOP_CAP;
    q->count--;
    return (int)n;
}

enum { FLY_TEST_REPLAY_MATCH = 29, FLY_TEST_REPLAY_EPOCH = 59, FLY_TEST_REPLAY_DIRECT_PORT = 6200 };

struct fly_test_replay_peer {
    struct fly_game_bridge bridge;
    struct fly_game_link paired_link;
    struct fly_direct_session direct;
    struct fly_test_loop_end link[2];
    struct fly_test_replay_peer *other;
    const clock_iface_t *clock;
    uint8_t id[32], offer[DIRECTLINK_OFFER_MAX_BYTES];
    size_t offer_len, budget_reads[2];
    unsigned seat;
    uint64_t key_epoch;
    bool opted_in, handed_off;
    size_t direct_budget;
    uint64_t digest;
};

struct fly_test_replay_pair {
    struct fly_test_replay_peer peer[2];
    struct fly_test_loop_q queues[2][2];
    struct fly_test_ticks time;
    clock_iface_t clock;
};

static struct directlink_policy fly_test_replay_policy(const struct fly_test_replay_peer *peer)
{
    struct directlink_policy policy = {.network = DIRECTLINK_NETWORK_LAN};
    if (peer->opted_in)
        policy.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_DIRECT_ALLOWED;
    return policy;
}

static void fly_test_replay_consent(void *ctx, uint64_t match, struct fly_route_match *out,
    struct directlink_policy *peer_policy, unsigned *available)
{
    const struct fly_test_replay_peer *p = ctx;
    if (match != FLY_TEST_REPLAY_MATCH)
        return;
    *out = (struct fly_route_match){
        .match_active = true, .approved_available = true, .direct_supported = true,
        .policy = fly_test_replay_policy(p),
        .peer = {.paired = true, .scope = DIRECTLINK_SCOPE_INTRA_FLEET},
    };
    memcpy(out->peer.identity, p->other->id, sizeof out->peer.identity);
    *peer_policy = fly_test_replay_policy(p->other);
    *available = DIRECTLINK_PATH_LAN;
}

static bool fly_test_replay_direct_handoff(void *ctx, uint64_t match, const uint8_t *id,
    struct fly_direct_handoff *out)
{
    struct fly_test_replay_peer *p = ctx;
    if (match != FLY_TEST_REPLAY_MATCH || p->handed_off)
        return false;
    p->handed_off = true;
    const struct fly_test_loop_end *direct = &p->link[1];
    *out = (struct fly_direct_handoff){
        .attempt_id = {7}, .handshake_len = 32, .handshake_secret = {8},
        .pairing_secret = {9}, .scope = DIRECTLINK_SCOPE_INTRA_FLEET,
        .local_policy = fly_test_replay_policy(p), .peer_policy = fly_test_replay_policy(p->other),
        .candidate_count = 1,
        .candidate = {{.kind = DIRECTLINK_CANDIDATE_HOST,
                       .addr = {.family = DIRECTLINK_V4, .port = direct->self_port}}},
        .deadline_ms = fly_test_ticks_wall(p->clock->self) + 2000,
    };
    memcpy(out->candidate[0].addr.ip, direct->self_addr, sizeof direct->self_addr);
    memcpy(out->local_id, p->id, sizeof out->local_id);
    memcpy(out->peer_id, p->other->id, sizeof out->peer_id);
    return !id || memcmp(out->attempt_id, id, sizeof out->attempt_id) == 0;
}

static bool fly_test_replay_offer(void *ctx, uint64_t match, const uint8_t peer_id[32],
    const uint8_t *bytes, size_t len)
{
    struct fly_test_replay_peer *p = ctx;
    if (match != FLY_TEST_REPLAY_MATCH || memcmp(peer_id, p->other->id, 32) || len > sizeof p->offer)
        return false;
    memcpy(p->offer, bytes, len);
    p->offer_len = len;
    return true;
}

static bool fly_test_replay_pair_handoff(void *ctx, struct fly_game_link_handoff *out)
{
    const struct fly_test_replay_peer *p = ctx;
    *out = (struct fly_game_link_handoff){
        .material = {10}, .key_epoch = p->key_epoch,
        .role = p->seat ? FLY_GAME_LINK_JOINER : FLY_GAME_LINK_HOST,
        .peer_port = p->other->link[0].self_port,
    };
    memcpy(out->peer_addr, p->other->link[0].self_addr, sizeof out->peer_addr);
    return true;
}

static size_t fly_test_replay_budget(void *ctx, const uint8_t addr[4], uint16_t port)
{
    struct fly_test_replay_peer *p = ctx;
    (void)addr;
    bool direct = port >= FLY_TEST_REPLAY_DIRECT_PORT;
    ++p->budget_reads[direct];
    return direct ? p->direct_budget : 480;
}

static struct gamelink_ops fly_test_replay_net(struct fly_test_loop_end *end)
{
    return (struct gamelink_ops){.send = fly_test_loop_send, .recv = fly_test_loop_recv, .ctx = end};
}

static bool fly_test_replay_open(struct fly_test_replay_peer *p)
{
    const struct fly_game_link_owner paired_owner = {
        .ctx = p, .handoff = fly_test_replay_pair_handoff, .udp_payload_limit = fly_test_replay_budget,
        .clock = p->clock, .net = fly_test_replay_net(&p->link[0]),
    };
    const struct fly_direct_session_owner direct_owner = {
        .ctx = p, .read = fly_test_replay_consent, .handoff = fly_test_replay_direct_handoff,
        .transmit_offer = fly_test_replay_offer, .clock = p->clock, .net = fly_test_replay_net(&p->link[1]),
    };
    const struct mesh_game_event match = {
        .handle = FLY_TEST_REPLAY_MATCH, .frame.kind = MESH_GAME_KIND_MATCH_OPEN,
        .frame.body.match_open = {.seed = 123, .airships = 2},
    };
    return fly_game_link_open(&p->paired_link, &paired_owner) == FLY_GAME_LINK_OK &&
        fly_direct_session_init(&p->direct, &direct_owner, FLY_TEST_REPLAY_MATCH, p->seat == 0) &&
        fly_game_bridge_open(&p->bridge, &match, &p->paired_link, FLY_TEST_REPLAY_EPOCH, (uint8_t)p->seat, 0) &&
        fly_game_bridge_enable_routes(&p->bridge, &p->direct);
}

static void fly_test_replay_init(struct fly_test_replay_pair *r, uint64_t key_epoch)
{
    r->clock = (clock_iface_t){
        .now_monotonic_ns = fly_test_ticks_ns, .now_wall_ms = fly_test_ticks_wall, .self = &r->time,
    };
    for (unsigned i = 0; i < 2; ++i) {
        struct fly_test_replay_peer *p = &r->peer[i];
        p->seat = i;
        p->key_epoch = key_epoch;
        p->direct_budget = 720;
        p->id[0] = (uint8_t)(i + 1);
        p->clock = &r->clock;
        p->other = &r->peer[1 - i];
        for (unsigned path = 0; path < 2; ++path) {
            p->link[path] = (struct fly_test_loop_end){
                .rx = &r->queues[path][i], .tx = &r->queues[path][1 - i],
                .self_addr = {10, 1, (uint8_t)path, (uint8_t)(i + 1)},
                .self_port = (uint16_t)((path ? FLY_TEST_REPLAY_DIRECT_PORT : 6100) + i),
            };
        }
    }
}

static struct fly_bridge_record fly_test_replay_record(uint8_t version, uint8_t kind, uint32_t epoch,
    uint32_t tick, const uint8_t *body, uint16_t len)
{
    struct fly_bridge_record out = {0};
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out.bytes, sizeof out.bytes);
    zcl_codec_write_u8(&w, version);
    zcl_codec_write_u8(&w, kind);
    zcl_codec_write_u16le(&w, len);
    zcl_codec_write_u32le(&w, epoch);
    zcl_codec_write_u32le(&w, tick);
    zcl_codec_write_bytes(&w, body, len);
    (void)zcl_codec_writer_finish(&w, &out.len);
    return out;
}

static struct fly_bridge_record fly_test_replay_exchange(struct fly_test_replay_peer *p,
    struct fly_bridge_record request)
{
    struct fly_bridge_record reply;
    fly_game_bridge_exchange(&p->bridge, request.bytes, request.len, &reply);
    return reply;
}

static bool fly_test_replay_status_is(struct fly_bridge_record reply, enum fly_bridge_status status)
{
    return reply.len == FLY_BRIDGE_HEADER + 1 && reply.bytes[1] == FLY_BRIDGE_STATUS &&
        reply.bytes[FLY_BRIDGE_HEADER] == status;
}

static bool fly_test_replay_join(struct fly_test_replay_pair *r)
{
    const uint8_t version = FLY_BRIDGE_MATCH_VERSION;
    for (unsigned i = 0; i < 2; ++i) {
        if (!fly_test_replay_status_is(fly_test_replay_exchange(&r->peer[i],
                fly_test_replay_record(0, FLY_BRIDGE_HELLO, 0, 0, &version, 1)), FLY_BRIDGE_OK))
            return false;
    }
    for (unsigned turn = 0; turn < 3; ++turn) {
        for (unsigned i = 0; i < 2; ++i) {
            if (r->peer[i].bridge.joined)
                continue;
            const uint8_t body[5] = {(uint8_t)(i + 1), 1};
            (void)fly_test_replay_exchange(&r->peer[i],
                fly_test_replay_record(version, FLY_BRIDGE_JOIN, 0, 0, body, sizeof body));
        }
    }
    return r->peer[0].bridge.joined && r->peer[1].bridge.joined;
}

static bool fly_test_replay_start(struct fly_test_replay_pair *r, uint64_t key_epoch)
{
    fly_test_replay_init(r, key_epoch);
    return fly_test_replay_open(&r->peer[0]) && fly_test_replay_open(&r->peer[1]) && fly_test_replay_join(r);
}

static bool fly_test_replay_tick(struct fly_test_replay_pair *r, int64_t ms)
{
    r->time.ns += ms * INT64_C(1000000);
    for (unsigned i = 0; i < 2; ++i)
        fly_game_bridge_tick(&r->peer[i].bridge);
    for (unsigned i = 0; i < 2; ++i) {
        struct fly_test_replay_peer *p = &r->peer[i];
        if (!p->offer_len)
            continue;
        if (fly_direct_session_on_offer(&p->other->direct, p->id, p->offer, p->offer_len)
                != DIRECTLINK_OK)
            return false;
        p->offer_len = 0;
    }
    return true;
}

static uint8_t fly_test_replay_action(unsigned pilot, uint32_t tick)
{
    return (uint8_t)(3 + tick * 9 + pilot * 7);
}

static bool fly_test_replay_submit_input(struct fly_test_replay_pair *r, uint32_t tick)
{
    for (unsigned i = 0; i < 2; ++i) {
        const uint8_t actions[8] = {fly_test_replay_action(i, tick)};
        if (!fly_test_replay_status_is(fly_test_replay_exchange(&r->peer[i], fly_test_replay_record(FLY_BRIDGE_MATCH_VERSION,
                FLY_BRIDGE_INPUT, FLY_TEST_REPLAY_EPOCH, tick, actions, sizeof actions)), FLY_BRIDGE_OK))
            return false;
    }
    return true;
}

static struct fly_bridge_record fly_test_replay_read(struct fly_test_replay_peer *p)
{
    return fly_test_replay_exchange(p, fly_test_replay_record(FLY_BRIDGE_MATCH_VERSION,
                                            FLY_BRIDGE_STATUS, 0, 0, NULL, 0));
}

static bool fly_test_replay_apply_input(struct fly_test_replay_peer *p, uint32_t tick)
{
    struct fly_bridge_record reply = fly_test_replay_read(p);
    struct zcl_codec_reader reader;
    uint32_t received_tick;
    uint64_t action;
    if (reply.len != FLY_BRIDGE_HEADER + 8 || reply.bytes[1] != FLY_BRIDGE_REMOTE_INPUT)
        return false;
    zcl_codec_reader_init(&reader, reply.bytes + 8, reply.len - 8);
    if (!zcl_codec_read_u32le(&reader, &received_tick) || received_tick != tick ||
        !zcl_codec_read_u64le(&reader, &action) || action != fly_test_replay_action(1 - p->seat, tick))
        return false;
    uint64_t local = fly_test_replay_action(p->seat, tick);
    uint64_t ordered = p->seat ? action * 256 + local : local * 256 + action;
    p->digest = p->digest * 65599 + ordered;
    return true;
}

static bool fly_test_replay_apply_tick(struct fly_test_replay_pair *r, uint32_t tick)
{
    return fly_test_replay_tick(r, 17) && fly_test_replay_apply_input(&r->peer[0], tick) &&
        fly_test_replay_apply_input(&r->peer[1], tick);
}

static bool fly_test_replay_route_is(const struct fly_test_replay_pair *r, enum fly_route_active route)
{
    return fly_game_bridge_route_status(&r->peer[0].bridge).active == route &&
           fly_game_bridge_route_status(&r->peer[1].bridge).active == route;
}

static bool fly_test_replay_switch_direct(struct fly_test_replay_pair *r)
{
    for (unsigned i = 0; i < 2; ++i) {
        r->peer[i].opted_in = true;
        fly_game_bridge_request_direct(&r->peer[i].bridge, true);
    }
    /* IPC traffic between owner ticks cannot change the active route. */
    (void)fly_test_replay_read(&r->peer[0]);
    if (!fly_test_replay_route_is(r, FLY_ROUTE_APPROVED))
        return false;
    for (unsigned attempt = 0; attempt < 80; ++attempt) {
        if (!fly_test_replay_tick(r, 17))
            return false;
        if (fly_test_replay_route_is(r, FLY_ROUTE_DIRECT) && !r->peer[0].bridge.routes.awaiting_echo &&
            !r->peer[1].bridge.routes.awaiting_echo)
            return true;
    }
    return false;
}

static bool fly_test_replay_hold(struct fly_test_replay_peer *host, struct fly_bridge_record request,
    struct fly_test_loop_slot *old)
{
    struct fly_test_loop_q *q = host->link[0].tx;
    if (fly_route_switch_send(&host->bridge.routes, request.bytes, request.len) != GAMELINK_OK)
        return false;
    --q->count;
    *old = q->slot[(q->head + q->count) % FLY_TEST_LOOP_CAP];
    return true;
}

static bool fly_test_replay_take_old(struct fly_test_replay_peer *host, struct fly_test_loop_slot old[2])
{
    /* The old pose has a later tick than the replacement. The delayed final
     * carries an incompatible result and a true ACK. */
    const uint8_t pose = 0xde, final[17] = {1, 99};
    return fly_test_replay_hold(host, fly_test_replay_record(FLY_BRIDGE_MATCH_VERSION, FLY_BRIDGE_SNAPSHOT,
                          FLY_TEST_REPLAY_EPOCH, 2, &pose, 1), &old[0]) &&
           fly_test_replay_hold(host, fly_test_replay_record(FLY_BRIDGE_MATCH_VERSION, FLY_BRIDGE_FINAL,
                          FLY_TEST_REPLAY_EPOCH, 2, final, sizeof final), &old[1]);
}

static bool fly_test_replay_current_pose(struct fly_test_replay_pair *r)
{
    const uint8_t pose = 0x31;
    struct fly_bridge_record sent = fly_test_replay_exchange(&r->peer[0], fly_test_replay_record(
        FLY_BRIDGE_MATCH_VERSION, FLY_BRIDGE_SNAPSHOT, FLY_TEST_REPLAY_EPOCH, 1, &pose, 1));
    struct fly_bridge_record seen = fly_test_replay_read(&r->peer[1]);
    return fly_test_replay_status_is(sent, FLY_BRIDGE_OK) &&
        seen.len == FLY_BRIDGE_HEADER + 1 && seen.bytes[1] == FLY_BRIDGE_SNAPSHOT &&
        seen.bytes[FLY_BRIDGE_HEADER] == pose;
}

static void fly_test_replay_expire_time(struct fly_test_replay_pair *r)
{
    int64_t timeout = r->peer[0].direct.channel.keepalive_ms * DIRECTLINK_CHANNEL_DEAD_INTERVALS;
    r->time.ns += (timeout + 1) * INT64_C(1000000);
}

static bool fly_test_replay_timeout(struct fly_test_replay_pair *r, struct fly_test_loop_slot *premature)
{
    for (unsigned i = 0; i < 2; ++i)
        r->peer[i].link[1].blackhole = true;
    if (!fly_test_replay_submit_input(r, 2) || !fly_test_replay_tick(r, 17) ||
        !fly_test_replay_route_is(r, FLY_ROUTE_DIRECT))
        return false;
    /* Only the host crosses the boundary first. This paired datagram has a
     * fresh sequence, but its echo precedes the joiner's fallback. */
    fly_test_replay_expire_time(r);
    struct fly_test_replay_peer *host = &r->peer[0];
    fly_game_bridge_tick(&host->bridge);
    const uint8_t final[17] = {1, 101};
    return fly_game_bridge_route_status(&host->bridge).active == FLY_ROUTE_APPROVED &&
        fly_test_replay_hold(host, fly_test_replay_record(FLY_BRIDGE_MATCH_VERSION, FLY_BRIDGE_FINAL,
                                       FLY_TEST_REPLAY_EPOCH, 2, final, sizeof final), premature);
}

static bool fly_test_replay_deliver_old(struct fly_test_replay_pair *r, const struct fly_test_loop_slot old[3])
{
    struct fly_test_loop_q *q = r->peer[1].link[0].rx;
    if (q->count > FLY_TEST_LOOP_CAP - 3)
        return false;
    q->head = (q->head + FLY_TEST_LOOP_CAP - 3) % FLY_TEST_LOOP_CAP;
    for (size_t i = 0; i < 3; ++i)
        q->slot[(q->head + i) % FLY_TEST_LOOP_CAP] = old[i];
    q->count += 3;
    for (unsigned i = 0; i < 4; ++i) {
        if (!fly_test_replay_tick(r, 17))
            return false;
    }
    const struct fly_game_bridge *joiner = &r->peer[1].bridge;
    if (joiner->remote_final.present || joiner->final_ack) {
        test_note("delayed paired FINAL or its ACK reached the match before the route echo");
        return false;
    }
    return fly_test_replay_route_is(r, FLY_ROUTE_APPROVED) &&
        fly_test_replay_apply_tick(r, 2) && joiner->pose_tick == 1;
}

static bool fly_test_replay_submit_final(struct fly_test_replay_peer *p)
{
    uint8_t body[16];
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, body, sizeof body);
    zcl_codec_write_u32le(&w, 1);
    zcl_codec_write_u32le(&w, 0);
    zcl_codec_write_u64le(&w, p->digest);
    return fly_test_replay_status_is(fly_test_replay_exchange(p, fly_test_replay_record(FLY_BRIDGE_MATCH_VERSION,
        FLY_BRIDGE_FINAL, FLY_TEST_REPLAY_EPOCH, 2, body, sizeof body)), FLY_BRIDGE_OK);
}

static bool fly_test_replay_final(struct fly_test_replay_pair *r, struct fly_bridge_record *result)
{
    if (!fly_test_replay_submit_final(&r->peer[0]) || !fly_test_replay_submit_final(&r->peer[1]))
        return false;
    for (unsigned i = 0; i < 8; ++i) {
        if (!fly_test_replay_tick(r, 17))
            return false;
    }
    *result = fly_test_replay_read(&r->peer[0]);
    struct fly_bridge_record other = fly_test_replay_read(&r->peer[1]);
    return result->len == FLY_BRIDGE_HEADER + 16 && result->bytes[1] == FLY_BRIDGE_FINAL &&
        other.len == result->len && memcmp(result->bytes, other.bytes, result->len) == 0 &&
        !fly_test_replay_submit_final(&r->peer[0]) && !fly_test_replay_submit_final(&r->peer[1]);
}

static bool fly_test_replay_run(struct fly_test_replay_pair *r, bool change_route, struct fly_bridge_record *result)
{
    if (!fly_test_replay_start(r, change_route ? 2 : 1) || !fly_test_replay_submit_input(r, 0) ||
        !fly_test_replay_apply_tick(r, 0))
        return false;

    struct fly_test_loop_slot old[3];
    if (change_route && (!fly_test_replay_take_old(&r->peer[0], old) || !fly_test_replay_switch_direct(r)))
        return false;
    if (!fly_test_replay_submit_input(r, 1) || !fly_test_replay_apply_tick(r, 1) || !fly_test_replay_current_pose(r))
        return false;
    if (change_route ? !fly_test_replay_timeout(r, &old[2]) || !fly_test_replay_deliver_old(r, old)
                     : !fly_test_replay_submit_input(r, 2) || !fly_test_replay_apply_tick(r, 2))
        return false;
    return fly_test_replay_final(r, result);
}

static void fly_test_replay_close(struct fly_test_replay_pair *r)
{
    if (!r)
        return;
    for (unsigned i = 0; i < 2; ++i) {
        fly_direct_session_close(&r->peer[i].direct);
        fly_game_link_close(&r->peer[i].paired_link);
    }
    free(r);
}

static int fly_test_match_replay(void)
{
    int failures = 0;
    struct fly_test_replay_pair *clean = calloc(1, sizeof *clean);
    struct fly_test_replay_pair *switched = calloc(1, sizeof *switched);
    TEST_CASE("Flyover replay keeps its confirmed result across direct and paired routes") {
        ASSERT(clean != NULL && switched != NULL);
        struct fly_bridge_record original, recovered;
        ASSERT(fly_test_replay_run(clean, false, &original));
        ASSERT(fly_test_replay_run(switched, true, &recovered));
        ASSERT_EQ(recovered.len, original.len);
        ASSERT(memcmp(recovered.bytes, original.bytes, original.len) == 0);
        struct fly_test_replay_peer *peer = &switched->peer[1];
        struct fly_route_switch_status status = fly_game_bridge_route_status(&peer->bridge);
        ASSERT_EQ(status.switches, 2u);
        ASSERT_EQ(status.active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(peer->bridge.epoch, FLY_TEST_REPLAY_EPOCH);
        ASSERT_EQ(peer->bridge.remote_next, 3u);
        ASSERT_EQ(peer->bridge.pose_tick, 1u);
        ASSERT(peer->budget_reads[1] > 0);
        for (enum fly_route_active route = FLY_ROUTE_APPROVED; route <= FLY_ROUTE_DIRECT; ++route) {
            const struct fly_route_traffic *t = &status.traffic[route];
            printf("Flyover %s: sent=%llu received=%llu stalled_ns=%llu\n",
                route == FLY_ROUTE_DIRECT ? "direct" : "approved",
                (unsigned long long)t->sent_bytes, (unsigned long long)t->received_bytes,
                (unsigned long long)t->stalled_ns);
            ASSERT(t->sent_bytes > 0);
            ASSERT(t->received_bytes > 0);
        }
        ASSERT(status.traffic[FLY_ROUTE_DIRECT].stalled_ns > UINT64_C(1000000000));
    } TEST_END;
    fly_test_replay_close(switched);
    fly_test_replay_close(clean);
    return failures;
}

static int fly_test_match_asymmetric_budget(void)
{
    int failures = 0;
    struct fly_test_replay_pair *r = calloc(1, sizeof *r);
    TEST_CASE("Flyover abandons a confirmed route that only one peer can use") {
        ASSERT(r != NULL);
        struct fly_test_replay_peer *joiner = &r->peer[1];
        ASSERT(fly_test_replay_start(r, 3));
        ASSERT(fly_test_replay_switch_direct(r));
        joiner->direct_budget = 80;
        ASSERT_EQ(fly_game_bridge_route_status(&joiner->bridge).active, FLY_ROUTE_DIRECT);
        ASSERT(fly_test_replay_tick(r, 17));
        ASSERT_EQ(fly_game_bridge_route_status(&joiner->bridge).active, FLY_ROUTE_APPROVED);
        ASSERT_EQ(directlink_channel_state(&joiner->direct.channel), DIRECTLINK_CHANNEL_CLOSED);
        ASSERT(fly_test_replay_tick(r, 17));
        fly_test_replay_expire_time(r);
        ASSERT(fly_test_replay_tick(r, 17));
        ASSERT(fly_test_replay_route_is(r, FLY_ROUTE_APPROVED));
    } TEST_END;
    fly_test_replay_close(r);
    return failures;
}

static int test_fly_direct_cases(void)
{
    int failures = 0;
    failures += dlp_case_fly_route_gate();
    failures += dlp_case_fly_route_status();
    failures += dlp_case_fly_route_revoked();
    failures += dlc_case_flyover_play();
    failures += dlc_case_flyover_offer_admission();
    failures += dlc_case_flyover_confirm_and_receive();
    failures += dlc_case_flyover_setup_withdraw(DIRECTLINK_CHANNEL_PUNCHING);
    failures += dlc_case_flyover_setup_withdraw(DIRECTLINK_CHANNEL_CONFIRMING);
    failures += dlc_case_flyover_timeout();
    failures += fly_test_match_replay();
    failures += fly_test_match_asymmetric_budget();
    return failures;
}
