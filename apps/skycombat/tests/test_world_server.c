/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "sky_combat/world_server.h"

#include "sky_combat/world_aoi.h"
#include "sky_combat/world_flight.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>

enum { FIRST_PORT = 30000, FULL_REQUEST_TICK = 5 };

static const struct world_server_config config = {
    .epoch = 27, .seed = 19, .map_id = 1, .env_warmth = 750, .cookie_key = {1, 2, 3}
};

struct test_peer {
    struct zmw1_packet hello, ack;
    struct zmw1_event events[3];
    struct world_view_snapshot latest, baseline;
    struct zmw1_ping pong;
    uint64_t seq, received_seq;
    uint32_t through, leaves, pongs;
    int32_t self_roll_rate_urads;
    unsigned challenges, acks, initial_events, snapshots;
    struct {
        unsigned ring, hit_n, ko, score_n, respawn, env;
        unsigned order_n;
        uint8_t order[12];
        uint32_t hit_hp[4];
        struct zmw1_event ring_ev, hit_ev, ko_ev, respawn_ev, env_ev, score_ev;
    } play;
};

struct fixture {
    struct test_peer peers[WORLD_ROSTER_MAX_PLAYERS + 1u];
    uint64_t now;
    uint32_t next_tick;
    bool ignore_snapshots;
};

static struct world_endpoint endpoint(unsigned i)
{
    return (struct world_endpoint){.ipv4 = {127, 0, 0, 1}, .port = (uint16_t)(FIRST_PORT + i)};
}

static uint64_t test_now(void *ctx)
{
    return ((struct fixture *)ctx)->now;
}

static void verify_session(struct test_peer *peer, struct zmw1_header header)
{
    assert(header.world_epoch == config.epoch);
    assert(header.session_id == peer->ack.header.session_id);
    assert(header.seq > peer->received_seq);
    peer->received_seq = header.seq;
}

static void receive_view(struct test_peer *peer, const uint8_t *bytes, size_t len)
{
    const struct world_view_snapshot *base = &peer->baseline;
    struct zmw1_rows baseline = {base->entities, base->count};
    struct world_view_snapshot *latest = &peer->latest;
    struct zmw1_packet packet;
    assert(zmw1_decode_snapshot(bytes, len, baseline, &packet,
                                latest->entities, WORLD_AOI_MAX_ROWS, &latest->count)
           == ZNETPLAY_OK);
    verify_session(peer, packet.header);
    const struct zmw1_snapshot_prefix prefix = packet.body.snapshot.prefix;
    assert(prefix.baseline_id == base->snapshot_id);
    assert(prefix.snapshot_id > latest->snapshot_id);
    assert(prefix.self_speed_mms > 0u);
    latest->snapshot_id = prefix.snapshot_id;
    peer->through = prefix.input_through_tick;
    peer->self_roll_rate_urads = prefix.self_roll_rate_urads;
    ++peer->snapshots;
}

static bool is_resync_score(const struct test_peer *peer, struct zmw1_event event)
{
    return event.code == ZMW1_EVENT_TEAM_SCORE && peer->play.env > 0u &&
           event.tick == peer->play.env_ev.tick &&
           event.event_id > peer->play.env_ev.event_id &&
           event.event_id <= peer->play.env_ev.event_id + 2u;
}

static void record_play_order(struct test_peer *peer, struct zmw1_event event)
{
    if (event.code == ZMW1_EVENT_WORLD_ENV || is_resync_score(peer, event)) return;
    if (peer->play.order_n < 12u)
        peer->play.order[peer->play.order_n++] = event.code;
}

static void note_play(struct test_peer *peer, struct zmw1_event event)
{
    record_play_order(peer, event);
    if (event.code == ZMW1_EVENT_RING) {
        ++peer->play.ring;
        peer->play.ring_ev = event;
    } else if (event.code == ZMW1_EVENT_HIT) {
        if (peer->play.hit_n < 4u)
            peer->play.hit_hp[peer->play.hit_n] = event.value;
        ++peer->play.hit_n;
        peer->play.hit_ev = event;
    } else if (event.code == ZMW1_EVENT_KO) {
        ++peer->play.ko;
        peer->play.ko_ev = event;
    } else if (event.code == ZMW1_EVENT_RESPAWN) {
        ++peer->play.respawn;
        peer->play.respawn_ev = event;
    } else if (event.code == ZMW1_EVENT_WORLD_ENV) {
        ++peer->play.env;
        peer->play.env_ev = event;
    } else if (event.code == ZMW1_EVENT_TEAM_SCORE && !is_resync_score(peer, event)) {
        ++peer->play.score_n;
        peer->play.score_ev = event;
    }
}

static void receive_control(struct test_peer *peer, const struct zmw1_packet *packet)
{
    switch (packet->header.kind) {
    case ZMW1_HELLO:
        peer->hello = *packet;
        ++peer->challenges;
        break;
    case ZMW1_JOIN_ACK:
        peer->ack = *packet;
        ++peer->acks;
        if (packet->body.join_ack.status == ZMW1_JOIN_OK)
            verify_session(peer, packet->header);
        break;
    case ZMW1_EVENT:
        verify_session(peer, packet->header);
        if (peer->initial_events < sizeof peer->events / sizeof peer->events[0])
            peer->events[peer->initial_events++] = packet->body.event;
        note_play(peer, packet->body.event);
        break;
    case ZMW1_LEAVE:
        verify_session(peer, packet->header);
        assert(packet->body.leave_reason == ZMW1_LEAVE_SHUTDOWN);
        ++peer->leaves;
        break;
    case ZMW1_PONG:
        verify_session(peer, packet->header);
        peer->pong = packet->body.ping;
        ++peer->pongs;
        break;
    default:
        assert(false);
    }
}

static bool test_send(void *ctx, struct world_endpoint ep, const uint8_t *bytes, size_t len)
{
    struct fixture *f = ctx;
    assert(ep.port >= FIRST_PORT && ep.port <= FIRST_PORT + WORLD_ROSTER_MAX_PLAYERS);
    assert(ep.ipv4[0] == 127 && ep.ipv4[1] == 0 && ep.ipv4[2] == 0 && ep.ipv4[3] == 1);
    assert(len >= ZMW1_HEADER_BYTES && len <= ZMW1_MAX_APP_BYTES);
    struct test_peer *peer = &f->peers[ep.port - FIRST_PORT];
    if (bytes[5] == ZMW1_WORLD_SNAPSHOT) {
        if (!f->ignore_snapshots)
            receive_view(peer, bytes, len);
    } else {
        struct zmw1_packet packet;
        assert(zmw1_decode(bytes, len, (struct zmw1_rows){0}, &packet) == ZNETPLAY_OK);
        receive_control(peer, &packet);
    }
    return true;
}

static void send_packet(struct world_server *server, unsigned i, struct zmw1_packet packet)
{
    uint8_t bytes[ZMW1_MAX_APP_BYTES];
    size_t len;
    assert(zmw1_encode(&packet, (struct zmw1_rows){0}, bytes, sizeof bytes, &len) == ZNETPLAY_OK);
    world_server_receive(server, endpoint(i), bytes, len);
}

static struct zmw1_packet challenge(struct fixture *f, struct world_server *server, unsigned i)
{
    const struct zmw1_packet hello = {
        .header.kind = ZMW1_HELLO,
        .body.hello = {
            .sim_revision = WORLD_SERVER_SIM_REVISION, .map_id = config.map_id,
            .client_nonce = i + 1000u,
        },
    };
    send_packet(server, i, hello);
    const struct test_peer *peer = &f->peers[i];
    assert(peer->challenges == 1u && peer->acks == 0u);
    assert(peer->hello.body.hello.client_nonce == hello.body.hello.client_nonce);
    struct zmw1_packet join = {.header.kind = ZMW1_JOIN, .body.hello = peer->hello.body.hello};
    return join;
}

static void verify_initial_events(const struct test_peer *peer, uint32_t tick)
{
    const struct zmw1_event *events = peer->events;
    assert(peer->initial_events == 3u);
    assert(events[0].code == ZMW1_EVENT_WORLD_ENV && events[0].object == config.map_id);
    assert(events[0].value == config.env_warmth);
    for (size_t j = 0; j < 3; ++j)
        assert(events[j].tick == tick && events[j].event_id != 0u);
    assert(events[1].code == ZMW1_EVENT_TEAM_SCORE && events[1].object == ZMW1_TEAM_RED);
    assert(events[2].code == ZMW1_EVENT_TEAM_SCORE && events[2].object == ZMW1_TEAM_BLUE);
    assert(events[1].value == 0u && events[2].value == 0u);
}

static void verify_join(const struct test_peer *peer, unsigned i)
{
    const struct zmw1_join_ack ack = peer->ack.body.join_ack;
    assert(peer->acks == 1u && ack.status == ZMW1_JOIN_OK);
    assert(ack.entity_id != 0u && peer->ack.header.session_id != 0u);
    assert(ack.client_nonce == i + 1000u && ack.server_tick == 1u);
    assert(ack.seed == config.seed && ack.map_id == config.map_id);
    assert(ack.sim_revision == WORLD_SERVER_SIM_REVISION && ack.sim_hz == WORLD_FLIGHT_HZ);
    assert(ack.snapshot_hz == WORLD_SERVER_SNAPSHOT_HZ && ack.aircraft_kind == ZMW1_AIRCRAFT_REDSHIFT);
    assert(ack.assigned_team == (i % 2u == 0u ? ZMW1_TEAM_RED : ZMW1_TEAM_BLUE));
    verify_initial_events(peer, ack.server_tick);
}

static void join_all(struct fixture *f, struct world_server *server, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        struct zmw1_packet join = challenge(f, server, i);
        if (i == 0u) {
            send_packet(server, count, join);
            assert(f->peers[count].acks == 0u);
        }
        send_packet(server, i, join);
        verify_join(&f->peers[i], i);
        for (unsigned j = 0; j < i; ++j) {
            assert(f->peers[j].ack.header.session_id != f->peers[i].ack.header.session_id);
            assert(f->peers[j].ack.body.join_ack.entity_id != f->peers[i].ack.body.join_ack.entity_id);
        }
    }
    if (count == WORLD_ROSTER_MAX_PLAYERS) {
        send_packet(server, count, challenge(f, server, count));
        assert(f->peers[count].acks == 1u);
        assert(f->peers[count].ack.body.join_ack.status == ZMW1_JOIN_FULL);
    }
    assert(world_server_metrics(server)->total.joins == count);
}

static struct zmw1_packet session_packet(struct test_peer *peer, enum zmw1_kind kind)
{
    return (struct zmw1_packet){.header = {kind, config.epoch, peer->ack.header.session_id, ++peer->seq}};
}

static void send_inputs(struct fixture *f, struct world_server *server, unsigned count)
{
    const struct zmw1_input input = {.roll_mrad = 850, .pitch_mrad = 100, .throttle_permille = 920};
    znetplay_input_t packed;
    assert(zmw1_pack_input(&input, &packed));
    for (unsigned i = 0; i < count; ++i) {
        struct zmw1_packet packet = session_packet(&f->peers[i], ZMW1_INPUT);
        packet.body.input.bundle.count = 4u;
        for (uint32_t j = 0; j < 4u; ++j)
            packet.body.input.bundle.inputs[j] = (struct znetplay_tick_input){1u + j, packed};
        send_packet(server, i, packet);
    }
}

static void step(struct fixture *f, struct world_server *server)
{
    f->now += WORLD_METRICS_BUDGET_60HZ_US;
    world_server_step(server);
    ++f->next_tick;
}

static void verify_rows(const struct test_peer *peer)
{
    const struct world_view_snapshot *view = &peer->latest;
    assert(view->count >= 2u && view->count <= WORLD_AOI_MAX_ROWS);
    unsigned self = 0;
    for (size_t j = 0; j < view->count; ++j) {
        const struct znetplay_entity_state *row = &view->entities[j];
        assert(j == 0u || view->entities[j - 1u].entity_id < row->entity_id);
        if (row->entity_id == peer->ack.body.join_ack.entity_id) {
            assert(row->team == peer->ack.body.join_ack.assigned_team);
            assert(row->hp == WORLD_ROSTER_MAX_HP && (row->flags & ZMW1_FLAG_ALIVE));
            assert((row->flags & ZMW1_SPAWN_GENERATION_MASK) != 0u);
            ++self;
        }
    }
    assert(self == 1u);
}

static void feedback(struct fixture *f, struct world_server *server, unsigned count, bool ack)
{
    for (unsigned i = 0; i < count; ++i) {
        struct test_peer *peer = &f->peers[i];
        struct zmw1_packet packet = session_packet(peer, ZMW1_HEARTBEAT);
        peer->baseline = ack ? peer->latest : (struct world_view_snapshot){0};
        packet.body.ack_snapshot = peer->baseline.snapshot_id;
        send_packet(server, i, packet);
    }
}

static void verify_round(struct fixture *f, unsigned count, unsigned round, uint32_t min_tick)
{
    for (unsigned i = 0; i < count; ++i) {
        const struct test_peer *peer = &f->peers[i];
        assert(peer->snapshots == round);
        assert(peer->through >= min_tick && peer->through <= 4u);
        assert(peer->self_roll_rate_urads > 0);
        verify_rows(peer);
    }
}

static void snapshot_rounds(struct fixture *f, struct world_server *server, unsigned count)
{
    send_inputs(f, server, count);
    step(f, server);
    step(f, server);
    verify_round(f, count, 1u, 1u);
    feedback(f, server, count, true);
    step(f, server);
    step(f, server);
    verify_round(f, count, 2u, 3u);
    assert(f->next_tick == FULL_REQUEST_TICK);
    feedback(f, server, count, false);
    step(f, server);
    step(f, server);
    verify_round(f, count, 3u, 4u);
    const struct world_metrics *metrics = world_server_metrics(server);
    assert(metrics->players_active == count && metrics->players_peak == count);
    assert(metrics->total.baseline_misses == count && metrics->total.snap_count == 3u * count);
}

static void verify_session_rejection(struct fixture *f, struct world_server *server)
{
    struct test_peer *peer = &f->peers[0];
    const struct world_metrics *metrics = world_server_metrics(server);
    uint64_t rejected = metrics->total.pkts_rejected;
    uint64_t stale = metrics->total.pkts_stale;
    struct zmw1_packet ping = session_packet(peer, ZMW1_PING);
    ping.body.ping = (struct zmw1_ping){1, f->now};
    send_packet(server, 1, ping);
    assert(metrics->total.pkts_rejected == rejected + 1u && peer->pongs == 0u);
    send_packet(server, 0, ping);
    assert(peer->pongs == 1u);
    assert(peer->pong.token == ping.body.ping.token && peer->pong.sent_monotonic_us == f->now);
    send_packet(server, 0, ping);
    assert(metrics->total.pkts_stale == stale + 1u && peer->pongs == 1u);
}

static void leave_and_timeout(struct fixture *f, struct world_server *server, unsigned count)
{
    struct zmw1_packet leave = session_packet(&f->peers[0], ZMW1_LEAVE);
    send_packet(server, 0, leave);
    f->ignore_snapshots = true;
    step(f, server);
    const struct world_metrics *metrics = world_server_metrics(server);
    assert(metrics->players_active == count - 1u && metrics->total.leaves == 1u);
    while (f->next_tick < FULL_REQUEST_TICK + WORLD_ROSTER_TIMEOUT_TICKS)
        step(f, server);
    assert(metrics->players_active == count - 1u && metrics->total.timeouts == 0u);
    step(f, server);
    assert(metrics->players_active == 0u && metrics->total.timeouts == count - 1u);
    assert(metrics->total.leaves == 1u);
}

/* Wire pitch is ±1200 mrad and roll is ±3800. Stay inside both. */
static int16_t axis_mrad(float rad, float limit)
{
    if (rad > limit)
        rad = limit;
    if (rad < -limit)
        rad = -limit;
    return (int16_t)(rad * 1000.f);
}

static void aim_stick(const struct world_aircraft *ac, float x, float y, float z,
                      int16_t *roll, int16_t *pitch)
{
    const float dx = x - ac->pos[0];
    const float dy = y - ac->pos[1];
    const float dz = z - ac->pos[2];
    const float horiz = sqrtf(dx * dx + dz * dz);
    const float yaw_err = remainderf(atan2f(dx, dz) - ac->yaw, 6.28318530718f);
    *roll = axis_mrad(-yaw_err * 3.f, 1.4f);
    *pitch = axis_mrad((atan2f(dy, horiz > 1.f ? horiz : 1.f) - ac->pitch) * 4.f, 1.2f);
}

static struct world_pilot_cmd gate_cmd(const struct world_aircraft *ac, int phase)
{
    if (phase == 0) {
        int16_t roll, pitch;
        aim_stick(ac, 300.f, 55.f, 406.f, &roll, &pitch);
        return (struct world_pilot_cmd){
            .roll_mrad = roll, .pitch_mrad = pitch, .throttle_permille = 500,
        };
    }
    if (phase == 1)
        return (struct world_pilot_cmd){.roll_mrad = 1000, .throttle_permille = 200};
    const float x_err = 82.f - ac->pos[0];
    return (struct world_pilot_cmd){
        .roll_mrad = axis_mrad((ac->yaw - x_err * 0.01f) * 4.f, 1.4f),
        .pitch_mrad = axis_mrad(((55.f - ac->pos[1]) * 0.02f - ac->pitch) * 0.5f, 1.2f),
        .throttle_permille = 350,
    };
}

static int next_gate_phase(const struct world_aircraft *ac, int phase)
{
    if (phase == 0 && ac->pos[0] > -30.f)
        return 1;
    if (phase == 1 && ac->yaw < 0.08f)
        return 2;
    return phase;
}

static struct world_pilot_cmd pursue(const struct world_aircraft *ac, const float target[3])
{
    int16_t roll, pitch;
    aim_stick(ac, target[0], target[1], target[2], &roll, &pitch);
    return (struct world_pilot_cmd){
        .roll_mrad = roll, .pitch_mrad = pitch, .throttle_permille = 1000, .fire = true,
    };
}

static struct world_server *open_server(struct fixture *f)
{
    *f = (struct fixture){.next_tick = 1};
    struct world_server *server = world_server_create(&config, (struct world_server_io){
        .ctx = f, .send = test_send, .now_us = test_now,
    });
    assert(server != NULL);
    return server;
}

static void send_cmd(struct fixture *f, struct world_server *server, unsigned i,
                     uint32_t tick, struct world_pilot_cmd cmd)
{
    struct zmw1_input input = {
        .roll_mrad = cmd.roll_mrad, .pitch_mrad = cmd.pitch_mrad,
        .throttle_permille = cmd.throttle_permille, .boost = cmd.boost, .fire = cmd.fire,
    };
    znetplay_input_t packed = 0;
    assert(zmw1_pack_input(&input, &packed));
    struct zmw1_packet packet = session_packet(&f->peers[i], ZMW1_INPUT);
    packet.body.input.bundle.count = 1u;
    packet.body.input.bundle.inputs[0] = (struct znetplay_tick_input){tick, packed};
    send_packet(server, i, packet);
}

static void test_input_window(void)
{
    static struct fixture f;
    struct world_server *server = open_server(&f);
    join_all(&f, server, 1u);
    while (f.next_tick < 9u) step(&f, server);

    uint32_t accepted = f.next_tick + 24u;
    const struct world_pilot_cmd cmd = {.roll_mrad = 850, .throttle_permille = 920};
    send_cmd(&f, server, 0u, accepted, cmd);
    send_cmd(&f, server, 0u, accepted + 1u, cmd);
    send_cmd(&f, server, 0u, 1u, cmd); /* Stale, and aliases the admitted ring slot. */
    while (f.next_tick < accepted) step(&f, server);
    assert(f.peers[0].through == 0u);
    while (f.next_tick <= accepted + 2u) step(&f, server);
    assert(f.peers[0].through == accepted);
    world_server_destroy(server);
}

static void fly_mirrored(struct fixture *f, struct world_server *server, struct world_aircraft *ac,
                         unsigned slot, struct world_pilot_cmd cmd)
{
    send_cmd(f, server, slot, f->next_tick, cmd);
    world_flight_step(ac, &cmd);
}

static void step_pair(struct fixture *f, struct world_server *server, struct world_aircraft ac[2],
                      struct world_pilot_cmd red, struct world_pilot_cmd blue)
{
    fly_mirrored(f, server, &ac[0], 0u, red);
    fly_mirrored(f, server, &ac[1], 1u, blue);
    step(f, server);
}

static void verify_hits(const struct test_peer *peer, uint32_t actor, uint32_t target)
{
    assert(peer->play.hit_n == 4u && peer->play.ko == 1u && peer->play.ring == 0u);
    assert(peer->play.hit_hp[0] == 75u && peer->play.hit_hp[1] == 50u);
    assert(peer->play.hit_hp[2] == 25u && peer->play.hit_hp[3] == 0u);
    assert(peer->play.hit_ev.object == 25u && peer->play.hit_ev.actor == actor);
    assert(peer->play.hit_ev.target == target && peer->play.ko_ev.actor == actor);
    assert(peer->play.ko_ev.target == target && peer->play.ko_ev.value == 0u);
}

static void verify_score_and_respawn(const struct test_peer *shooter,
                                     const struct test_peer *victim, uint32_t ko_tick)
{
    static const uint8_t want_shooter[6] = {
        ZMW1_EVENT_HIT, ZMW1_EVENT_HIT, ZMW1_EVENT_HIT,
        ZMW1_EVENT_HIT, ZMW1_EVENT_KO, ZMW1_EVENT_TEAM_SCORE,
    };
    static const uint8_t want_victim[7] = {
        ZMW1_EVENT_HIT, ZMW1_EVENT_HIT, ZMW1_EVENT_HIT,
        ZMW1_EVENT_HIT, ZMW1_EVENT_KO, ZMW1_EVENT_TEAM_SCORE, ZMW1_EVENT_RESPAWN,
    };
    assert(shooter->play.score_n == 1u && victim->play.score_n == 1u);
    assert(shooter->play.order_n == 6u && victim->play.order_n == 7u);
    for (unsigned i = 0; i < 6u; ++i)
        assert(shooter->play.order[i] == want_shooter[i]);
    for (unsigned i = 0; i < 7u; ++i)
        assert(victim->play.order[i] == want_victim[i]);
    assert(shooter->play.score_ev.object == ZMW1_TEAM_RED && shooter->play.score_ev.value == 1u);
    assert(shooter->play.score_ev.tick == ko_tick && shooter->play.respawn == 0u);
    assert(victim->play.respawn == 1u && victim->play.respawn_ev.tick == ko_tick + 180u);
    assert(victim->play.respawn_ev.actor == victim->ack.body.join_ack.entity_id);
    assert(victim->play.respawn_ev.value == 2u && victim->play.respawn_ev.object == 0u);
}

static void test_ring(void)
{
    static struct fixture fixture;
    struct world_server *server = open_server(&fixture);
    fixture.ignore_snapshots = true;
    join_all(&fixture, server, 1u);
    struct world_aircraft ac = {0};
    world_roster_spawn_pose(0, WORLD_TEAM_RED, 1, ac.pos, &ac.yaw);
    int phase = 0;
    unsigned guard = 0;
    while (fixture.peers[0].play.ring == 0u && guard < 4000u) {
        const struct world_pilot_cmd cmd = gate_cmd(&ac, phase);
        fly_mirrored(&fixture, server, &ac, 0u, cmd);
        step(&fixture, server);
        phase = next_gate_phase(&ac, phase);
        ++guard;
    }
    const struct zmw1_event ring = fixture.peers[0].play.ring_ev;
    assert(fixture.peers[0].play.ring == 1u && ring.object == 0u && ring.value == 0u);
    assert(ring.actor == fixture.peers[0].ack.body.join_ack.entity_id && ring.target == 0u);
    assert(ring.tick == fixture.next_tick - 1u);
    const float dx = ac.pos[0] - 82.0f, dy = ac.pos[1] - 47.0f, dz = ac.pos[2] - 578.0f;
    assert(dx * dx + dy * dy + dz * dz < 25.0f * 25.0f);
    for (unsigned extra = 0; extra < 20u; ++extra) {
        const struct world_pilot_cmd cmd = gate_cmd(&ac, phase);
        fly_mirrored(&fixture, server, &ac, 0u, cmd);
        step(&fixture, server);
    }
    assert(fixture.peers[0].play.ring == 1u);
    assert(world_server_metrics(server)->total.rings == 1u);
    world_server_destroy(server);
}

static void test_gun_fight(void)
{
    static struct fixture fixture;
    struct world_server *server = open_server(&fixture);
    fixture.ignore_snapshots = true;
    join_all(&fixture, server, 2u);
    fixture.peers[0].play = (typeof(fixture.peers[0].play)){0};
    fixture.peers[1].play = (typeof(fixture.peers[1].play)){0};
    struct world_aircraft ac[2] = {0};
    world_roster_spawn_pose(0, WORLD_TEAM_RED, 1, ac[0].pos, &ac[0].yaw);
    world_roster_spawn_pose(1, WORLD_TEAM_BLUE, 1, ac[1].pos, &ac[1].yaw);
    unsigned guard = 0;
    const struct world_pilot_cmd cruise = {.throttle_permille = 400};
    while (fixture.peers[0].play.ko == 0u && guard < 2000u) {
        step_pair(&fixture, server, ac, pursue(&ac[0], ac[1].pos), cruise);
        ++guard;
    }
    const uint32_t ko_tick = fixture.next_tick - 1u;
    assert(fixture.peers[0].play.ko_ev.tick == ko_tick);
    const uint32_t actor = fixture.peers[0].ack.body.join_ack.entity_id;
    const uint32_t target = fixture.peers[1].ack.body.join_ack.entity_id;
    verify_hits(&fixture.peers[0], actor, target);
    verify_hits(&fixture.peers[1], actor, target);
    for (unsigned wait = 0; wait < 179u; ++wait) {
        step(&fixture, server);
        assert(fixture.peers[1].play.respawn == 0u);
    }
    step(&fixture, server);
    assert(fixture.next_tick - 1u == ko_tick + 180u);
    verify_score_and_respawn(&fixture.peers[0], &fixture.peers[1], ko_tick);
    const struct world_metrics *metrics = world_server_metrics(server);
    assert(metrics->total.kos == 1u && metrics->total.respawns == 1u);
    world_server_destroy(server);
}

static void verify_env_sync(const struct test_peer *red, const struct test_peer *blue,
                            uint32_t join_tick, uint32_t join_id_red, uint32_t join_id_blue,
                            uint32_t now_tick)
{
    assert(red->play.env == 2u && blue->play.env == 2u);
    assert(red->play.env_ev.code == ZMW1_EVENT_WORLD_ENV);
    assert(red->play.env_ev.value == config.env_warmth && blue->play.env_ev.value == config.env_warmth);
    assert(red->play.env_ev.object == config.map_id && blue->play.env_ev.object == config.map_id);
    assert(red->play.env_ev.event_id > join_id_red && blue->play.env_ev.event_id > join_id_blue);
    const uint32_t earlier = red->play.env_ev.tick < blue->play.env_ev.tick
                                 ? red->play.env_ev.tick : blue->play.env_ev.tick;
    const uint32_t later = red->play.env_ev.tick > blue->play.env_ev.tick
                               ? red->play.env_ev.tick : blue->play.env_ev.tick;
    assert(earlier == join_tick && later == now_tick && later - earlier == 1u);
}

static void test_env_sync(void)
{
    static struct fixture fixture;
    struct world_server *server = open_server(&fixture);
    join_all(&fixture, server, 2u);
    assert(fixture.peers[0].play.env == 1u && fixture.peers[1].play.env == 1u);
    const uint32_t join_tick = fixture.peers[0].play.env_ev.tick;
    const uint32_t join_id_red = fixture.peers[0].play.env_ev.event_id;
    const uint32_t join_id_blue = fixture.peers[1].play.env_ev.event_id;
    send_inputs(&fixture, server, 2u);
    step(&fixture, server);
    step(&fixture, server);
    verify_env_sync(&fixture.peers[0], &fixture.peers[1],
                    join_tick, join_id_red, join_id_blue, fixture.next_tick - 1u);
    world_server_destroy(server);
}

static void test_world(unsigned count)
{
    static struct fixture fixture;
    struct world_server *server = open_server(&fixture);
    assert(server != NULL);
    join_all(&fixture, server, count);
    snapshot_rounds(&fixture, server, count);
    verify_session_rejection(&fixture, server);
    leave_and_timeout(&fixture, server, count);
    world_server_destroy(server);
}

int main(void)
{
    test_world(2u);
    test_world(WORLD_ROSTER_MAX_PLAYERS);
    test_input_window();
    test_ring();
    test_gun_fight();
    test_env_sync();
    puts("World server lifecycle passed with 2 and 256 pilots");
    puts("World server ring, gun, respawn and environment events passed");
    return 0;
}
