/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "sky_combat/world_server.h"

#include "codec/cursor.h"
#include "sha3/sha3.h"
#include "sky_combat/world_aoi.h"
#include "sky_combat/world_flight.h"

#include <stdlib.h>
#include <string.h>

enum {
    INPUT_SLOTS = 32, /* Power of two keeps tick indexing continuous at wrap. */
    INPUT_HOLD_TICKS = 8,
    GUN_DAMAGE = 25,
    COHORT_SIZE = WORLD_ROSTER_MAX_PLAYERS / 2u,
    SHA3_BLOCK_BYTES = SHA3_256_RATE_BITS / 8u,
    FULL_ENTITY_BYTES = 1 + 4 + 4 + 12 + 12 + 6 + 2 + 1,
    SNAPSHOT_PREFIX_BYTES = 24,
};

static_assert(WORLD_AOI_MAX_ROWS == ZMW1_MAX_SNAPSHOT_ROWS);
static_assert(WORLD_AOI_MAX_PLAYERS == WORLD_ROSTER_MAX_PLAYERS);
static_assert(WORLD_FLIGHT_HZ == 2u * WORLD_SERVER_SNAPSHOT_HZ);
static_assert(INPUT_SLOTS > WORLD_SERVER_MAX_FUTURE_LEAD);

struct queued_input {
    uint32_t tick;
    bool valid;
    struct world_pilot_cmd cmd;
};

struct server_peer {
    struct zmw1_replay_window replay;
    uint64_t tx_seq, feedback_seq;
    uint32_t snapshot_id, input_through_tick;
    struct queued_input inputs[INPUT_SLOTS];
    struct world_pilot_cmd last_cmd;
    struct world_aoi_viewer viewer;
    struct world_viewer_history history;
};

struct pending_view {
    struct znetplay_entity_state rows[WORLD_AOI_MAX_ROWS];
    uint8_t bytes[ZMW1_MAX_APP_BYTES];
    size_t count, len;
};

struct world_server {
    struct world_server_config cfg;
    struct world_server_io io;
    struct world_metrics metrics;
    uint64_t prior_io_us;
    struct world_roster roster;
    uint32_t tick, event_id, team_scores[3];
    struct server_peer peers[WORLD_ROSTER_MAX_PLAYERS];
    struct world_aircraft aircraft[WORLD_ROSTER_MAX_PLAYERS];
    bool alive[WORLD_ROSTER_MAX_PLAYERS];
    uint8_t teams[WORLD_ROSTER_MAX_PLAYERS];
    struct znetplay_entity_state entities[WORLD_ROSTER_MAX_PLAYERS];
    struct world_aoi_grid grid;
    struct pending_view views[COHORT_SIZE];
};

struct world_server *world_server_create(const struct world_server_config *cfg,
                                        struct world_server_io io)
{
    if (!cfg || !cfg->epoch || !cfg->map_id || !io.send || !io.now_us)
        return NULL;
    struct world_server *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;
    s->cfg = *cfg;
    s->io = io;
    s->tick = 1;
    world_roster_init(&s->roster, cfg->epoch);
    world_metrics_init(&s->metrics, io.now_us(io.ctx), 0);
    return s;
}

void world_server_destroy(struct world_server *s)
{
    free(s);
}

struct world_metrics *world_server_metrics(struct world_server *s)
{
    return &s->metrics;
}

static uint64_t now_us(const struct world_server *s)
{
    return s->io.now_us(s->io.ctx);
}

static bool send_bytes(struct world_server *s, struct world_endpoint ep,
                       const uint8_t *bytes, size_t len)
{
    if (!s->io.send(s->io.ctx, ep, bytes, len))
        return false;
    world_metrics_egress(&s->metrics, (uint32_t)len);
    return true;
}

static void send_packet(struct world_server *s, struct world_endpoint ep,
                        const struct zmw1_packet *p)
{
    uint8_t bytes[ZMW1_MAX_APP_BYTES];
    size_t len;
    if (zmw1_encode(p, (struct zmw1_rows){0}, bytes, sizeof bytes, &len) == ZNETPLAY_OK)
        send_bytes(s, ep, bytes, len);
}

static struct zmw1_header peer_header(struct world_server *s, uint16_t i, enum zmw1_kind kind)
{
    return (struct zmw1_header){kind, s->cfg.epoch, s->roster.slots[i].session_id,
                                ++s->peers[i].tx_seq};
}

static uint32_t next_nonzero(uint32_t id)
{
    ++id;
    return id == 0 ? 1u : id;
}

static void make_cookie(const struct world_server *s, struct world_endpoint ep,
                        const struct zmw1_hello *hello, uint64_t bucket,
                        uint8_t out[ZMW1_COOKIE_BYTES])
{
    uint8_t inner[SHA3_BLOCK_BYTES + 38u];
    uint8_t outer[SHA3_BLOCK_BYTES + SHA3_256_OUTPUT_SIZE];
    for (size_t i = 0; i < SHA3_BLOCK_BYTES; ++i) {
        uint8_t key = i < sizeof s->cfg.cookie_key ? s->cfg.cookie_key[i] : 0;
        inner[i] = key ^ 0x36u;
        outer[i] = key ^ 0x5cu;
    }
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, inner + SHA3_BLOCK_BYTES, sizeof inner - SHA3_BLOCK_BYTES);
    static const uint8_t domain[] = {'Z', 'M', 'W', '1'};
    zcl_codec_write_bytes(&w, domain, sizeof domain);
    zcl_codec_write_bytes(&w, ep.ipv4, sizeof ep.ipv4);
    zcl_codec_write_u16le(&w, ep.port);
    zcl_codec_write_u32le(&w, s->cfg.epoch);
    zcl_codec_write_u32le(&w, hello->sim_revision);
    zcl_codec_write_u32le(&w, hello->map_id);
    zcl_codec_write_u64le(&w, hello->client_nonce);
    zcl_codec_write_u64le(&w, bucket);
    sha3_256(inner, sizeof inner, outer + SHA3_BLOCK_BYTES);
    uint8_t digest[SHA3_256_OUTPUT_SIZE];
    sha3_256(outer, sizeof outer, digest);
    memcpy(out, digest, ZMW1_COOKIE_BYTES);
}

static bool cookie_equal(const uint8_t a[ZMW1_COOKIE_BYTES], const uint8_t b[ZMW1_COOKIE_BYTES])
{
    unsigned diff = 0;
    for (size_t i = 0; i < ZMW1_COOKIE_BYTES; ++i)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

static void spawn_aircraft(struct world_server *s, uint16_t i)
{
    const struct world_player_slot *slot = &s->roster.slots[i];
    struct world_aircraft *ac = &s->aircraft[i];
    *ac = (struct world_aircraft){0};
    world_roster_spawn_pose(i, slot->team, slot->spawn_gen, ac->pos, &ac->yaw);
    s->teams[i] = slot->team;
}

static struct zmw1_event make_event(struct world_server *s, uint8_t code, uint32_t actor,
                                    uint32_t target, uint32_t object, uint32_t value)
{
    s->event_id = next_nonzero(s->event_id);
    return (struct zmw1_event){s->event_id, s->tick, actor, target, object, value, code};
}

static void send_event(struct world_server *s, uint16_t i, const struct zmw1_event *event)
{
    struct zmw1_packet p = {.header = peer_header(s, i, ZMW1_EVENT), .body.event = *event};
    send_packet(s, s->roster.slots[i].ep, &p);
}

static void broadcast_event(struct world_server *s, const struct zmw1_event *event)
{
    for (uint16_t i = 0; i < WORLD_ROSTER_MAX_PLAYERS; ++i) {
        if (s->roster.slots[i].occupied)
            send_event(s, i, event);
    }
}

static void send_environment(struct world_server *s, uint16_t i)
{
    const struct zmw1_event env =
        make_event(s, ZMW1_EVENT_WORLD_ENV, 0, 0, s->cfg.map_id, s->cfg.env_warmth);
    send_event(s, i, &env);
    for (uint8_t team = WORLD_TEAM_RED; team <= WORLD_TEAM_BLUE; ++team) {
        const struct zmw1_event score =
            make_event(s, ZMW1_EVENT_TEAM_SCORE, 0, 0, team, s->team_scores[team]);
        send_event(s, i, &score);
    }
}

static uint8_t admit_peer(struct world_server *s, struct world_endpoint ep,
                          const struct zmw1_hello *hello, uint16_t *i)
{
    if (hello->sim_revision != WORLD_SERVER_SIM_REVISION)
        return ZMW1_JOIN_BAD_REVISION;
    if (hello->map_id != s->cfg.map_id)
        return ZMW1_JOIN_BAD_MAP;
    switch (world_roster_join(&s->roster, ep, hello->client_nonce, s->tick, i)) {
    case WORLD_ROSTER_OK:
        memset(&s->peers[*i], 0, sizeof s->peers[*i]);
        s->peers[*i].input_through_tick = s->tick - 1u;
        spawn_aircraft(s, *i);
        world_metrics_event(&s->metrics, WORLD_ME_JOIN);
        return ZMW1_JOIN_OK;
    case WORLD_ROSTER_DUPLICATE:
        world_roster_touch(&s->roster, *i, s->tick);
        return ZMW1_JOIN_OK;
    default:
        return ZMW1_JOIN_FULL;
    }
}

static bool usable_endpoint(struct world_endpoint ep)
{
    return ep.port && (ep.ipv4[0] | ep.ipv4[1] | ep.ipv4[2] | ep.ipv4[3]);
}

static bool cookie_valid(const struct world_server *s, struct world_endpoint ep,
                         const struct zmw1_hello *hello, uint64_t bucket,
                         const uint8_t cookie[ZMW1_COOKIE_BYTES])
{
    if (cookie_equal(cookie, hello->cookie))
        return true;
    if (!bucket)
        return false;
    uint8_t previous[ZMW1_COOKIE_BYTES];
    make_cookie(s, ep, hello, bucket - 1u, previous);
    return cookie_equal(previous, hello->cookie);
}

static void send_join_ack(struct world_server *s, struct world_endpoint ep,
                          const struct zmw1_hello *hello)
{
    uint16_t i;
    uint8_t status = admit_peer(s, ep, hello, &i);
    struct zmw1_packet ack = {
        .header = {ZMW1_JOIN_ACK, s->cfg.epoch, 0, 0},
        .body.join_ack = {
            .client_nonce = hello->client_nonce, .server_tick = s->tick,
            .seed = s->cfg.seed, .map_id = s->cfg.map_id, .sim_revision = WORLD_SERVER_SIM_REVISION,
            .sim_hz = WORLD_FLIGHT_HZ, .snapshot_hz = WORLD_SERVER_SNAPSHOT_HZ, .status = status,
        },
    };
    if (status == ZMW1_JOIN_OK) {
        ack.header = peer_header(s, i, ZMW1_JOIN_ACK);
        ack.body.join_ack.entity_id = s->roster.slots[i].entity_id;
        ack.body.join_ack.assigned_team = s->roster.slots[i].team;
        ack.body.join_ack.aircraft_kind = ZMW1_AIRCRAFT_REDSHIFT;
    }
    send_packet(s, ep, &ack);
    if (status == ZMW1_JOIN_OK)
        send_environment(s, i);
}

static bool handle_handshake(struct world_server *s, struct world_endpoint ep,
                             struct zmw1_packet p)
{
    if (!usable_endpoint(ep) || !p.body.hello.client_nonce || p.header.session_id || p.header.seq ||
        (p.header.world_epoch && p.header.world_epoch != s->cfg.epoch))
        return false;
    const uint64_t bucket = now_us(s) / UINT64_C(10000000);
    uint8_t cookie[ZMW1_COOKIE_BYTES];
    make_cookie(s, ep, &p.body.hello, bucket, cookie);
    if (p.header.kind == ZMW1_HELLO) {
        memcpy(p.body.hello.cookie, cookie, sizeof cookie);
        send_packet(s, ep, &p);
        return true;
    }
    if (!cookie_valid(s, ep, &p.body.hello, bucket, cookie))
        return false;
    send_join_ack(s, ep, &p.body.hello);
    return true;
}

static void accept_input(struct world_server *s, uint16_t i, const struct znetplay_input_bundle *b)
{
    for (size_t j = 0; j < b->count; ++j) {
        const struct znetplay_tick_input *sample = &b->inputs[j];
        if (sample->tick - s->tick > WORLD_SERVER_MAX_FUTURE_LEAD)
            continue;
        struct queued_input *q = &s->peers[i].inputs[sample->tick % INPUT_SLOTS];
        if (q->valid && q->tick == sample->tick)
            continue;
        struct zmw1_input input;
        if (!zmw1_unpack_input(sample->input, &input))
            continue;
        *q = (struct queued_input){sample->tick, true, {
            input.roll_mrad, input.pitch_mrad, input.throttle_permille, input.boost, input.fire,
        }};
    }
}

static void accept_feedback(struct world_server *s, uint16_t i, uint64_t seq, uint32_t ack)
{
    struct server_peer *p = &s->peers[i];
    if (seq <= p->feedback_seq)
        return;
    p->feedback_seq = seq;
    if (ack) {
        world_viewer_history_ack(&p->history, ack);
    } else {
        if (p->history.has_ack)
            world_metrics_event(&s->metrics, WORLD_ME_BASELINE_MISS);
        p->history.has_ack = false;
    }
}

static bool client_kind(enum zmw1_kind kind)
{
    return kind == ZMW1_INPUT || kind == ZMW1_HEARTBEAT ||
           kind == ZMW1_STATE_REPORT || kind == ZMW1_PING || kind == ZMW1_LEAVE;
}

static void handle_session_packet(struct world_server *s, uint16_t i, struct zmw1_packet p)
{
    const uint64_t seq = p.header.seq;
    world_roster_touch(&s->roster, i, s->tick);
    switch (p.header.kind) {
    case ZMW1_INPUT:
        accept_feedback(s, i, seq, p.body.input.ack_snapshot);
        accept_input(s, i, &p.body.input.bundle);
        break;
    case ZMW1_HEARTBEAT:
        accept_feedback(s, i, seq, p.body.ack_snapshot);
        break;
    case ZMW1_STATE_REPORT:
        accept_feedback(s, i, seq, p.body.state_report.ack_snapshot);
        break;
    case ZMW1_PING:
        p.header = peer_header(s, i, ZMW1_PONG);
        send_packet(s, s->roster.slots[i].ep, &p);
        break;
    case ZMW1_LEAVE:
        world_roster_leave(&s->roster, i, NULL);
        world_metrics_event(&s->metrics, WORLD_ME_LEAVE);
        break;
    default:
        break;
    }
}

enum ingress_result { INGRESS_OK, INGRESS_STALE, INGRESS_REJECTED };

static enum ingress_result receive_packet(struct world_server *s, struct world_endpoint ep,
                                          const uint8_t *bytes, size_t len)
{
    struct zmw1_packet p;
    if (len < ZMW1_HEADER_BYTES || len > ZMW1_MAX_APP_BYTES ||
        zmw1_decode(bytes, len, (struct zmw1_rows){0}, &p) != ZNETPLAY_OK)
        return INGRESS_REJECTED;
    if (p.header.kind == ZMW1_HELLO || p.header.kind == ZMW1_JOIN)
        return handle_handshake(s, ep, p) ? INGRESS_OK : INGRESS_REJECTED;
    if (!client_kind(p.header.kind))
        return INGRESS_REJECTED;
    if (p.header.world_epoch != s->cfg.epoch)
        return INGRESS_STALE;
    struct world_player_slot *slot = world_roster_find_session(&s->roster, p.header.session_id, ep);
    if (!slot)
        return INGRESS_REJECTED;
    if (!zmw1_replay_accept(&s->peers[slot->slot_index].replay, p.header.seq))
        return INGRESS_STALE;
    handle_session_packet(s, slot->slot_index, p);
    return INGRESS_OK;
}

void world_server_receive(struct world_server *s, struct world_endpoint ep,
                          const uint8_t *bytes, size_t len)
{
    const enum ingress_result result = receive_packet(s, ep, bytes, len);
    world_metrics_ingress(&s->metrics, len > UINT32_MAX ? UINT32_MAX : (uint32_t)len,
                          result == INGRESS_STALE, result == INGRESS_REJECTED);
}

void world_server_account_io(struct world_server *s, uint64_t duration_us)
{
    const uint64_t room = UINT64_MAX - s->prior_io_us;
    s->prior_io_us += duration_us > room ? room : duration_us;
}

static struct world_pilot_cmd consume_input(struct world_server *s, uint16_t i)
{
    struct server_peer *p = &s->peers[i];
    struct queued_input *q = &p->inputs[s->tick % INPUT_SLOTS];
    if (q->valid && q->tick == s->tick) {
        q->valid = false;
        p->last_cmd = q->cmd;
        p->input_through_tick = s->tick;
        return q->cmd;
    }
    world_metrics_input_gap(&s->metrics, 1);
    if (s->tick - p->input_through_tick >= INPUT_HOLD_TICKS)
        return (struct world_pilot_cmd){0};
    struct world_pilot_cmd hold = p->last_cmd;
    hold.fire = false;
    hold.boost = false;
    return hold;
}

static void step_aircraft(struct world_server *s, uint16_t i)
{
    struct world_player_slot *slot = &s->roster.slots[i];
    if (!slot->occupied)
        return;
    const struct world_pilot_cmd cmd = consume_input(s, i);
    if (!slot->alive)
        return;
    struct world_aircraft *ac = &s->aircraft[i];
    float prev[3];
    memcpy(prev, ac->pos, sizeof prev);
    world_flight_step(ac, &cmd);
    uint32_t gate, laps;
    if (world_flight_check_ring(ac, prev, &gate, &laps)) {
        ++slot->rings_cleared;
        ++slot->score;
        ++s->team_scores[slot->team];
        world_metrics_event(&s->metrics, WORLD_ME_RING);
        const struct zmw1_event event =
            make_event(s, ZMW1_EVENT_RING, slot->entity_id, 0, gate, laps);
        send_event(s, i, &event);
    }
}

static void resolve_shot(struct world_server *s, uint16_t i)
{
    if (!s->alive[i] || s->aircraft[i].fire_cooldown != WORLD_FLIGHT_FIRE_TICKS)
        return;
    const int target = world_flight_check_gun_hit(&s->aircraft[i], s->teams[i],
        s->aircraft, s->teams, s->alive, WORLD_ROSTER_MAX_PLAYERS, i);
    if (target < 0)
        return;
    bool ko;
    if (!world_roster_apply_damage(&s->roster, (uint16_t)target, i, GUN_DAMAGE, s->tick, &ko))
        return;
    const uint32_t actor = s->roster.slots[i].entity_id;
    const struct world_player_slot *victim = &s->roster.slots[target];
    const struct zmw1_event hit = make_event(s, ZMW1_EVENT_HIT, actor, victim->entity_id,
                                             GUN_DAMAGE, victim->hp);
    send_event(s, i, &hit);
    send_event(s, (uint16_t)target, &hit);
    if (ko) {
        s->alive[target] = false;
        ++s->roster.slots[i].score;
        ++s->team_scores[s->teams[i]];
        world_metrics_event(&s->metrics, WORLD_ME_KO);
        const struct zmw1_event event = make_event(s, ZMW1_EVENT_KO, actor, victim->entity_id, 0, 0);
        send_event(s, i, &event);
        send_event(s, (uint16_t)target, &event);
    }
}

static void step_lifecycle(struct world_server *s)
{
    size_t count = world_roster_expire_timeouts(&s->roster, s->tick, NULL, 0);
    for (size_t i = 0; i < count; ++i)
        world_metrics_event(&s->metrics, WORLD_ME_TIMEOUT);
    uint16_t respawned[WORLD_ROSTER_MAX_PLAYERS];
    count = world_roster_step_respawns(&s->roster, s->tick, respawned, WORLD_ROSTER_MAX_PLAYERS);
    for (size_t i = 0; i < count; ++i) {
        const uint16_t slot = respawned[i];
        spawn_aircraft(s, slot);
        world_metrics_event(&s->metrics, WORLD_ME_RESPAWN);
        const struct world_player_slot *player = &s->roster.slots[slot];
        const struct zmw1_event event =
            make_event(s, ZMW1_EVENT_RESPAWN, player->entity_id, 0, 0, player->spawn_gen);
        send_event(s, slot, &event);
    }
}

static void simulate(struct world_server *s)
{
    step_lifecycle(s);
    uint32_t scores[3];
    memcpy(scores, s->team_scores, sizeof scores);
    for (uint16_t i = 0; i < WORLD_ROSTER_MAX_PLAYERS; ++i) {
        const struct world_player_slot *p = &s->roster.slots[i];
        s->alive[i] = p->occupied && p->alive;
        step_aircraft(s, i);
    }
    for (uint16_t i = 0; i < WORLD_ROSTER_MAX_PLAYERS; ++i)
        resolve_shot(s, i);
    for (uint8_t team = WORLD_TEAM_RED; team <= WORLD_TEAM_BLUE; ++team) {
        if (scores[team] != s->team_scores[team]) {
            const struct zmw1_event event =
                make_event(s, ZMW1_EVENT_TEAM_SCORE, 0, 0, team, s->team_scores[team]);
            broadcast_event(s, &event);
        }
    }
}

static void select_views(struct world_server *s, uint16_t parity)
{
    size_t count = 0;
    for (uint16_t i = 0; i < WORLD_ROSTER_MAX_PLAYERS; ++i) {
        const struct world_player_slot *p = &s->roster.slots[i];
        if (p->occupied)
            world_flight_to_entity_state(&s->aircraft[i], p->entity_id, p->hp, p->team,
                world_roster_entity_flags(p), &s->entities[count++]);
    }
    world_aoi_grid_rebuild(&s->grid, s->entities, count);
    for (uint16_t i = parity; i < WORLD_ROSTER_MAX_PLAYERS; i += 2) {
        struct pending_view *v = &s->views[i / 2u];
        const struct world_player_slot *p = &s->roster.slots[i];
        v->len = 0;
        v->count = p->occupied ? world_aoi_select(&s->grid, &s->peers[i].viewer,
                                                  p->entity_id, NULL, NULL, v->rows) : 0;
    }
}

static void encode_view(struct world_server *s, uint16_t i, struct pending_view *v)
{
    struct server_peer *p = &s->peers[i];
    const struct world_aircraft *ac = &s->aircraft[i];
    const struct world_view_snapshot *base = world_viewer_history_baseline(&p->history);
    p->snapshot_id = next_nonzero(p->snapshot_id);
    struct zmw1_packet packet = {
        .header = peer_header(s, i, ZMW1_WORLD_SNAPSHOT),
        .body.snapshot.prefix = {
            .snapshot_id = p->snapshot_id,
            .baseline_id = base ? base->snapshot_id : 0,
            .input_through_tick = p->input_through_tick,
            .self_speed_mms = (uint32_t)(ac->speed * 1000.f),
            .self_roll_rate_urads = (int32_t)(ac->roll_rate * 1000000.f),
            .self_load_ppm = (int32_t)(ac->load * 1000000.f),
        },
    };
    const struct zmw1_rows target = {v->rows, v->count};
    const struct zmw1_rows baseline = base ? (struct zmw1_rows){base->entities, base->count}
                                          : (struct zmw1_rows){0};
    const enum znetplay_status rc = zmw1_encode_snapshot(&packet, baseline, target,
        base ? base->tick : 0, s->tick, v->bytes, sizeof v->bytes, &v->len);
    if (rc == ZNETPLAY_ERR_MTU && base) {
        packet.body.snapshot.prefix.baseline_id = 0;
        zmw1_encode_snapshot(&packet, (struct zmw1_rows){0}, target,
                             0, s->tick, v->bytes, sizeof v->bytes, &v->len);
    }
}

static void send_view(struct world_server *s, uint16_t i, const struct pending_view *v)
{
    if (!v->len || !send_bytes(s, s->roster.slots[i].ep, v->bytes, v->len))
        return;
    struct server_peer *p = &s->peers[i];
    world_viewer_history_record(&p->history, p->snapshot_id, s->tick, v->rows, v->count);
    const uint32_t raw = ZMW1_HEADER_BYTES + SNAPSHOT_PREFIX_BYTES + ZNETPLAY_HEADER_BYTES +
                         (uint32_t)v->count * FULL_ENTITY_BYTES;
    world_metrics_snapshot(&s->metrics, raw, (uint32_t)v->len, (uint32_t)v->count);
    /* Periodic state announcements recover previously lost join/score events. */
    const uint32_t period = 2u * WORLD_SERVER_SNAPSHOT_HZ;
    if (p->snapshot_id % period == (i / 2u + 1u) % period)
        send_environment(s, i);
}

void world_server_step(struct world_server *s)
{
    const uint64_t start = now_us(s);
    const uint64_t prior_io = s->prior_io_us > start ? start : s->prior_io_us;
    s->prior_io_us = 0;
    world_metrics_tick_begin(&s->metrics, start - prior_io);
    if (s->io.drain)
        s->io.drain(s->io.ctx, s);
    const uint64_t sim_start = now_us(s);
    s->metrics.phase_mark_us = sim_start;
    simulate(s);
    world_metrics_phase_mark(&s->metrics, WORLD_MP_SIM, now_us(s));
    const uint16_t parity = (uint16_t)(s->tick & 1u);
    select_views(s, parity);
    world_metrics_phase_mark(&s->metrics, WORLD_MP_AOI, now_us(s));
    for (uint16_t i = parity; i < WORLD_ROSTER_MAX_PLAYERS; i += 2) {
        struct pending_view *v = &s->views[i / 2u];
        if (v->count)
            encode_view(s, i, v);
    }
    world_metrics_phase_mark(&s->metrics, WORLD_MP_ENCODE, now_us(s));
    for (uint16_t i = parity; i < WORLD_ROSTER_MAX_PLAYERS; i += 2)
        send_view(s, i, &s->views[i / 2u]);
    /* Fold the receive passes into the send segment for one IO sample. */
    const uint64_t ingress = sim_start - (start - prior_io);
    s->metrics.phase_mark_us -= ingress;
    const uint64_t end = now_us(s);
    world_metrics_phase_mark(&s->metrics, WORLD_MP_IO, end);
    world_metrics_tick_end(&s->metrics, end, s->roster.active_count);
    ++s->tick;
}

void world_server_shutdown(struct world_server *s)
{
    for (uint16_t i = 0; i < WORLD_ROSTER_MAX_PLAYERS; ++i) {
        if (s->roster.slots[i].occupied) {
            const struct zmw1_packet p = {
                .header = peer_header(s, i, ZMW1_LEAVE), .body.leave_reason = ZMW1_LEAVE_SHUTDOWN,
            };
            send_packet(s, s->roster.slots[i].ep, &p);
        }
    }
}
