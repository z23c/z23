/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: Authoritative 60 Hz 256-player + 1024-drone Redshift multiplayer world server with 4-tier AOI scheduling. */

#include "sky_combat/openworld_redshift_mp.h"
#include "sky_combat/openworld_redshift_live.h"
#include "base/serialize_le.h"

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void rs_mp_sleep_ms(uint32_t ms);

enum {
    RS_SRV_TICK_HIST = 2048,
    RS_SRV_EVENT_RING = 32,
    RS_SRV_MAX_SNAP_ENTS = 32,
    RS_SRV_DRONE_BATCH_SZ = 48,
    RS_SRV_MAX_RECV_PER_POLL = 1024,
    RS_SRV_MAX_STEPS_PER_POLL = 4,
};

static const float RS_SRV_PI = 3.14159265358979323846f;
static const float RS_SRV_TAU = 6.28318530717958647692f;
static const float RS_SRV_DT = 1.0f / (float)RS_MP_SIM_HZ;
static const double RS_SRV_DT_S = 1.0 / (double)RS_MP_SIM_HZ;

struct rs_mp_server_peer {
    bool remote;
    bool has_cmd;
    char ip[64];
    uint16_t port;
    double last_rx_s;
    uint32_t last_input_seq;
    uint32_t last_event_sent;
    uint16_t drone_cursor;
    float arch_cooldown;
    struct rs_mp_input_cmd last_cmd;
    float aoi_accum[RS_MP_MAX_PLAYERS];
};

struct rs_mp_server {
    struct rs_mp_server_cfg cfg;
    char bind_host_buf[128];
    intptr_t sock_fd;
    uint16_t bound_port;

    double start_s;
    double last_poll_s;
    double step_accum_s;
    uint32_t tick;
    uint64_t ticks_completed;
    uint64_t rng_state;

    struct rs_mp_world_env env;
    struct rs_mp_player players[RS_MP_MAX_PLAYERS];
    struct rs_mp_server_peer peers[RS_MP_MAX_PLAYERS];
    uint16_t slot_gen[RS_MP_MAX_PLAYERS];
    uint32_t next_player_id;
    uint32_t next_event_seq;

    struct rs_mp_drone drones[RS_MP_MAX_DRONES];
    struct rs_mp_tracer tracers[RS_MP_MAX_TRACERS];
    int tracer_head;

    struct rs_mp_kill_event events[RS_SRV_EVENT_RING];
    int event_head;
    int event_count;

    double tick_ms_ring[RS_SRV_TICK_HIST];
    int tick_ms_head;
    int tick_ms_count;
    double tick_max_ms;

    uint64_t bytes_tx;
    uint64_t bytes_rx;
    int peak_players;
    uint64_t total_kills;
    uint64_t total_cell_handoffs;
    uint64_t duplicate_ownerships;
    uint64_t duplicate_awards;
    uint64_t reconnects_ok;
};

static uint64_t srv_rng_next(struct rs_mp_server *srv)
{
    uint64_t x = srv->rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    srv->rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static double srv_rng_unit(struct rs_mp_server *srv)
{
    return (double)(srv_rng_next(srv) >> 11) * (1.0 / 9007199254740992.0);
}

static float wrap_angle(float rad)
{
    float w = fmodf(rad + RS_SRV_PI, RS_SRV_TAU);
    if (w < 0.0f) {
        w += RS_SRV_TAU;
    }
    return w - RS_SRV_PI;
}

static float clamp_f(float v, float lo, float hi)
{
    return fminf(hi, fmaxf(lo, v));
}

static int32_t clamp_i32(int32_t v, int32_t lo, int32_t hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static struct rs_vec3 flight_fwd(float yaw, float pitch)
{
    float cp = cosf(pitch);
    return rs_v3(sinf(yaw) * cp, sinf(pitch), cosf(yaw) * cp);
}

static void srv_send_pkt(struct rs_mp_server *srv, const char *ip, uint16_t port,
                         const uint8_t *buf, size_t len)
{
    if (len == 0u || !ip || !ip[0] || port == 0u) {
        return;
    }
    if (srv->cfg.sim_loss_pct > 0.0 && srv_rng_unit(srv) * 100.0 < srv->cfg.sim_loss_pct) {
        return;
    }
    int sent = rs_mp_udp_send_to(srv->sock_fd, ip, port, buf, len);
    if (sent > 0) {
        srv->bytes_tx += (uint64_t)sent;
    }
}

static void srv_push_event(struct rs_mp_server *srv, uint8_t kind,
                           uint16_t killer_slot, uint16_t victim_slot,
                           uint8_t killer_team, uint8_t victim_team,
                           const char *text)
{
    struct rs_mp_kill_event *ev = &srv->events[srv->event_head];
    memset(ev, 0, sizeof(*ev));
    ev->seq = ++srv->next_event_seq;
    ev->server_tick = srv->tick;
    ev->killer_slot = killer_slot;
    ev->victim_slot = victim_slot;
    ev->killer_team = killer_team;
    ev->victim_team = victim_team;
    ev->kind = kind;
    ev->age_s = 0.0f;
    if (text) {
        (void)snprintf(ev->text, sizeof(ev->text), "%s", text);
    }
    srv->event_head = (srv->event_head + 1) % RS_SRV_EVENT_RING;
    if (srv->event_count < RS_SRV_EVENT_RING) {
        srv->event_count++;
    }
}

static void place_spawn_pose(struct rs_mp_player *p, uint16_t slot, uint8_t team)
{
    int lane = (int)(slot / 2u);
    float side = (team == RS_MP_TEAM_RED) ? -1.0f : 1.0f;
    float x = side * (240.0f + (float)((lane * 37) % 360));
    float z = -520.0f + (float)((lane * 73) % 1040);
    float terr = rs_sim_terrain_height(x, z);
    float y = fmaxf(terr + 55.0f, 70.0f + (float)((slot * 11u) % 80u));
    p->pos = rs_v3(x, y, z);
    p->yaw = atan2f(-x, -z);
    p->pitch = 0.0f;
    p->roll = 0.0f;
    p->speed = 46.0f;
    p->vel = rs_v3_mul(flight_fwd(p->yaw, p->pitch), p->speed);
    p->defend_pos = rs_v3(0.0f, 55.0f, 0.0f);
    p->cell_id = rs_mp_cell_for_pos(p->pos);
}

static void init_owner_drones(struct rs_mp_server *srv, uint16_t slot)
{
    int count = srv->cfg.drones_per_player;
    if (count < 0) {
        count = 0;
    }
    if (count > RS_MP_DRONES_PER_PLAYER) {
        count = RS_MP_DRONES_PER_PLAYER;
    }
    const struct rs_mp_player *owner = &srv->players[slot];
    for (int w = 0; w < RS_MP_DRONES_PER_PLAYER; ++w) {
        uint16_t didx = (uint16_t)(slot * RS_MP_DRONES_PER_PLAYER + (uint16_t)w);
        struct rs_mp_drone *d = &srv->drones[didx];
        memset(d, 0, sizeof(*d));
        d->drone_idx = didx;
        d->owner_slot = slot;
        d->wing_idx = (uint8_t)w;
        d->team = owner->team;
        d->cmd = owner->drone_cmd;
        d->hp = 100u;
        d->active = (w < count) && owner->occupied;
        float side = ((w & 1) == 0) ? -1.0f : 1.0f;
        float back = 14.0f + 8.0f * (float)(w / 2);
        d->pos = rs_v3_add(owner->pos, rs_v3(side * (12.0f + 6.0f * (float)(w / 2)), 3.0f, -back));
        d->vel = owner->vel;
        d->yaw = owner->yaw;
    }
}

static void deactivate_owner_drones(struct rs_mp_server *srv, uint16_t slot)
{
    for (int w = 0; w < RS_MP_DRONES_PER_PLAYER; ++w) {
        uint16_t didx = (uint16_t)(slot * RS_MP_DRONES_PER_PLAYER + (uint16_t)w);
        srv->drones[didx].active = false;
    }
}

static uint8_t pick_balanced_team(const struct rs_mp_server *srv, uint8_t preferred)
{
    if (preferred <= RS_MP_TEAM_BLUE) {
        return preferred;
    }
    int red = 0;
    int blue = 0;
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        if (!srv->players[i].occupied) {
            continue;
        }
        if (srv->players[i].team == RS_MP_TEAM_RED) {
            red++;
        } else {
            blue++;
        }
    }
    return (red <= blue) ? (uint8_t)RS_MP_TEAM_RED : (uint8_t)RS_MP_TEAM_BLUE;
}

static int find_slot_by_token(const struct rs_mp_server *srv, uint64_t token)
{
    if (token == 0u) {
        return -1;
    }
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        if (srv->players[i].occupied && srv->players[i].session_token == token) {
            return i;
        }
    }
    return -1;
}

static int find_slot_by_addr(const struct rs_mp_server *srv, const char *ip, uint16_t port)
{
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        if (!srv->players[i].occupied || !srv->peers[i].remote) {
            continue;
        }
        if (srv->peers[i].port == port && strcmp(srv->peers[i].ip, ip) == 0) {
            return i;
        }
    }
    return -1;
}

static int alloc_player_slot(struct rs_mp_server *srv, bool allow_evict_bot)
{
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        if (!srv->players[i].occupied) {
            return i;
        }
    }
    if (!allow_evict_bot) {
        return -1;
    }
    for (int i = srv->cfg.max_players - 1; i >= 0; --i) {
        if (srv->players[i].occupied && (srv->players[i].flags & RS_MP_PF_BOT) != 0u) {
            deactivate_owner_drones(srv, (uint16_t)i);
            srv->players[i].occupied = false;
            return i;
        }
    }
    return -1;
}

static void send_join_ack_and_env(struct rs_mp_server *srv, int slot,
                                  const char *ip, uint16_t port)
{
    const struct rs_mp_player *p = &srv->players[slot];
    uint8_t pkt[RS_MP_MTU_BYTES];
    size_t n = rs_mp_encode_join_ack(pkt, sizeof(pkt), p->slot, p->generation,
                                     p->player_id, p->session_token, p->team,
                                     srv->tick, p->cell_id);
    srv_send_pkt(srv, ip, port, pkt, n);
    size_t en = rs_mp_encode_world_env(pkt, sizeof(pkt), &srv->env);
    srv_send_pkt(srv, ip, port, pkt, en);
}

static void bind_remote_peer(struct rs_mp_server_peer *peer, const char *ip,
                             uint16_t port, double now_s)
{
    peer->remote = true;
    (void)snprintf(peer->ip, sizeof(peer->ip), "%s", ip);
    peer->port = port;
    peer->last_rx_s = now_s;
}

static void handle_join_req(struct rs_mp_server *srv, const uint8_t *buf, size_t len,
                            const char *ip, uint16_t port, double now_s)
{
    uint64_t token = 0u;
    uint8_t pref_team = 255u;
    uint8_t aircraft_kind = 0u;
    uint8_t req_flags = 0u;
    char callsign[RS_MP_CALLSIGN_CAP];
    if (!rs_mp_decode_join_req(buf, len, &token, &pref_team, &aircraft_kind, &req_flags, callsign)) {
        return;
    }
    int slot = find_slot_by_token(srv, token);
    if (slot >= 0) {
        bind_remote_peer(&srv->peers[slot], ip, port, now_s);
        srv->players[slot].flags = (uint8_t)(srv->players[slot].flags & (uint8_t)~RS_MP_PF_DORMANT);
        srv->players[slot].last_rx_s = now_s;
        srv->reconnects_ok++;
        send_join_ack_and_env(srv, slot, ip, port);
        return;
    }
    slot = find_slot_by_addr(srv, ip, port);
    if (slot >= 0) {
        srv->peers[slot].last_rx_s = now_s;
        send_join_ack_and_env(srv, slot, ip, port);
        return;
    }
    slot = alloc_player_slot(srv, true);
    if (slot < 0) {
        return;
    }
    struct rs_mp_player *p = &srv->players[slot];
    struct rs_mp_server_peer *peer = &srv->peers[slot];
    memset(p, 0, sizeof(*p));
    memset(peer, 0, sizeof(*peer));
    srv->slot_gen[slot]++;
    p->occupied = true;
    p->slot = (uint16_t)slot;
    p->generation = srv->slot_gen[slot];
    p->player_id = ++srv->next_player_id;
    p->session_token = (token != 0u) ? token : (srv_rng_next(srv) | 1ULL);
    p->team = pick_balanced_team(srv, pref_team);
    p->aircraft_kind = (uint8_t)(aircraft_kind & 1u);
    p->hp = 100u;
    p->flags = (uint8_t)((req_flags & (RS_MP_PF_GPU_CLIENT | RS_MP_PF_AUTOPILOT)) | RS_MP_PF_ALIVE);
    p->drone_cmd = RS_DRONE_CMD_FOLLOW;
    p->owner_epoch = 1u;
    p->last_rx_s = now_s;
    if (callsign[0] != '\0') {
        (void)snprintf(p->callsign, sizeof(p->callsign), "%s", callsign);
    } else {
        (void)snprintf(p->callsign, sizeof(p->callsign), "PILOT-%03d", slot + 1);
    }
    place_spawn_pose(p, (uint16_t)slot, p->team);
    init_owner_drones(srv, (uint16_t)slot);
    bind_remote_peer(peer, ip, port, now_s);
    peer->last_event_sent = srv->next_event_seq;
    send_join_ack_and_env(srv, slot, ip, port);
}

static void handle_input_pkt(struct rs_mp_server *srv, const uint8_t *buf, size_t len,
                             const char *ip, uint16_t port, double now_s)
{
    uint16_t slot = 0u;
    uint64_t token = 0u;
    struct rs_mp_input_cmd cmd;
    if (!rs_mp_decode_input(buf, len, &slot, &token, &cmd)) {
        return;
    }
    if (slot >= (uint16_t)srv->cfg.max_players) {
        return;
    }
    struct rs_mp_player *p = &srv->players[slot];
    struct rs_mp_server_peer *peer = &srv->peers[slot];
    if (!p->occupied || p->session_token != token) {
        return;
    }
    bind_remote_peer(peer, ip, port, now_s);
    p->last_rx_s = now_s;
    p->flags = (uint8_t)(p->flags & (uint8_t)~RS_MP_PF_DORMANT);
    if (!peer->has_cmd || (int32_t)(cmd.seq - peer->last_input_seq) > 0) {
        peer->last_cmd = cmd;
        peer->last_input_seq = cmd.seq;
        peer->has_cmd = true;
        if (cmd.drone_cmd < RS_DRONE_CMD_COUNT) {
            p->drone_cmd = cmd.drone_cmd;
        }
        p->defend_pos = rs_v3(cmd.defend_x, rs_sim_terrain_height(cmd.defend_x, cmd.defend_z) + 55.0f,
                              cmd.defend_z);
    }
}

static void handle_leave_pkt(struct rs_mp_server *srv, const uint8_t *buf, size_t len,
                             const char *ip, uint16_t port)
{
    int slot = find_slot_by_addr(srv, ip, port);
    if (slot < 0) {
        return;
    }
    if (len != 18u) {
        return;
    }
    uint16_t req_slot = zcl_read_u16_le(buf + 8);
    uint64_t req_tok = zcl_read_u64_le(buf + 10);
    if (req_slot != (uint16_t)slot || req_tok != srv->players[slot].session_token) {
        return;
    }
    deactivate_owner_drones(srv, (uint16_t)slot);
    srv->players[slot].occupied = false;
    srv->peers[slot].remote = false;
}

static void handle_world_env_pkt(struct rs_mp_server *srv, const uint8_t *buf, size_t len,
                                 const char *ip, uint16_t port)
{
    if (find_slot_by_addr(srv, ip, port) < 0) {
        return;
    }
    struct rs_mp_world_env env_in;
    if (!rs_mp_decode_world_env(buf, len, &env_in)) {
        return;
    }
    rs_mp_server_set_world_env(srv, env_in.sun_warmth, env_in.haze_scale,
                               env_in.cloud_density, env_in.bloom_scale);
}

static void dispatch_rx_packet(struct rs_mp_server *srv, const uint8_t *buf, size_t len,
                               const char *ip, uint16_t port, double now_s)
{
    if (len < 8u || zcl_read_u32_le(buf) != (uint32_t)RS_MP_WIRE_MAGIC ||
        buf[4] != (uint8_t)RS_MP_WIRE_VERSION) {
        return;
    }
    uint8_t kind = buf[5];
    if (kind == RS_MP_PKT_JOIN_REQ) {
        handle_join_req(srv, buf, len, ip, port, now_s);
    } else if (kind == RS_MP_PKT_INPUT) {
        handle_input_pkt(srv, buf, len, ip, port, now_s);
    } else if (kind == RS_MP_PKT_HEARTBEAT) {
        int slot = find_slot_by_addr(srv, ip, port);
        if (slot >= 0) {
            srv->peers[slot].last_rx_s = now_s;
            srv->players[slot].last_rx_s = now_s;
        }
    } else if (kind == RS_MP_PKT_LEAVE) {
        handle_leave_pkt(srv, buf, len, ip, port);
    } else if (kind == RS_MP_PKT_WORLD_ENV) {
        handle_world_env_pkt(srv, buf, len, ip, port);
    }
}

static void drain_incoming_udp(struct rs_mp_server *srv, double now_s)
{
    uint8_t buf[RS_MP_MTU_BYTES];
    char ip[64];
    uint16_t port = 0u;
    for (int i = 0; i < RS_SRV_MAX_RECV_PER_POLL; ++i) {
        int n = rs_mp_udp_recv_from(srv->sock_fd, buf, sizeof(buf), ip, sizeof(ip), &port);
        if (n <= 0) {
            break;
        }
        srv->bytes_rx += (uint64_t)n;
        dispatch_rx_packet(srv, buf, (size_t)n, ip, port, now_s);
    }
}

static void spawn_ai_bots(struct rs_mp_server *srv)
{
    int want = srv->cfg.ai_bot_fill;
    if (want > srv->cfg.max_players) {
        want = srv->cfg.max_players;
    }
    for (int i = 0; i < want; ++i) {
        int slot = alloc_player_slot(srv, false);
        if (slot < 0) {
            break;
        }
        struct rs_mp_player *p = &srv->players[slot];
        memset(p, 0, sizeof(*p));
        memset(&srv->peers[slot], 0, sizeof(srv->peers[slot]));
        srv->slot_gen[slot]++;
        p->occupied = true;
        p->slot = (uint16_t)slot;
        p->generation = srv->slot_gen[slot];
        p->player_id = ++srv->next_player_id;
        p->session_token = 0u;
        p->team = (uint8_t)(i & 1);
        p->aircraft_kind = p->team;
        p->hp = 100u;
        p->flags = (uint8_t)(RS_MP_PF_ALIVE | RS_MP_PF_BOT);
        p->drone_cmd = (uint8_t)(i % RS_DRONE_CMD_COUNT);
        p->owner_epoch = 1u;
        (void)snprintf(p->callsign, sizeof(p->callsign), "%s-%03d",
                       (p->team == RS_MP_TEAM_RED) ? "RED" : "BLU", i + 1);
        place_spawn_pose(p, (uint16_t)slot, p->team);
        init_owner_drones(srv, (uint16_t)slot);
    }
}

static struct rs_mp_input_cmd build_ai_cmd(const struct rs_mp_server *srv, int slot)
{
    const struct rs_mp_player *p = &srv->players[slot];
    struct rs_mp_input_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    float t = (float)srv->tick * RS_SRV_DT;
    float orbit_r = srv->cfg.converge_battle ? (160.0f + (float)((slot * 29) % 210))
                                             : (650.0f + (float)((slot * 47) % 850));
    float dir = (p->team == RS_MP_TEAM_RED) ? 1.0f : -1.0f;
    float ang = dir * (0.18f * t + (float)slot * 0.27f);
    float tx = cosf(ang) * orbit_r;
    float tz = sinf(ang) * orbit_r;
    float ty = 62.0f + (float)((slot * 13) % 75) + 18.0f * sinf(t * 0.4f + (float)slot);
    float want_yaw = atan2f(tx - p->pos.x, tz - p->pos.z);
    float dyaw = wrap_angle(want_yaw - p->yaw);
    float roll_cmd = clamp_f(-dyaw * 1.4f, -1.0f, 1.0f);
    float pitch_cmd = clamp_f((ty - p->pos.y) * 0.025f, -0.7f, 0.7f);
    cmd.roll_i16 = (int16_t)(roll_cmd * 32767.0f);
    cmd.pitch_i16 = (int16_t)(pitch_cmd * 32767.0f);
    cmd.throttle_u16 = (uint16_t)(48000u + (uint16_t)((slot * 173) % 14000));
    cmd.buttons = ((srv->tick + (uint32_t)slot * 7u) % 45u < 6u) ? 2u : 0u;
    cmd.drone_cmd = p->drone_cmd;
    return cmd;
}

static void spawn_tracer(struct rs_mp_server *srv, const struct rs_mp_player *p,
                         struct rs_vec3 fwd)
{
    struct rs_mp_tracer *tr = &srv->tracers[srv->tracer_head];
    srv->tracer_head = (srv->tracer_head + 1) % RS_MP_MAX_TRACERS;
    tr->active = true;
    tr->team = p->team;
    tr->owner_slot = p->slot;
    tr->pos = rs_v3_mad(p->pos, fwd, 6.0f);
    tr->vel = rs_v3_mul(fwd, 380.0f);
    tr->life = 0.85f;
    tr->max_life = 0.85f;
}

static int find_combat_target(const struct rs_mp_server *srv, const struct rs_mp_player *shooter,
                              struct rs_vec3 fwd)
{
    int best = -1;
    float best_dist2 = 320.0f * 320.0f;
    for (int j = 0; j < srv->cfg.max_players; ++j) {
        const struct rs_mp_player *o = &srv->players[j];
        if (!o->occupied || o->team == shooter->team || (o->flags & RS_MP_PF_ALIVE) == 0u) {
            continue;
        }
        struct rs_vec3 d = rs_v3_sub(o->pos, shooter->pos);
        float d2 = rs_v3_dot(d, d);
        if (d2 < 4.0f || d2 >= best_dist2) {
            continue;
        }
        float inv_d = 1.0f / sqrtf(d2);
        if (rs_v3_dot(d, fwd) * inv_d > 0.965f) {
            best_dist2 = d2;
            best = j;
        }
    }
    return best;
}

static void apply_weapon_hit(struct rs_mp_server *srv, struct rs_mp_player *killer,
                             struct rs_mp_player *victim)
{
    if ((victim->flags & RS_MP_PF_ALIVE) == 0u) {
        return;
    }
    victim->hp = (victim->hp > 25u) ? (uint8_t)(victim->hp - 25u) : 0u;
    if (victim->hp > 0u) {
        return;
    }
    victim->flags = (uint8_t)(victim->flags & (uint8_t)~RS_MP_PF_ALIVE);
    victim->deaths++;
    victim->respawn_timer = 4.0f;
    killer->kills++;
    killer->score += 100;
    srv->env.team_score[killer->team & 1u] += 100;
    srv->total_kills++;
    char msg[72];
    (void)snprintf(msg, sizeof(msg), "%s downed %s", killer->callsign, victim->callsign);
    srv_push_event(srv, 0u, killer->slot, victim->slot, killer->team, victim->team, msg);
}

static void check_arch_bonus(struct rs_mp_server *srv, int slot)
{
    struct rs_mp_player *p = &srv->players[slot];
    struct rs_mp_server_peer *peer = &srv->peers[slot];
    if (peer->arch_cooldown > 0.0f) {
        peer->arch_cooldown -= RS_SRV_DT;
        return;
    }
    if (fabsf(p->pos.x) < 18.0f && fabsf(p->pos.z) < 16.0f && p->pos.y < 32.0f) {
        p->score += 250;
        srv->env.team_score[p->team & 1u] += 250;
        peer->arch_cooldown = 6.0f;
        char msg[72];
        (void)snprintf(msg, sizeof(msg), "%s threaded the viaduct arch (+250)", p->callsign);
        srv_push_event(srv, 2u, p->slot, p->slot, p->team, p->team, msg);
    }
}

static void step_player_flight(struct rs_mp_server *srv, int slot,
                               const struct rs_mp_input_cmd *cmd)
{
    struct rs_mp_player *p = &srv->players[slot];
    if ((p->flags & RS_MP_PF_ALIVE) == 0u) {
        p->respawn_timer -= RS_SRV_DT;
        if (p->respawn_timer <= 0.0f || (cmd->buttons & 8u) != 0u) {
            p->hp = 100u;
            p->flags = (uint8_t)(p->flags | RS_MP_PF_ALIVE);
            place_spawn_pose(p, (uint16_t)slot, p->team);
        }
        return;
    }
    float roll_in = (float)cmd->roll_i16 / 32767.0f;
    float pitch_in = (float)cmd->pitch_i16 / 32767.0f;
    float throttle = (float)cmd->throttle_u16 / 65535.0f;
    bool boost = (cmd->buttons & 1u) != 0u;

    p->roll += (roll_in * 1.15f - p->roll) * fminf(1.0f, 6.0f * RS_SRV_DT);
    p->pitch = clamp_f(p->pitch + (pitch_in * 1.45f - p->pitch * 0.35f) * RS_SRV_DT, -0.95f, 0.95f);
    p->yaw = wrap_angle(p->yaw - sinf(p->roll) * 1.65f * RS_SRV_DT);
    float want_spd = 32.0f + throttle * 32.0f + (boost ? 18.0f : 0.0f);
    p->speed = clamp_f(p->speed + (want_spd - p->speed) * fminf(1.0f, 3.0f * RS_SRV_DT), 22.0f, 84.0f);
    struct rs_vec3 fwd = flight_fwd(p->yaw, p->pitch);
    p->vel = rs_v3_mul(fwd, p->speed);
    p->pos = rs_v3_mad(p->pos, p->vel, RS_SRV_DT);
    p->pos.x = clamp_f(p->pos.x, -1980.0f, 1980.0f);
    p->pos.z = clamp_f(p->pos.z, -1980.0f, 1980.0f);
    float floor_y = rs_sim_terrain_height(p->pos.x, p->pos.z) + 22.0f;
    if (p->pos.y < floor_y) {
        p->pos.y = floor_y;
        p->pitch = fmaxf(p->pitch, 0.08f);
    } else if (p->pos.y > 420.0f) {
        p->pos.y = 420.0f;
        p->pitch = fminf(p->pitch, -0.05f);
    }
    p->prop_angle += (18.0f + p->speed * 0.45f) * RS_SRV_DT;
    uint8_t base_flags = (uint8_t)(p->flags & (uint8_t)~(RS_MP_PF_BOOSTING | RS_MP_PF_FIRING));
    p->flags = (uint8_t)(base_flags | (boost ? RS_MP_PF_BOOSTING : 0u));

    uint8_t new_cell = rs_mp_cell_for_pos(p->pos);
    if (new_cell != p->cell_id) {
        p->cell_id = new_cell;
        p->owner_epoch++;
        srv->total_cell_handoffs++;
    }
    check_arch_bonus(srv, slot);
}

static void step_player_combat(struct rs_mp_server *srv, int slot,
                               const struct rs_mp_input_cmd *cmd)
{
    struct rs_mp_player *p = &srv->players[slot];
    if (p->fire_cooldown > 0.0f) {
        p->fire_cooldown -= RS_SRV_DT;
    }
    if ((p->flags & RS_MP_PF_ALIVE) == 0u || (cmd->buttons & 2u) == 0u || p->fire_cooldown > 0.0f) {
        return;
    }
    p->fire_cooldown = 0.14f;
    p->flags = (uint8_t)(p->flags | RS_MP_PF_FIRING);
    struct rs_vec3 fwd = flight_fwd(p->yaw, p->pitch);
    spawn_tracer(srv, p, fwd);
    int victim = find_combat_target(srv, p, fwd);
    if (victim >= 0) {
        apply_weapon_hit(srv, p, &srv->players[victim]);
    }
}

static struct rs_vec3 drone_target_pos(const struct rs_mp_player *owner, int wing, uint32_t tick)
{
    float side = ((wing & 1) == 0) ? -1.0f : 1.0f;
    float row = (float)(wing / 2 + 1);
    float c = cosf(owner->yaw);
    float s = sinf(owner->yaw);
    struct rs_vec3 right = rs_v3(c, 0.0f, -s);
    struct rs_vec3 fwd = rs_v3(s, 0.0f, c);

    if (owner->drone_cmd == RS_DRONE_CMD_FORM_UP) {
        struct rs_vec3 p = rs_v3_mad(owner->pos, right, side * 9.0f * row);
        return rs_v3_mad(p, fwd, -7.0f * row);
    }
    if (owner->drone_cmd == RS_DRONE_CMD_PROTECT) {
        float ang = (float)tick * 0.05f + (float)wing * (RS_SRV_PI * 0.5f);
        return rs_v3_add(owner->pos, rs_v3(cosf(ang) * 28.0f, 6.0f, sinf(ang) * 28.0f));
    }
    if (owner->drone_cmd == RS_DRONE_CMD_DEFEND) {
        float ang = (float)tick * 0.04f + (float)wing * (RS_SRV_PI * 0.5f);
        return rs_v3_add(owner->defend_pos, rs_v3(cosf(ang) * 45.0f, 15.0f, sinf(ang) * 45.0f));
    }
    if (owner->drone_cmd == RS_DRONE_CMD_REGROUP) {
        return rs_v3_add(owner->pos, rs_v3(side * 6.0f, 8.0f, -10.0f));
    }
    if (owner->drone_cmd == RS_DRONE_CMD_RTB) {
        float bx = (owner->team == RS_MP_TEAM_RED) ? -700.0f : 700.0f;
        return rs_v3(bx + side * 20.0f * row, 90.0f, -20.0f * row);
    }
    struct rs_vec3 p = rs_v3_mad(owner->pos, right, side * 14.0f * row);
    return rs_v3_mad(p, fwd, -15.0f * row);
}

static void step_drones(struct rs_mp_server *srv)
{
    int active_count = 0;
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        const struct rs_mp_player *owner = &srv->players[i];
        if (!owner->occupied) {
            continue;
        }
        bool dormant = (owner->flags & RS_MP_PF_DORMANT) != 0u;
        uint32_t stride = dormant ? 4u : 2u;
        bool do_step = ((srv->tick + (uint32_t)i) % stride) == 0u;
        float dt_d = RS_SRV_DT * (float)stride;
        for (int w = 0; w < RS_MP_DRONES_PER_PLAYER; ++w) {
            struct rs_mp_drone *d = &srv->drones[i * RS_MP_DRONES_PER_PLAYER + w];
            if (!d->active) {
                continue;
            }
            active_count++;
            if (!do_step) {
                continue;
            }
            d->cmd = owner->drone_cmd;
            struct rs_vec3 tgt = drone_target_pos(owner, w, srv->tick);
            struct rs_vec3 err = rs_v3_sub(tgt, d->pos);
            struct rs_vec3 desired_vel = rs_v3_mad(owner->vel, err, 2.2f);
            float spd = rs_v3_len(desired_vel);
            if (spd > 95.0f) {
                desired_vel = rs_v3_mul(desired_vel, 95.0f / spd);
            }
            d->vel = rs_v3_mix(d->vel, desired_vel, fminf(1.0f, 5.0f * dt_d));
            d->pos = rs_v3_mad(d->pos, d->vel, dt_d);
            if (d->pos.y < 24.0f) {
                d->pos.y = 24.0f;
            }
            d->yaw = atan2f(d->vel.x, d->vel.z);
            d->roll = clamp_f(wrap_angle(owner->yaw - d->yaw) * 0.8f, -0.9f, 0.9f);
        }
    }
    srv->env.active_drones = (uint16_t)active_count;
}

static void step_tracers(struct rs_mp_server *srv)
{
    for (int i = 0; i < RS_MP_MAX_TRACERS; ++i) {
        struct rs_mp_tracer *tr = &srv->tracers[i];
        if (!tr->active) {
            continue;
        }
        tr->pos = rs_v3_mad(tr->pos, tr->vel, RS_SRV_DT);
        tr->life -= RS_SRV_DT;
        if (tr->life <= 0.0f) {
            tr->active = false;
        }
    }
}

static void step_timeouts(struct rs_mp_server *srv, double now_s)
{
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        struct rs_mp_player *p = &srv->players[i];
        struct rs_mp_server_peer *peer = &srv->peers[i];
        if (!p->occupied || !peer->remote) {
            continue;
        }
        double idle = now_s - peer->last_rx_s;
        if (idle > 15.0) {
            deactivate_owner_drones(srv, (uint16_t)i);
            p->occupied = false;
            peer->remote = false;
        } else if (idle > 5.0) {
            p->flags = (uint8_t)(p->flags | RS_MP_PF_DORMANT);
        }
    }
}

static void update_env_counters(struct rs_mp_server *srv)
{
    int active = 0;
    uint16_t red_alive = 0u;
    uint16_t blue_alive = 0u;
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        const struct rs_mp_player *p = &srv->players[i];
        if (!p->occupied) {
            continue;
        }
        active++;
        if ((p->flags & RS_MP_PF_ALIVE) != 0u) {
            if (p->team == RS_MP_TEAM_RED) {
                red_alive++;
            } else {
                blue_alive++;
            }
        }
    }
    srv->env.active_players = (uint16_t)active;
    srv->env.red_alive = red_alive;
    srv->env.blue_alive = blue_alive;
    srv->env.match_tick = srv->tick;
    if (active > srv->peak_players) {
        srv->peak_players = active;
    }
    if (srv->cfg.enable_live_sunset && srv->env.match_duration_ticks > 0u) {
        float frac = clamp_f((float)srv->tick / (float)srv->env.match_duration_ticks, 0.0f, 1.0f);
        srv->env.sun_warmth = -0.2f + frac * 1.15f;
        srv->env.haze_scale = 0.9f + frac * 0.7f;
        srv->env.bloom_scale = 0.95f + frac * 0.55f;
    }
    if (srv->env.match_duration_ticks > 0u && srv->tick >= srv->env.match_duration_ticks) {
        srv->env.match_over = 1u;
        srv->env.winning_team = (srv->env.team_score[0] >= srv->env.team_score[1])
                                    ? (uint8_t)RS_MP_TEAM_RED
                                    : (uint8_t)RS_MP_TEAM_BLUE;
    }
}

static float compute_aoi_weight(const struct rs_mp_player *viewer,
                                const struct rs_mp_player *target)
{
    struct rs_vec3 d = rs_v3_sub(target->pos, viewer->pos);
    float d2 = rs_v3_dot(d, d);
    float w = 0.02f;
    if (d2 <= 250.0f * 250.0f) {
        w = 1.0f;
    } else if (d2 <= 700.0f * 700.0f) {
        w = 0.30f;
    } else if (d2 <= 1500.0f * 1500.0f) {
        w = 0.08f;
    }
    if ((target->flags & RS_MP_PF_FIRING) != 0u) {
        w += 0.25f;
    }
    struct rs_vec3 rel_v = rs_v3_sub(viewer->vel, target->vel);
    if (rs_v3_dot(d, rel_v) > 0.0f) {
        w += 0.10f;
    }
    return w;
}

static void insert_top_aoi(int sel[RS_SRV_MAX_SNAP_ENTS], float scores[RS_SRV_MAX_SNAP_ENTS],
                           int *count, int slot, float score)
{
    int n = *count;
    int pos = n;
    if (n == RS_SRV_MAX_SNAP_ENTS) {
        if (score <= scores[n - 1]) {
            return;
        }
        pos = n - 1;
    } else {
        *count = n + 1;
    }
    while (pos > 1 && score > scores[pos - 1]) {
        sel[pos] = sel[pos - 1];
        scores[pos] = scores[pos - 1];
        pos--;
    }
    sel[pos] = slot;
    scores[pos] = score;
}

static void fill_wire_entity(struct rs_mp_wire_entity *e, const struct rs_mp_player *p)
{
    e->slot = p->slot;
    e->generation = p->generation;
    e->pos_dm[0] = (int32_t)floorf(p->pos.x * 10.0f + 0.5f);
    e->pos_dm[1] = (int32_t)floorf(p->pos.y * 10.0f + 0.5f);
    e->pos_dm[2] = (int32_t)floorf(p->pos.z * 10.0f + 0.5f);
    e->vel_dmps[0] = (int16_t)clamp_i32((int32_t)floorf(p->vel.x * 10.0f + 0.5f), -32767, 32767);
    e->vel_dmps[1] = (int16_t)clamp_i32((int32_t)floorf(p->vel.y * 10.0f + 0.5f), -32767, 32767);
    e->vel_dmps[2] = (int16_t)clamp_i32((int32_t)floorf(p->vel.z * 10.0f + 0.5f), -32767, 32767);
    e->yaw_u16 = rs_mp_pack_angle_u16(p->yaw);
    e->pitch_i16 = rs_mp_pack_signed_angle(p->pitch, RS_SRV_PI * 0.5f);
    e->roll_i16 = rs_mp_pack_signed_angle(p->roll, RS_SRV_PI);
    e->team_aircraft = (uint8_t)((p->team & 1u) | ((p->aircraft_kind & 1u) << 1u)
                                 | ((p->flags & 0x3Fu) << 2u));
    e->hp = p->hp;
    e->flags = p->flags;
    e->cell_id = p->cell_id;
    e->score_lo = (uint16_t)(p->score & 0xFFFF);
}

static void send_client_snapshot(struct rs_mp_server *srv, int c)
{
    const struct rs_mp_player *viewer = &srv->players[c];
    struct rs_mp_server_peer *peer = &srv->peers[c];
    int sel[RS_SRV_MAX_SNAP_ENTS];
    float scores[RS_SRV_MAX_SNAP_ENTS];
    sel[0] = c;
    scores[0] = 1e9f;
    peer->aoi_accum[c] = 0.0f;
    int count = 1;

    for (int j = 0; j < srv->cfg.max_players; ++j) {
        if (j == c || !srv->players[j].occupied) {
            continue;
        }
        peer->aoi_accum[j] += compute_aoi_weight(viewer, &srv->players[j]);
        insert_top_aoi(sel, scores, &count, j, peer->aoi_accum[j]);
    }
    struct rs_mp_wire_entity ents[RS_SRV_MAX_SNAP_ENTS];
    for (int k = 0; k < count; ++k) {
        peer->aoi_accum[sel[k]] = 0.0f;
        fill_wire_entity(&ents[k], &srv->players[sel[k]]);
    }
    uint8_t pkt[RS_MP_MTU_BYTES];
    size_t n = rs_mp_encode_snapshot(pkt, sizeof(pkt), srv->tick, peer->last_input_seq,
                                     0u, 1u, &srv->env, ents, (size_t)count);
    srv_send_pkt(srv, peer->ip, peer->port, pkt, n);
}

static void send_client_drones(struct rs_mp_server *srv, int c)
{
    struct rs_mp_server_peer *peer = &srv->peers[c];
    struct rs_mp_wire_drone batch[RS_SRV_DRONE_BATCH_SZ];
    size_t count = 0u;
    int total = srv->cfg.max_players * RS_MP_DRONES_PER_PLAYER;
    for (int step = 0; step < total && count < (size_t)RS_SRV_DRONE_BATCH_SZ; ++step) {
        int idx = ((int)peer->drone_cursor + step) % total;
        const struct rs_mp_drone *d = &srv->drones[idx];
        if (!d->active || !srv->players[d->owner_slot].occupied) {
            continue;
        }
        const struct rs_mp_player *owner = &srv->players[d->owner_slot];
        struct rs_vec3 rel = rs_v3_sub(d->pos, owner->pos);
        struct rs_mp_wire_drone *wd = &batch[count++];
        wd->drone_idx = d->drone_idx;
        wd->owner_slot = d->owner_slot;
        wd->rel_dm[0] = (int16_t)clamp_i32((int32_t)floorf(rel.x * 10.0f + 0.5f), -32767, 32767);
        wd->rel_dm[1] = (int16_t)clamp_i32((int32_t)floorf(rel.y * 10.0f + 0.5f), -32767, 32767);
        wd->rel_dm[2] = (int16_t)clamp_i32((int32_t)floorf(rel.z * 10.0f + 0.5f), -32767, 32767);
        wd->yaw_u16 = rs_mp_pack_angle_u16(d->yaw);
        wd->team_cmd = (uint8_t)((d->team & 1u) | ((d->cmd & 0x0Fu) << 1u) | (1u << 5u));
        wd->hp = d->hp;
        wd->pad = 0u;
    }
    peer->drone_cursor = (uint16_t)(((int)peer->drone_cursor + RS_SRV_DRONE_BATCH_SZ) % total);
    if (count == 0u) {
        return;
    }
    uint8_t pkt[RS_MP_MTU_BYTES];
    size_t n = rs_mp_encode_drone_batch(pkt, sizeof(pkt), srv->tick, batch, count);
    srv_send_pkt(srv, peer->ip, peer->port, pkt, n);
}

static void send_client_events(struct rs_mp_server *srv, int c)
{
    struct rs_mp_server_peer *peer = &srv->peers[c];
    if (peer->last_event_sent >= srv->next_event_seq) {
        return;
    }
    uint8_t pkt[RS_MP_MTU_BYTES];
    for (int i = 0; i < srv->event_count; ++i) {
        int idx = (srv->event_head - srv->event_count + i + RS_SRV_EVENT_RING) % RS_SRV_EVENT_RING;
        const struct rs_mp_kill_event *ev = &srv->events[idx];
        if (ev->seq > peer->last_event_sent) {
            size_t n = rs_mp_encode_event(pkt, sizeof(pkt), ev);
            srv_send_pkt(srv, peer->ip, peer->port, pkt, n);
            peer->last_event_sent = ev->seq;
        }
    }
}

static void broadcast_client_updates(struct rs_mp_server *srv)
{
    uint32_t snap_parity = srv->tick & 1u;
    for (int c = 0; c < srv->cfg.max_players; ++c) {
        if (!srv->players[c].occupied || !srv->peers[c].remote) {
            continue;
        }
        if ((srv->players[c].flags & RS_MP_PF_DORMANT) != 0u) {
            continue;
        }
        if (((uint32_t)c & 1u) == snap_parity) {
            send_client_snapshot(srv, c);
        }
        if ((srv->tick % 6u) == (uint32_t)(c % 6)) {
            send_client_drones(srv, c);
        }
        send_client_events(srv, c);
    }
}

static void record_tick_ms(struct rs_mp_server *srv, double ms)
{
    srv->tick_ms_ring[srv->tick_ms_head] = ms;
    srv->tick_ms_head = (srv->tick_ms_head + 1) % RS_SRV_TICK_HIST;
    if (srv->tick_ms_count < RS_SRV_TICK_HIST) {
        srv->tick_ms_count++;
    }
    if (ms > srv->tick_max_ms) {
        srv->tick_max_ms = ms;
    }
}

static void step_one_tick(struct rs_mp_server *srv, double now_s)
{
    double t0 = rs_mp_now_s();
    srv->tick++;
    step_timeouts(srv, now_s);
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        if (!srv->players[i].occupied) {
            continue;
        }
        struct rs_mp_input_cmd cmd;
        if ((srv->players[i].flags & RS_MP_PF_BOT) != 0u || !srv->peers[i].has_cmd) {
            cmd = build_ai_cmd(srv, i);
        } else {
            cmd = srv->peers[i].last_cmd;
        }
        step_player_flight(srv, i, &cmd);
        step_player_combat(srv, i, &cmd);
    }
    step_drones(srv);
    step_tracers(srv);
    update_env_counters(srv);
    broadcast_client_updates(srv);
    srv->ticks_completed++;
    record_tick_ms(srv, (rs_mp_now_s() - t0) * 1000.0);
}

static int cmp_double_asc(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da < db) ? -1 : ((da > db) ? 1 : 0);
}

static double percentile_sorted(const double *arr, int n, double pct)
{
    if (n <= 0) {
        return 0.0;
    }
    int idx = (int)floor((pct / 100.0) * (double)(n - 1) + 0.5);
    if (idx < 0) {
        idx = 0;
    }
    if (idx >= n) {
        idx = n - 1;
    }
    return arr[idx];
}

static int count_active_cells(const struct rs_mp_server *srv)
{
    bool used[RS_MP_CELL_COUNT];
    memset(used, 0, sizeof(used));
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        if (srv->players[i].occupied && srv->players[i].cell_id < RS_MP_CELL_COUNT) {
            used[srv->players[i].cell_id] = true;
        }
    }
    int n = 0;
    for (int c = 0; c < RS_MP_CELL_COUNT; ++c) {
        if (used[c]) {
            n++;
        }
    }
    return n;
}

struct rs_mp_server *rs_mp_server_create(const struct rs_mp_server_cfg *cfg)
{
    if (!cfg) {
        return NULL;
    }
    if (!rs_mp_net_init()) {
        return NULL;
    }
    struct rs_mp_server *srv = calloc(1u, sizeof(*srv));
    if (!srv) {
        rs_mp_net_shutdown();
        return NULL;
    }
    srv->cfg = *cfg;
    if (srv->cfg.max_players < 2) {
        srv->cfg.max_players = 2;
    }
    if (srv->cfg.max_players > RS_MP_MAX_PLAYERS) {
        srv->cfg.max_players = RS_MP_MAX_PLAYERS;
    }
    if (srv->cfg.match_secs <= 0) {
        srv->cfg.match_secs = RS_MP_MATCH_SECS;
    }
    const char *host = (cfg->bind_host && cfg->bind_host[0]) ? cfg->bind_host : "0.0.0.0";
    (void)snprintf(srv->bind_host_buf, sizeof(srv->bind_host_buf), "%s", host);
    srv->cfg.bind_host = srv->bind_host_buf;
    srv->sock_fd = rs_mp_udp_open(srv->bind_host_buf, cfg->port, &srv->bound_port);
    if (srv->sock_fd < 0) {
        free(srv);
        rs_mp_net_shutdown();
        return NULL;
    }
    srv->start_s = rs_mp_now_s();
    uint64_t t_ent = (uint64_t)(srv->start_s * 1000000000.0);
    srv->rng_state = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)srv->bound_port << 16) ^
                     (t_ent * 0xBF58476D1CE4E5B9ULL) ^ ((uint64_t)(uintptr_t)srv * 0x94D049BB133111EBULL);
    if (srv->rng_state == 0u) {
        srv->rng_state = 0x9E3779B97F4A7C15ULL;
    }
    srv->last_poll_s = srv->start_s;
    srv->env.version = 1u;
    srv->env.match_duration_ticks = (uint32_t)(srv->cfg.match_secs * RS_MP_SIM_HZ);
    srv->env.sun_warmth = 0.0f;
    srv->env.haze_scale = 1.0f;
    srv->env.cloud_density = 0.85f;
    srv->env.bloom_scale = 1.0f;
    spawn_ai_bots(srv);
    update_env_counters(srv);
    return srv;
}

void rs_mp_server_destroy(struct rs_mp_server *srv)
{
    if (!srv) {
        return;
    }
    rs_mp_udp_close(srv->sock_fd);
    srv->sock_fd = (intptr_t)-1;
    free(srv);
    rs_mp_net_shutdown();
}

uint16_t rs_mp_server_port(const struct rs_mp_server *srv)
{
    return srv ? srv->bound_port : 0u;
}

void rs_mp_server_poll_and_step(struct rs_mp_server *srv, double now_s)
{
    if (!srv) {
        return;
    }
    drain_incoming_udp(srv, now_s);
    double dt_wall = now_s - srv->last_poll_s;
    if (dt_wall < 0.0) {
        dt_wall = 0.0;
    } else if (dt_wall > 0.25) {
        dt_wall = 0.25;
    }
    srv->last_poll_s = now_s;
    srv->step_accum_s += dt_wall;
    int steps = 0;
    while (srv->step_accum_s >= RS_SRV_DT_S && steps < RS_SRV_MAX_STEPS_PER_POLL) {
        srv->step_accum_s -= RS_SRV_DT_S;
        step_one_tick(srv, now_s);
        steps++;
    }
}

void rs_mp_server_set_world_env(struct rs_mp_server *srv, float sun_warmth,
                                float haze_scale, float cloud_density, float bloom_scale)
{
    if (!srv) {
        return;
    }
    srv->env.version++;
    srv->env.activate_tick = srv->tick;
    srv->env.sun_warmth = clamp_f(sun_warmth, -1.0f, 1.0f);
    srv->env.haze_scale = clamp_f(haze_scale, 0.3f, 3.0f);
    srv->env.cloud_density = clamp_f(cloud_density, 0.0f, 2.0f);
    srv->env.bloom_scale = clamp_f(bloom_scale, 0.4f, 2.2f);
    uint8_t pkt[RS_MP_MTU_BYTES];
    size_t n = rs_mp_encode_world_env(pkt, sizeof(pkt), &srv->env);
    for (int i = 0; i < srv->cfg.max_players; ++i) {
        if (srv->players[i].occupied && srv->peers[i].remote) {
            srv_send_pkt(srv, srv->peers[i].ip, srv->peers[i].port, pkt, n);
        }
    }
}

void rs_mp_server_get_metrics(const struct rs_mp_server *srv,
                              struct rs_mp_server_metrics *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!srv) {
        return;
    }
    out->ticks_completed = srv->ticks_completed;
    out->tick_max_ms = srv->tick_max_ms;
    if (srv->tick_ms_count > 0) {
        double *tmp = malloc((size_t)srv->tick_ms_count * sizeof(double));
        if (tmp) {
            memcpy(tmp, srv->tick_ms_ring, (size_t)srv->tick_ms_count * sizeof(double));
            qsort(tmp, (size_t)srv->tick_ms_count, sizeof(double), cmp_double_asc);
            out->tick_p50_ms = percentile_sorted(tmp, srv->tick_ms_count, 50.0);
            out->tick_p95_ms = percentile_sorted(tmp, srv->tick_ms_count, 95.0);
            out->tick_p99_ms = percentile_sorted(tmp, srv->tick_ms_count, 99.0);
            free(tmp);
        }
    }
    double elapsed = rs_mp_now_s() - srv->start_s;
    if (elapsed > 0.001) {
        out->tx_mbps = ((double)srv->bytes_tx * 8.0) / (elapsed * 1e6);
        out->rx_mbps = ((double)srv->bytes_rx * 8.0) / (elapsed * 1e6);
    }
    out->peak_players = srv->peak_players;
    out->active_players = (int)srv->env.active_players;
    out->active_drones = (int)srv->env.active_drones;
    out->active_cells = count_active_cells(srv);
    out->total_kills = srv->total_kills;
    out->total_cell_handoffs = srv->total_cell_handoffs;
    out->duplicate_ownerships = srv->duplicate_ownerships;
    out->duplicate_awards = srv->duplicate_awards;
    out->reconnects_ok = srv->reconnects_ok;
    out->rss_mb = rs_live_rss_mb();
}

static void write_server_report_json(const char *path, const struct rs_mp_server_cfg *cfg,
                                     uint16_t port, double duration_s,
                                     const struct rs_mp_server_metrics *m)
{
    if (!path || !path[0]) {
        return;
    }
    char json[2048];
    int n = snprintf(json, sizeof(json),
                     "{\n"
                     "  \"schema\": \"zcl.rs_mp_server.v1\",\n"
                     "  \"port\": %u,\n"
                     "  \"max_players\": %d,\n"
                     "  \"ai_bot_fill\": %d,\n"
                     "  \"drones_per_player\": %d,\n"
                     "  \"duration_s\": %.3f,\n"
                     "  \"ticks_completed\": %llu,\n"
                     "  \"tick_p50_ms\": %.4f,\n"
                     "  \"tick_p95_ms\": %.4f,\n"
                     "  \"tick_p99_ms\": %.4f,\n"
                     "  \"tick_max_ms\": %.4f,\n"
                     "  \"tx_mbps\": %.4f,\n"
                     "  \"rx_mbps\": %.4f,\n"
                     "  \"peak_players\": %d,\n"
                     "  \"active_players\": %d,\n"
                     "  \"active_drones\": %d,\n"
                     "  \"active_cells\": %d,\n"
                     "  \"total_kills\": %llu,\n"
                     "  \"total_cell_handoffs\": %llu,\n"
                     "  \"duplicate_ownerships\": %llu,\n"
                     "  \"duplicate_awards\": %llu,\n"
                     "  \"reconnects_ok\": %llu,\n"
                     "  \"rss_mb\": %.2f\n"
                     "}\n",
                     (unsigned)port, cfg->max_players, cfg->ai_bot_fill, cfg->drones_per_player,
                     duration_s, (unsigned long long)m->ticks_completed, m->tick_p50_ms,
                     m->tick_p95_ms, m->tick_p99_ms, m->tick_max_ms, m->tx_mbps, m->rx_mbps,
                     m->peak_players, m->active_players, m->active_drones, m->active_cells,
                     (unsigned long long)m->total_kills,
                     (unsigned long long)m->total_cell_handoffs,
                     (unsigned long long)m->duplicate_ownerships,
                     (unsigned long long)m->duplicate_awards,
                     (unsigned long long)m->reconnects_ok, m->rss_mb);
    if (n > 0 && (size_t)n < sizeof(json)) {
        (void)rs_live_write_file_atomic(path, json, (size_t)n);
    }
}

int rs_mp_server_run_standalone(const struct rs_mp_server_cfg *cfg, double duration_s,
                                const char *report_json_path)
{
    struct rs_mp_server *srv = rs_mp_server_create(cfg);
    if (!srv) {
        (void)fprintf(stderr, "rs_mp_server: failed to start UDP server\n");
        return 1;
    }
    uint16_t port = rs_mp_server_port(srv);
    (void)printf("[rs_mp_server] listening on %s:%u (max=%d bots=%d drones/p=%d)\n",
                 srv->bind_host_buf, (unsigned)port, srv->cfg.max_players,
                 srv->cfg.ai_bot_fill, srv->cfg.drones_per_player);
    (void)fflush(stdout);

    double t_start = rs_mp_now_s();
    for (;;) {
        double now = rs_mp_now_s();
        if (duration_s > 0.0 && (now - t_start) >= duration_s) {
            break;
        }
        rs_mp_server_poll_and_step(srv, now);
        if (srv->step_accum_s < RS_SRV_DT_S * 0.75) {
            rs_mp_sleep_ms(1u);
        }
    }
    struct rs_mp_server_metrics m;
    rs_mp_server_get_metrics(srv, &m);
    double elapsed = rs_mp_now_s() - t_start;
    (void)printf("[rs_mp_server] ticks=%llu p50=%.3fms p95=%.3fms p99=%.3fms max=%.3fms "
                 "peak=%d kills=%llu handoffs=%llu reconn=%llu tx=%.2fMbps rss=%.1fMB\n",
                 (unsigned long long)m.ticks_completed, m.tick_p50_ms, m.tick_p95_ms,
                 m.tick_p99_ms, m.tick_max_ms, m.peak_players,
                 (unsigned long long)m.total_kills,
                 (unsigned long long)m.total_cell_handoffs,
                 (unsigned long long)m.reconnects_ok, m.tx_mbps, m.rss_mb);
    write_server_report_json(report_json_path, &srv->cfg, port, elapsed, &m);
    rs_mp_server_destroy(srv);
    return 0;
}
