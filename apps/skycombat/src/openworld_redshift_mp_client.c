/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: Sky War 256 GPU client networking, prediction, reconciliation, interpolation, and showcase camera. */

#include "sky_combat/openworld_redshift_mp.h"
#include "base/serialize_le.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static const float RS_MP_PI = 3.14159265358979323846f;
static const float RS_MP_TAU = 6.28318530717958647692f;
static const double RS_MP_INTERP_DELAY_S = 0.085;
static const float RS_MP_MAX_EXTRAP_S = 0.18f;
static const double RS_MP_DORMANT_S = 4.0;
static const double RS_MP_INPUT_INTERVAL_S = 0.033;
static const double RS_MP_JOIN_RETRY_S = 0.35;
static const double RS_MP_SNAPSHOT_TIMEOUT_S = 3.0;

enum {
    RS_MP_MAX_DRAIN_PKTS = 64,
    RS_MP_SNAP_ENT_CAP = 64,
    RS_MP_DRONE_BATCH_CAP = 80,
    RS_MP_INVALID_SLOT = 0xFFFFu,
    RS_MP_CLOCK_SLOTS = 8,
};

struct rs_mp_client_clock {
    const struct rs_mp_client *owner;
    double last_update_s;
    double bw_window_s;
    uint64_t bw_prev_tx;
    uint64_t bw_prev_rx;
    uint32_t last_rtt_ack;
    uint32_t tracer_cursor;
};

struct rs_mp_showcase_pose {
    struct rs_vec3 pos;
    struct rs_vec3 fwd;
    float yaw;
    float pitch;
    float roll;
    float speed;
    bool valid;
};

struct rs_mp_showcase_shot {
    struct rs_vec3 eye;
    struct rs_vec3 target;
    float fov_deg;
    float bank;
    float shake;
    float dof_strength;
    bool cockpit;
};

static struct rs_mp_client_clock g_client_clocks[RS_MP_CLOCK_SLOTS];

static float mp_clampf(float v, float lo, float hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static double mp_clampd(double v, double lo, double hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static float mp_lerpf(float a, float b, float t)
{
    return a + (b - a) * t;
}

static float mp_smoothstep(float t, float a, float b)
{
    float u = mp_clampf((t - a) / (b - a), 0.0f, 1.0f);
    return u * u * (3.0f - 2.0f * u);
}

static float mp_wrap_pi(float a)
{
    return remainderf(a, RS_MP_TAU);
}

static float mp_lerp_angle(float a, float b, float t)
{
    return mp_wrap_pi(a + mp_wrap_pi(b - a) * t);
}

static struct rs_vec3 mp_dir_from_angles(float yaw, float pitch)
{
    float cp = cosf(pitch);
    return rs_v3(sinf(yaw) * cp, sinf(pitch), cosf(yaw) * cp);
}

static void mp_copy_str(char *dst, size_t cap, const char *src, const char *fallback)
{
    const char *use = (src != NULL && src[0] != '\0') ? src : fallback;
    size_t len = strlen(use);
    if (cap == 0u) {
        return;
    }
    if (len >= cap) {
        len = cap - 1u;
    }
    memcpy(dst, use, len);
    dst[len] = '\0';
}

static void mp_put_u16_le(uint8_t *dst, uint16_t v)
{
    zcl_write_u16_le(dst, v);
}

static void mp_put_u32_le(uint8_t *dst, uint32_t v)
{
    zcl_write_u32_le(dst, v);
}

static void mp_put_u64_le(uint8_t *dst, uint64_t v)
{
    zcl_write_u64_le(dst, v);
}

static struct rs_mp_client_clock *mp_clock_for(const struct rs_mp_client *c, double now_s)
{
    int free_idx = -1;
    for (int i = 0; i < RS_MP_CLOCK_SLOTS; ++i) {
        if (g_client_clocks[i].owner == c) {
            return &g_client_clocks[i];
        }
        if (free_idx < 0 && g_client_clocks[i].owner == NULL) {
            free_idx = i;
        }
    }
    int slot = (free_idx >= 0) ? free_idx : 0;
    struct rs_mp_client_clock *clk = &g_client_clocks[slot];
    memset(clk, 0, sizeof *clk);
    clk->owner = c;
    clk->last_update_s = now_s;
    clk->bw_window_s = now_s;
    return clk;
}

static void mp_clock_reset(const struct rs_mp_client *c)
{
    for (int i = 0; i < RS_MP_CLOCK_SLOTS; ++i) {
        if (g_client_clocks[i].owner == c) {
            memset(&g_client_clocks[i], 0, sizeof g_client_clocks[i]);
        }
    }
}

static bool mp_send_packet(struct rs_mp_client *c, const uint8_t *buf, size_t len)
{
    if (c->sock_fd < 0 || len == 0u || c->server_port == 0u) {
        return false;
    }
    int sent = rs_mp_udp_send_to(c->sock_fd, c->server_host, c->server_port, buf, len);
    if (sent <= 0) {
        return false;
    }
    c->stats.packets_tx++;
    c->stats.bytes_tx += (uint64_t)sent;
    return true;
}

static void mp_send_join_req(struct rs_mp_client *c, double now_s)
{
    uint8_t buf[RS_MP_MTU_BYTES];
    uint8_t flags = c->local_is_gpu ? (uint8_t)RS_MP_PF_GPU_CLIENT : 0u;
    size_t n = rs_mp_encode_join_req(buf, sizeof buf, c->session_token, c->preferred_team,
                                     c->local_aircraft_kind, flags, c->callsign);
    (void)mp_send_packet(c, buf, n);
    c->last_join_tx_s = now_s;
}

static void mp_send_leave_pkt(struct rs_mp_client *c)
{
    uint8_t buf[18];
    mp_put_u32_le(buf, (uint32_t)RS_MP_WIRE_MAGIC);
    buf[4] = (uint8_t)RS_MP_WIRE_VERSION;
    buf[5] = (uint8_t)RS_MP_PKT_LEAVE;
    mp_put_u16_le(buf + 6, 10u);
    mp_put_u16_le(buf + 8, c->local_slot);
    mp_put_u64_le(buf + 10, c->session_token);
    (void)mp_send_packet(c, buf, sizeof buf);
}

static void mp_push_kill_feed(struct rs_mp_client *c, const struct rs_mp_kill_event *ev)
{
    int keep = c->kill_feed_count;
    if (keep >= RS_MP_MAX_KILL_FEED) {
        keep = RS_MP_MAX_KILL_FEED - 1;
    }
    for (int i = keep; i > 0; --i) {
        c->kill_feed[i] = c->kill_feed[i - 1];
    }
    c->kill_feed[0] = *ev;
    c->kill_feed[0].age_s = 0.0f;
    c->kill_feed_count = keep + 1;
}

static void mp_spawn_tracer(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                            uint16_t owner_slot, uint8_t team,
                            struct rs_vec3 pos, struct rs_vec3 vel)
{
    uint32_t idx = clk->tracer_cursor % (uint32_t)RS_MP_MAX_TRACERS;
    clk->tracer_cursor++;
    struct rs_mp_tracer *tr = &c->tracers[idx];
    tr->active = true;
    tr->team = team;
    tr->owner_slot = owner_slot;
    tr->pos = pos;
    tr->vel = vel;
    tr->life = 0.85f;
    tr->max_life = 0.85f;
}

static const struct rs_mp_pred_entry *mp_find_pred(const struct rs_mp_client *c, uint32_t seq)
{
    if (seq == 0u) {
        return NULL;
    }
    for (int i = 0; i < RS_MP_PRED_DEPTH; ++i) {
        if (c->pred[i].valid && c->pred[i].seq == seq) {
            return &c->pred[i];
        }
    }
    return NULL;
}

static void mp_update_rtt(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                          uint32_t ack_seq, double now_s)
{
    if (ack_seq == 0u || ack_seq <= clk->last_rtt_ack) {
        return;
    }
    const struct rs_mp_pred_entry *pe = mp_find_pred(c, ack_seq);
    if (pe == NULL) {
        return;
    }
    clk->last_rtt_ack = ack_seq;
    double now_ms = (now_s - c->connect_start_s) * 1000.0;
    double sample_ms = mp_clampd(now_ms - (double)pe->tick, 0.2, 2000.0);
    if (c->stats.rtt_ms <= 0.0) {
        c->stats.rtt_ms = sample_ms;
        return;
    }
    double diff = fabs(sample_ms - c->stats.rtt_ms);
    c->stats.jitter_ms = c->stats.jitter_ms * 0.875 + diff * 0.125;
    c->stats.rtt_ms = c->stats.rtt_ms * 0.85 + sample_ms * 0.15;
}

static float mp_reconcile_blend(float err_m)
{
    if (err_m > 45.0f) {
        return 1.0f;
    }
    if (err_m < 18.0f) {
        return 0.15f;
    }
    return mp_lerpf(0.15f, 0.65f, (err_m - 18.0f) / 27.0f);
}

static void mp_reconcile_local(struct rs_mp_client *c, struct rs_session *s, uint32_t ack_seq,
                               struct rs_vec3 srv_pos, float srv_yaw, float srv_pitch,
                               float srv_roll, float srv_speed)
{
    const struct rs_mp_pred_entry *pe = mp_find_pred(c, ack_seq);
    struct rs_vec3 ref_pos = (pe != NULL) ? pe->pos : s->pilot.pos;
    struct rs_vec3 delta = rs_v3_sub(srv_pos, ref_pos);
    float err_m = rs_v3_len(delta);
    c->stats.last_correction_m = (double)err_m;
    if (err_m <= 0.35f) {
        return;
    }
    c->stats.corrections++;
    if ((double)err_m > c->stats.max_correction_m) {
        c->stats.max_correction_m = (double)err_m;
    }
    float alpha = mp_reconcile_blend(err_m);
    if (alpha >= 1.0f) {
        s->pilot.pos = srv_pos;
        s->pilot.yaw = srv_yaw;
        s->pilot.flight = mp_clampf(srv_pitch, -1.2f, 1.2f);
        s->pilot.roll = srv_roll;
        s->pilot.speed = mp_clampf(srv_speed, 19.0f, 82.0f);
        return;
    }
    if (pe != NULL) {
        s->pilot.pos = rs_v3_mad(s->pilot.pos, delta, alpha);
        s->pilot.yaw = mp_wrap_pi(s->pilot.yaw + mp_wrap_pi(srv_yaw - pe->yaw) * alpha);
        s->pilot.flight = mp_clampf(s->pilot.flight + (srv_pitch - pe->pitch) * alpha, -1.2f, 1.2f);
        s->pilot.roll = mp_wrap_pi(s->pilot.roll + mp_wrap_pi(srv_roll - pe->roll) * alpha);
        return;
    }
    s->pilot.pos = rs_v3_mix(s->pilot.pos, srv_pos, alpha);
    s->pilot.yaw = mp_lerp_angle(s->pilot.yaw, srv_yaw, alpha);
    s->pilot.flight = mp_clampf(mp_lerpf(s->pilot.flight, srv_pitch, alpha), -1.2f, 1.2f);
    s->pilot.roll = mp_lerp_angle(s->pilot.roll, srv_roll, alpha);
}

static void mp_push_player_sample(struct rs_mp_player *p, uint32_t srv_tick, double now_s,
                                  struct rs_vec3 pos, struct rs_vec3 vel,
                                  float yaw, float pitch, float roll, float speed)
{
    struct rs_mp_sample *sm = &p->hist[p->hist_head];
    sm->server_tick = srv_tick;
    sm->recv_time_s = now_s;
    sm->pos = pos;
    sm->vel = vel;
    sm->yaw = yaw;
    sm->pitch = pitch;
    sm->roll = roll;
    sm->speed = speed;
    sm->flags = p->flags;
    sm->hp = p->hp;
    sm->cell_id = p->cell_id;
    sm->valid = true;
    p->hist_head = (p->hist_head + 1) % RS_MP_HIST_DEPTH;
    if (p->hist_count < RS_MP_HIST_DEPTH) {
        p->hist_count++;
    }
}

static void mp_apply_wire_entity(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                                 struct rs_session *s, const struct rs_mp_wire_entity *e,
                                 uint32_t srv_tick, uint32_t ack_seq, double now_s)
{
    if (e->slot >= RS_MP_MAX_PLAYERS) {
        return;
    }
    struct rs_mp_player *p = &c->players[e->slot];
    struct rs_vec3 pos = rs_v3((float)e->pos_dm[0] * 0.1f, (float)e->pos_dm[1] * 0.1f,
                               (float)e->pos_dm[2] * 0.1f);
    struct rs_vec3 vel = rs_v3((float)e->vel_dmps[0] * 0.1f, (float)e->vel_dmps[1] * 0.1f,
                               (float)e->vel_dmps[2] * 0.1f);
    float yaw = rs_mp_unpack_angle_u16(e->yaw_u16);
    float pitch = rs_mp_unpack_signed_angle(e->pitch_i16, RS_MP_PI * 0.5f);
    float roll = rs_mp_unpack_signed_angle(e->roll_i16, RS_MP_PI);
    float speed = rs_v3_len(vel);
    uint8_t team = (uint8_t)(e->team_aircraft & 1u);

    if (e->slot == c->local_slot && p->occupied && p->cell_id != e->cell_id) {
        c->stats.cell_handoffs++;
    }
    if (!p->occupied || p->generation != e->generation) {
        p->hist_head = 0;
        p->hist_count = 0;
        p->pos = pos;
        p->vel = vel;
        p->yaw = yaw;
        p->pitch = pitch;
        p->roll = roll;
        p->speed = speed;
        if (p->callsign[0] == '\0') {
            (void)snprintf(p->callsign, sizeof p->callsign, "%s-%03u",
                           (team == RS_MP_TEAM_BLUE) ? "BLU" : "RED",
                           (unsigned)(e->slot % 1000u));
        }
    }
    p->occupied = true;
    p->slot = e->slot;
    p->generation = e->generation;
    p->team = team;
    p->aircraft_kind = (uint8_t)((e->team_aircraft >> 1u) & 1u);
    p->hp = e->hp;
    p->flags = (uint8_t)(e->flags & (uint8_t)~RS_MP_PF_DORMANT);
    p->cell_id = e->cell_id;
    p->score = (int32_t)e->score_lo;
    p->last_seen_tick = srv_tick;
    p->last_rx_s = now_s;
    mp_push_player_sample(p, srv_tick, now_s, pos, vel, yaw, pitch, roll, speed);

    if (e->slot == c->local_slot) {
        if (s != NULL) {
            mp_reconcile_local(c, s, ack_seq, pos, yaw, pitch, roll, speed);
        }
        return;
    }
    if ((e->flags & RS_MP_PF_FIRING) != 0u) {
        struct rs_vec3 dir = mp_dir_from_angles(yaw, pitch);
        mp_spawn_tracer(c, clk, e->slot, team, rs_v3_mad(pos, dir, 4.0f),
                        rs_v3_mad(vel, dir, 260.0f));
    }
}

static bool mp_try_handle_snapshot(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                                   struct rs_session *s, const uint8_t *pkt, size_t len,
                                   double now_s)
{
    uint32_t srv_tick = 0u;
    uint32_t ack_seq = 0u;
    uint8_t page_idx = 0u;
    uint8_t page_count = 0u;
    struct rs_mp_world_env env;
    struct rs_mp_wire_entity ents[RS_MP_SNAP_ENT_CAP];
    size_t ent_count = 0u;

    if (!rs_mp_decode_snapshot(pkt, len, &srv_tick, &ack_seq, &page_idx, &page_count,
                               &env, ents, RS_MP_SNAP_ENT_CAP, &ent_count)) {
        return false;
    }
    (void)page_idx;
    (void)page_count;
    c->env = env;
    if (srv_tick >= c->server_tick) {
        c->server_tick = srv_tick;
    }
    c->last_snapshot_s = now_s;
    if (c->stats.avg_snapshot_bytes <= 0.0) {
        c->stats.avg_snapshot_bytes = (double)len;
    } else {
        c->stats.avg_snapshot_bytes = c->stats.avg_snapshot_bytes * 0.90 + (double)len * 0.10;
    }
    mp_update_rtt(c, clk, ack_seq, now_s);
    for (size_t i = 0u; i < ent_count; ++i) {
        mp_apply_wire_entity(c, clk, s, &ents[i], srv_tick, ack_seq, now_s);
    }
    return true;
}

static void mp_apply_wire_drone(struct rs_mp_client *c, const struct rs_mp_wire_drone *wd)
{
    if (wd->drone_idx >= RS_MP_MAX_DRONES) {
        return;
    }
    struct rs_mp_drone *d = &c->drones[wd->drone_idx];
    struct rs_vec3 rel = rs_v3((float)wd->rel_dm[0] * 0.1f, (float)wd->rel_dm[1] * 0.1f,
                               (float)wd->rel_dm[2] * 0.1f);
    struct rs_vec3 target = rel;
    if (wd->owner_slot < RS_MP_MAX_PLAYERS && c->players[wd->owner_slot].occupied) {
        target = rs_v3_add(c->players[wd->owner_slot].pos, rel);
    }
    float target_yaw = rs_mp_unpack_angle_u16(wd->yaw_u16);
    bool active = ((wd->team_cmd >> 5u) & 1u) != 0u;

    if (!d->active || rs_v3_len(rs_v3_sub(target, d->pos)) > 120.0f) {
        d->pos = target;
        d->vel = rs_v3(0.0f, 0.0f, 0.0f);
        d->yaw = target_yaw;
    } else {
        struct rs_vec3 prev = d->pos;
        d->pos = rs_v3_mix(d->pos, target, 0.35f);
        d->vel = rs_v3_mul(rs_v3_sub(d->pos, prev), 20.0f);
        d->yaw = mp_lerp_angle(d->yaw, target_yaw, 0.35f);
    }
    d->active = active;
    d->drone_idx = wd->drone_idx;
    d->owner_slot = wd->owner_slot;
    d->wing_idx = (uint8_t)(wd->drone_idx % RS_MP_DRONES_PER_PLAYER);
    d->team = (uint8_t)(wd->team_cmd & 1u);
    d->cmd = (uint8_t)((wd->team_cmd >> 1u) & 0x0Fu);
    d->hp = wd->hp;
}

static bool mp_try_handle_drone_batch(struct rs_mp_client *c, const uint8_t *pkt, size_t len)
{
    uint32_t srv_tick = 0u;
    struct rs_mp_wire_drone wds[RS_MP_DRONE_BATCH_CAP];
    size_t count = 0u;

    if (!rs_mp_decode_drone_batch(pkt, len, &srv_tick, wds, RS_MP_DRONE_BATCH_CAP, &count)) {
        return false;
    }
    if (srv_tick >= c->server_tick) {
        c->server_tick = srv_tick;
    }
    for (size_t i = 0u; i < count; ++i) {
        mp_apply_wire_drone(c, &wds[i]);
    }
    return true;
}

static bool mp_try_handle_event(struct rs_mp_client *c, const uint8_t *pkt, size_t len)
{
    struct rs_mp_kill_event ev;
    if (!rs_mp_decode_event(pkt, len, &ev)) {
        return false;
    }
    if (ev.seq <= c->last_event_seq) {
        return true;
    }
    c->last_event_seq = ev.seq;
    mp_push_kill_feed(c, &ev);
    if (ev.kind == 0u) {
        if (ev.killer_slot == c->local_slot && ev.victim_slot != c->local_slot) {
            c->hit_marker_timer = 0.45f;
        }
        if (ev.victim_slot == c->local_slot) {
            c->damage_flash_timer = 0.65f;
        }
    }
    return true;
}

static bool mp_try_handle_join_ack(struct rs_mp_client *c, const uint8_t *pkt,
                                   size_t len, double now_s)
{
    uint16_t slot = 0u;
    uint16_t gen = 0u;
    uint32_t player_id = 0u;
    uint64_t token = 0u;
    uint8_t team = 0u;
    uint32_t srv_tick = 0u;
    uint8_t cell_id = 0u;

    if (!rs_mp_decode_join_ack(pkt, len, &slot, &gen, &player_id, &token,
                               &team, &srv_tick, &cell_id)) {
        return false;
    }
    if (slot >= RS_MP_MAX_PLAYERS) {
        return true;
    }
    bool reconnecting = (c->state == RS_MP_CONN_RECONNECTING);
    c->local_slot = slot;
    c->local_generation = gen;
    c->local_player_id = player_id;
    c->session_token = token;
    c->preferred_team = team;
    c->local_aircraft_kind = (team == RS_MP_TEAM_BLUE) ? 1u : 0u;
    c->server_tick = srv_tick;
    c->last_snapshot_s = now_s;
    if (reconnecting) {
        c->last_reconnect_latency_ms = mp_clampd((now_s - c->last_join_tx_s) * 1000.0, 0.0, 60000.0);
    } else if (c->first_join_latency_ms <= 0.0) {
        c->first_join_latency_ms = mp_clampd((now_s - c->connect_start_s) * 1000.0, 0.0, 60000.0);
    }
    c->state = RS_MP_CONN_JOINED;

    struct rs_mp_player *lp = &c->players[slot];
    lp->occupied = true;
    lp->slot = slot;
    lp->generation = gen;
    lp->player_id = player_id;
    lp->session_token = token;
    lp->team = team;
    lp->aircraft_kind = c->local_aircraft_kind;
    lp->cell_id = cell_id;
    lp->flags |= (uint8_t)(RS_MP_PF_ALIVE | (c->local_is_gpu ? RS_MP_PF_GPU_CLIENT : 0u));
    lp->last_rx_s = now_s;
    mp_copy_str(lp->callsign, sizeof lp->callsign, c->callsign, "PILOT");
    return true;
}

static bool mp_try_handle_world_env(struct rs_mp_client *c, const uint8_t *pkt, size_t len)
{
    struct rs_mp_world_env env;
    if (!rs_mp_decode_world_env(pkt, len, &env)) {
        return false;
    }
    c->env = env;
    return true;
}

static void mp_handle_packet(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                             struct rs_session *s, const uint8_t *pkt, size_t len, double now_s)
{
    if (mp_try_handle_snapshot(c, clk, s, pkt, len, now_s)) {
        return;
    }
    if (mp_try_handle_drone_batch(c, pkt, len)) {
        return;
    }
    if (mp_try_handle_event(c, pkt, len)) {
        return;
    }
    if (mp_try_handle_join_ack(c, pkt, len, now_s)) {
        return;
    }
    (void)mp_try_handle_world_env(c, pkt, len);
}

static void mp_drain_packets(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                             struct rs_session *s, double now_s)
{
    if (c->sock_fd < 0) {
        return;
    }
    for (int i = 0; i < RS_MP_MAX_DRAIN_PKTS; ++i) {
        uint8_t pkt[RS_MP_MTU_BYTES + 64];
        char peer_ip[64];
        uint16_t peer_port = 0u;
        int n = rs_mp_udp_recv_from(c->sock_fd, pkt, sizeof pkt, peer_ip, sizeof peer_ip,
                                    &peer_port);
        if (n <= 0) {
            break;
        }
        c->stats.packets_rx++;
        c->stats.bytes_rx += (uint64_t)n;
        mp_handle_packet(c, clk, s, pkt, (size_t)n, now_s);
    }
}

static void mp_update_reconnect(struct rs_mp_client *c, double now_s)
{
    if (c->state == RS_MP_CONN_CONNECTING) {
        if (now_s - c->last_join_tx_s >= RS_MP_JOIN_RETRY_S) {
            mp_send_join_req(c, now_s);
        }
        return;
    }
    if (c->state == RS_MP_CONN_JOINED) {
        if (now_s - c->last_snapshot_s > RS_MP_SNAPSHOT_TIMEOUT_S) {
            c->state = RS_MP_CONN_RECONNECTING;
            c->stats.reconnect_count++;
            mp_send_join_req(c, now_s);
        }
        return;
    }
    if (c->state == RS_MP_CONN_RECONNECTING && now_s - c->last_join_tx_s >= RS_MP_JOIN_RETRY_S) {
        mp_send_join_req(c, now_s);
    }
}

static void mp_sync_local_slot_pose(struct rs_mp_client *c, const struct rs_session *s,
                                    double now_s)
{
    if (s == NULL || c->local_slot >= RS_MP_MAX_PLAYERS) {
        return;
    }
    struct rs_mp_player *lp = &c->players[c->local_slot];
    struct rs_basis fb = rs_sim_flight_basis(s->pilot, false);
    lp->occupied = true;
    lp->pos = s->pilot.pos;
    lp->vel = rs_v3_mul(fb.z, s->pilot.speed);
    lp->yaw = s->pilot.yaw;
    lp->pitch = s->pilot.flight;
    lp->roll = s->pilot.roll;
    lp->speed = s->pilot.speed;
    lp->prop_angle = s->prop_angle;
    lp->cell_id = rs_mp_cell_for_pos(s->pilot.pos);
    lp->last_rx_s = now_s;
    if (c->local_is_gpu) {
        lp->flags |= (uint8_t)RS_MP_PF_GPU_CLIENT;
    }
}

static void mp_record_pred(struct rs_mp_client *c, const struct rs_session *s,
                           const struct rs_mp_input_cmd *cmd, double now_s)
{
    struct rs_mp_pred_entry *pe = &c->pred[c->pred_head];
    memset(pe, 0, sizeof *pe);
    pe->seq = cmd->seq;
    pe->tick = (uint32_t)mp_clampd((now_s - c->connect_start_s) * 1000.0, 0.0, 4000000000.0);
    pe->cmd = *cmd;
    if (s != NULL) {
        struct rs_basis fb = rs_sim_flight_basis(s->pilot, false);
        pe->pos = s->pilot.pos;
        pe->vel = rs_v3_mul(fb.z, s->pilot.speed);
        pe->yaw = s->pilot.yaw;
        pe->pitch = s->pilot.flight;
        pe->roll = s->pilot.roll;
        pe->speed = s->pilot.speed;
    }
    pe->valid = true;
    c->pred_head = (c->pred_head + 1) % RS_MP_PRED_DEPTH;
}

static void mp_send_local_input(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                                const struct rs_session *s, float roll_in, float pitch_in,
                                float power_in, bool boost_in, bool fire_in, double now_s)
{
    if (c->state != RS_MP_CONN_JOINED || now_s - c->last_send_s < RS_MP_INPUT_INTERVAL_S) {
        return;
    }
    c->last_send_s = now_s;
    c->input_seq++;

    struct rs_mp_input_cmd cmd;
    memset(&cmd, 0, sizeof cmd);
    cmd.seq = c->input_seq;
    cmd.client_tick = (s != NULL) ? (uint32_t)s->tick : c->input_seq;
    cmd.ack_server_tick = c->server_tick;
    cmd.roll_i16 = (int16_t)lrintf(mp_clampf(roll_in, -1.0f, 1.0f) * 32767.0f);
    cmd.pitch_i16 = (int16_t)lrintf(mp_clampf(pitch_in, -1.0f, 1.0f) * 32767.0f);
    cmd.throttle_u16 = (uint16_t)lrintf(mp_clampf(power_in, 0.0f, 1.0f) * 65535.0f);
    cmd.buttons = (uint8_t)((boost_in ? 1u : 0u) | (fire_in ? 2u : 0u) |
                            ((s != NULL && !s->manual) ? 4u : 0u));
    cmd.drone_cmd = c->active_drone_cmd;
    if (c->local_slot < RS_MP_MAX_PLAYERS) {
        cmd.defend_x = c->players[c->local_slot].defend_pos.x;
        cmd.defend_z = c->players[c->local_slot].defend_pos.z;
    }
    mp_record_pred(c, s, &cmd, now_s);

    uint8_t buf[RS_MP_MTU_BYTES];
    size_t n = rs_mp_encode_input(buf, sizeof buf, c->local_slot, c->session_token, &cmd);
    (void)mp_send_packet(c, buf, n);

    if (fire_in && s != NULL) {
        struct rs_basis b = rs_sim_flight_basis(s->pilot, true);
        struct rs_vec3 vel = rs_v3_mul(b.z, s->pilot.speed + 260.0f);
        mp_spawn_tracer(c, clk, c->local_slot, c->preferred_team,
                        rs_basis_local(b, -2.1f, -0.1f, 2.5f), vel);
        mp_spawn_tracer(c, clk, c->local_slot, c->preferred_team,
                        rs_basis_local(b, 2.1f, -0.1f, 2.5f), vel);
    }
}

static void mp_step_effects(struct rs_mp_client *c, float dt)
{
    c->hit_marker_timer = fmaxf(0.0f, c->hit_marker_timer - dt);
    c->damage_flash_timer = fmaxf(0.0f, c->damage_flash_timer - dt);
    if (c->spec_mode == RS_MP_SPEC_AUTO_SHOWCASE) {
        c->showcase_time_s = fmodf(c->showcase_time_s + dt, 90.0f);
    }
    for (int i = 0; i < RS_MP_MAX_TRACERS; ++i) {
        struct rs_mp_tracer *tr = &c->tracers[i];
        if (!tr->active) {
            continue;
        }
        tr->pos = rs_v3_mad(tr->pos, tr->vel, dt);
        tr->life -= dt;
        if (tr->life <= 0.0f) {
            tr->active = false;
        }
    }
    for (int i = 0; i < c->kill_feed_count; ++i) {
        c->kill_feed[i].age_s += dt;
    }
    while (c->kill_feed_count > 0 && c->kill_feed[c->kill_feed_count - 1].age_s > 10.0f) {
        c->kill_feed_count--;
    }
}

static void mp_hermite_apply(struct rs_mp_player *p, const struct rs_mp_sample *sa,
                             const struct rs_mp_sample *sb, double render_t)
{
    double span = sb->recv_time_s - sa->recv_time_s;
    if (span <= 1e-4) {
        p->pos = sb->pos;
        p->vel = sb->vel;
        p->yaw = sb->yaw;
        p->pitch = sb->pitch;
        p->roll = sb->roll;
        p->speed = sb->speed;
        return;
    }
    float u = mp_clampf((float)((render_t - sa->recv_time_s) / span), 0.0f, 1.0f);
    float u2 = u * u;
    float u3 = u2 * u;
    float h00 = 2.0f * u3 - 3.0f * u2 + 1.0f;
    float h10 = u3 - 2.0f * u2 + u;
    float h01 = -2.0f * u3 + 3.0f * u2;
    float h11 = u3 - u2;
    float dtf = (float)span;

    struct rs_vec3 p0 = rs_v3_mad(rs_v3_mul(sa->pos, h00), sa->vel, h10 * dtf);
    struct rs_vec3 p1 = rs_v3_mad(rs_v3_mul(sb->pos, h01), sb->vel, h11 * dtf);
    p->pos = rs_v3_add(p0, p1);
    p->vel = rs_v3_mix(sa->vel, sb->vel, u);
    p->yaw = mp_lerp_angle(sa->yaw, sb->yaw, u);
    p->pitch = mp_lerp_angle(sa->pitch, sb->pitch, u);
    p->roll = mp_lerp_angle(sa->roll, sb->roll, u);
    p->speed = mp_lerpf(sa->speed, sb->speed, u);
}

static void mp_extrapolate_player(struct rs_mp_player *p, const struct rs_mp_sample *newest,
                                  double render_t)
{
    float dt = mp_clampf((float)(render_t - newest->recv_time_s), 0.0f, RS_MP_MAX_EXTRAP_S);
    float damp = expf(-3.0f * dt);
    float eff_dt = (1.0f - damp) / 3.0f;
    p->pos = rs_v3_mad(newest->pos, newest->vel, eff_dt);
    p->vel = rs_v3_mul(newest->vel, damp);
    p->yaw = newest->yaw;
    p->pitch = newest->pitch;
    p->roll = newest->roll;
    p->speed = newest->speed;
}

static void mp_interp_one_remote(struct rs_mp_player *p, double render_t, double now_s, float dt)
{
    if (now_s - p->last_rx_s > RS_MP_DORMANT_S) {
        p->flags |= (uint8_t)RS_MP_PF_DORMANT;
        return;
    }
    p->flags &= (uint8_t)~RS_MP_PF_DORMANT;
    p->prop_angle = fmodf(p->prop_angle + dt * 55.0f, RS_MP_TAU);
    if (p->hist_count <= 0) {
        return;
    }
    int oldest = (p->hist_head - p->hist_count + RS_MP_HIST_DEPTH) % RS_MP_HIST_DEPTH;
    int prev_idx = oldest;
    for (int k = 0; k < p->hist_count; ++k) {
        int idx = (oldest + k) % RS_MP_HIST_DEPTH;
        if (p->hist[idx].recv_time_s >= render_t) {
            if (k == 0) {
                mp_hermite_apply(p, &p->hist[idx], &p->hist[idx], render_t);
            } else {
                mp_hermite_apply(p, &p->hist[prev_idx], &p->hist[idx], render_t);
            }
            return;
        }
        prev_idx = idx;
    }
    mp_extrapolate_player(p, &p->hist[prev_idx], render_t);
}

static void rs_mp_interpolate_remotes(struct rs_mp_client *c, double now_s, float dt)
{
    double render_t = now_s - RS_MP_INTERP_DELAY_S;
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        if ((uint16_t)i == c->local_slot || !c->players[i].occupied) {
            continue;
        }
        mp_interp_one_remote(&c->players[i], render_t, now_s, dt);
    }
}

static void mp_sync_world_env(const struct rs_mp_client *c, struct rs_session *s)
{
    if (s == NULL) {
        return;
    }
    if (!s->live_rules_active) {
        s->live_trail_rgb = rs_v3(0.906f, 0.945f, 1.0f);
        s->live_trail_intensity = 1.0f;
        s->live_trail_width = 1.0f;
        s->live_trail_always_on = 0.0f;
        s->live_exhaust_rgb = rs_v3(0.455f, 0.439f, 0.424f);
        s->live_exhaust_intensity = 1.0f;
        s->live_boost_flame = 0.0f;
        s->live_roll_scale = 1.0f;
        s->live_pitch_scale = 1.0f;
        s->live_thrust_scale = 1.0f;
        s->live_boost_power_scale = 1.0f;
        s->live_rival_speed_scale = 1.0f;
        s->live_rival_agility_scale = 1.0f;
    }
    float warmth = mp_clampf(c->env.sun_warmth, -1.0f, 1.0f);
    float sunset = fmaxf(0.0f, warmth);
    s->live_rules_active = true;
    s->live_sun_warmth = warmth;
    s->live_haze_scale = mp_clampf(c->env.haze_scale, 0.3f, 3.0f);
    s->live_bloom_scale = mp_clampf(c->env.bloom_scale, 0.4f, 2.2f);
    s->live_cloud_tint = rs_v3(1.0f + 0.14f * sunset, 1.0f - 0.14f * sunset, 1.0f - 0.34f * sunset);
}

static void mp_recount_participants(struct rs_mp_client *c)
{
    int humans = 0;
    int gpus = 0;
    int headless = 0;
    int bots = 0;
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        const struct rs_mp_player *p = &c->players[i];
        if (!p->occupied || (p->flags & RS_MP_PF_DORMANT) != 0u) {
            continue;
        }
        if ((p->flags & RS_MP_PF_BOT) != 0u) {
            bots++;
        } else if ((p->flags & RS_MP_PF_GPU_CLIENT) != 0u) {
            gpus++;
            humans++;
        } else {
            headless++;
        }
    }
    c->human_players = humans;
    c->gpu_clients = gpus;
    c->headless_clients = headless;
    c->local_sim_bots = bots;
}

static void mp_update_bandwidth(struct rs_mp_client *c, struct rs_mp_client_clock *clk,
                                double now_s)
{
    double win = now_s - clk->bw_window_s;
    if (win >= 0.5) {
        double dtx = (double)(c->stats.bytes_tx - clk->bw_prev_tx);
        double drx = (double)(c->stats.bytes_rx - clk->bw_prev_rx);
        double tx_inst = (dtx * 8.0) / (win * 1000.0);
        double rx_inst = (drx * 8.0) / (win * 1000.0);
        c->stats.tx_kbps = (c->stats.tx_kbps > 0.0) ? (c->stats.tx_kbps * 0.6 + tx_inst * 0.4) : tx_inst;
        c->stats.rx_kbps = (c->stats.rx_kbps > 0.0) ? (c->stats.rx_kbps * 0.6 + rx_inst * 0.4) : rx_inst;
        clk->bw_window_s = now_s;
        clk->bw_prev_tx = c->stats.bytes_tx;
        clk->bw_prev_rx = c->stats.bytes_rx;
        return;
    }
    if (c->stats.tx_kbps <= 0.0 && c->stats.rx_kbps <= 0.0) {
        double elapsed = fmax(now_s - c->connect_start_s, 0.05);
        c->stats.tx_kbps = ((double)c->stats.bytes_tx * 8.0) / (elapsed * 1000.0);
        c->stats.rx_kbps = ((double)c->stats.bytes_rx * 8.0) / (elapsed * 1000.0);
    }
}

bool rs_mp_client_init(struct rs_mp_client *c, const char *host, uint16_t port,
                       const char *callsign, uint8_t preferred_team, bool is_gpu)
{
    if (c == NULL) {
        return false;
    }
    mp_clock_reset(c);
    memset(c, 0, sizeof *c);
    c->sock_fd = -1;
    c->local_slot = (uint16_t)RS_MP_INVALID_SLOT;
    if (!rs_mp_net_init()) {
        return false;
    }
    intptr_t fd = rs_mp_udp_open("0.0.0.0", 0u, NULL);
    if (fd < 0) {
        rs_mp_net_shutdown();
        return false;
    }
    c->sock_fd = fd;
    mp_copy_str(c->server_host, sizeof c->server_host, host, "127.0.0.1");
    c->server_port = (port != 0u) ? port : (uint16_t)RS_MP_DEFAULT_PORT;
    mp_copy_str(c->callsign, sizeof c->callsign, callsign, "PILOT-1");
    c->preferred_team = (preferred_team == RS_MP_TEAM_BLUE)
                            ? (uint8_t)RS_MP_TEAM_BLUE
                            : (uint8_t)RS_MP_TEAM_RED;
    c->local_aircraft_kind = c->preferred_team;
    c->local_is_gpu = is_gpu;
    c->state = RS_MP_CONN_CONNECTING;
    c->enabled = true;
    c->env.haze_scale = 1.0f;
    c->env.cloud_density = 1.0f;
    c->env.bloom_scale = 1.0f;
    c->env.match_duration_ticks = (uint32_t)(RS_MP_MATCH_SECS * RS_MP_SIM_HZ);

    double now_s = rs_mp_now_s();
    c->connect_start_s = now_s;
    c->last_snapshot_s = now_s;
    c->last_send_s = now_s;
    (void)mp_clock_for(c, now_s);
    mp_send_join_req(c, now_s);
    return true;
}

bool rs_mp_client_host_local(struct rs_mp_client *c, const struct rs_mp_server_cfg *cfg,
                             const char *callsign)
{
    if (c == NULL) {
        return false;
    }
    struct rs_mp_server_cfg def_cfg = {
        .bind_host = "0.0.0.0",
        .port = RS_MP_DEFAULT_PORT,
        .max_players = RS_MP_MAX_PLAYERS,
        .ai_bot_fill = 254,
        .drones_per_player = RS_MP_DRONES_PER_PLAYER,
        .match_secs = RS_MP_MATCH_SECS,
        .converge_battle = true,
        .enable_live_sunset = true,
    };
    const struct rs_mp_server_cfg *use_cfg = (cfg != NULL) ? cfg : &def_cfg;
    struct rs_mp_server *srv = rs_mp_server_create(use_cfg);
    if (srv == NULL) {
        return false;
    }
    uint16_t srv_port = rs_mp_server_port(srv);
    if (!rs_mp_client_init(c, "127.0.0.1", srv_port, callsign, RS_MP_TEAM_RED, true)) {
        rs_mp_server_destroy(srv);
        return false;
    }
    c->embedded_server = srv;
    return true;
}

void rs_mp_client_shutdown(struct rs_mp_client *c)
{
    if (c == NULL) {
        return;
    }
    bool was_enabled = c->enabled;
    if (c->state == RS_MP_CONN_JOINED && c->sock_fd >= 0) {
        mp_send_leave_pkt(c);
    }
    if (c->sock_fd >= 0) {
        rs_mp_udp_close(c->sock_fd);
        c->sock_fd = -1;
    }
    if (c->embedded_server != NULL) {
        rs_mp_server_destroy((struct rs_mp_server *)c->embedded_server);
        c->embedded_server = NULL;
    }
    if (was_enabled) {
        rs_mp_net_shutdown();
    }
    mp_clock_reset(c);
    memset(c, 0, sizeof *c);
    c->sock_fd = -1;
    c->local_slot = (uint16_t)RS_MP_INVALID_SLOT;
    c->state = RS_MP_CONN_OFFLINE;
    c->enabled = false;
}

void rs_mp_client_update(struct rs_mp_client *c, struct rs_session *s,
                         float roll_in, float pitch_in, float power_in,
                         bool boost_in, bool fire_in, double now_s)
{
    if (c == NULL || !c->enabled) {
        return;
    }
    if (now_s <= 0.0) {
        now_s = rs_mp_now_s();
    }
    struct rs_mp_client_clock *clk = mp_clock_for(c, now_s);
    float dt = (now_s >= clk->last_update_s)
                   ? (float)mp_clampd(now_s - clk->last_update_s, 0.0, 0.1)
                   : (1.0f / 60.0f);
    clk->last_update_s = now_s;

    if (c->embedded_server != NULL) {
        rs_mp_server_poll_and_step((struct rs_mp_server *)c->embedded_server, now_s);
    }
    mp_drain_packets(c, clk, s, now_s);
    mp_update_reconnect(c, now_s);
    mp_sync_local_slot_pose(c, s, now_s);
    mp_send_local_input(c, clk, s, roll_in, pitch_in, power_in, boost_in, fire_in, now_s);
    mp_step_effects(c, dt);
    rs_mp_interpolate_remotes(c, now_s, dt);
    mp_sync_world_env(c, s);
    mp_recount_participants(c);
    mp_update_bandwidth(c, clk, now_s);
}

const char *rs_mp_drone_cmd_name(enum rs_mp_drone_cmd cmd)
{
    switch (cmd) {
    case RS_DRONE_CMD_FOLLOW:
        return "FOLLOW ME";
    case RS_DRONE_CMD_FORM_UP:
        return "FORM UP";
    case RS_DRONE_CMD_PROTECT:
        return "PROTECT ME";
    case RS_DRONE_CMD_DEFEND:
        return "DEFEND ZONE";
    case RS_DRONE_CMD_REGROUP:
        return "REGROUP";
    case RS_DRONE_CMD_RTB:
        return "RETURN TO BASE";
    default:
        return "FOLLOW ME";
    }
}

void rs_mp_client_issue_drone_cmd(struct rs_mp_client *c, enum rs_mp_drone_cmd cmd,
                                  struct rs_vec3 anchor_pos)
{
    if (c == NULL) {
        return;
    }
    if ((int)cmd < 0 || cmd >= RS_DRONE_CMD_COUNT) {
        cmd = RS_DRONE_CMD_FOLLOW;
    }
    c->active_drone_cmd = (uint8_t)cmd;
    if (c->local_slot < RS_MP_MAX_PLAYERS) {
        c->players[c->local_slot].drone_cmd = (uint8_t)cmd;
        c->players[c->local_slot].defend_pos = anchor_pos;
    }
    struct rs_mp_kill_event ev;
    memset(&ev, 0, sizeof ev);
    ev.seq = c->last_event_seq;
    ev.server_tick = c->server_tick;
    ev.killer_slot = c->local_slot;
    ev.victim_slot = c->local_slot;
    ev.killer_team = c->preferred_team;
    ev.victim_team = c->preferred_team;
    ev.kind = 4u;
    (void)snprintf(ev.text, sizeof ev.text, "DRONES: %s", rs_mp_drone_cmd_name(cmd));
    mp_push_kill_feed(c, &ev);
}

void rs_mp_client_broadcast_env(struct rs_mp_client *c, float sun_warmth,
                                float haze_scale, float cloud_density, float bloom_scale)
{
    if (c == NULL) {
        return;
    }
    sun_warmth = mp_clampf(sun_warmth, -1.0f, 1.0f);
    haze_scale = mp_clampf(haze_scale, 0.3f, 3.0f);
    cloud_density = mp_clampf(cloud_density, 0.0f, 2.0f);
    bloom_scale = mp_clampf(bloom_scale, 0.4f, 2.2f);

    c->env.version++;
    c->env.activate_tick = c->server_tick;
    c->env.sun_warmth = sun_warmth;
    c->env.haze_scale = haze_scale;
    c->env.cloud_density = cloud_density;
    c->env.bloom_scale = bloom_scale;

    if (c->embedded_server != NULL) {
        rs_mp_server_set_world_env((struct rs_mp_server *)c->embedded_server,
                                   sun_warmth, haze_scale, cloud_density, bloom_scale);
    }
    uint8_t buf[RS_MP_MTU_BYTES];
    size_t n = rs_mp_encode_world_env(buf, sizeof buf, &c->env);
    (void)mp_send_packet(c, buf, n);
}

static struct rs_basis mp_viaduct_or_default(const struct rs_session *s)
{
    if (s != NULL && rs_v3_len(s->viaduct.z) > 0.5f) {
        return s->viaduct;
    }
    return rs_basis_facing(rs_v3(0.0f, 0.0f, 0.0f), rs_v3(0.0f, 0.0f, 1.0f), 0.0f);
}

static struct rs_mp_showcase_pose mp_pose_from_player(const struct rs_mp_player *p)
{
    struct rs_mp_showcase_pose out;
    out.pos = p->pos;
    out.fwd = mp_dir_from_angles(p->yaw, p->pitch);
    out.yaw = p->yaw;
    out.pitch = p->pitch;
    out.roll = p->roll;
    out.speed = p->speed;
    out.valid = true;
    return out;
}

static struct rs_mp_showcase_pose mp_pose_fallback(const struct rs_session *s, struct rs_basis vd)
{
    struct rs_mp_showcase_pose out;
    if (s != NULL) {
        out.pos = s->pilot.pos;
        out.fwd = mp_dir_from_angles(s->pilot.yaw, s->pilot.flight);
        out.yaw = s->pilot.yaw;
        out.pitch = s->pilot.flight;
        out.roll = s->pilot.roll;
        out.speed = s->pilot.speed;
        out.valid = true;
        return out;
    }
    out.pos = rs_basis_local(vd, 0.0f, 65.0f, 0.0f);
    out.fwd = vd.z;
    out.yaw = 0.0f;
    out.pitch = 0.0f;
    out.roll = 0.0f;
    out.speed = 50.0f;
    out.valid = true;
    return out;
}

static bool mp_player_live(const struct rs_mp_player *p)
{
    return p->occupied && (p->flags & RS_MP_PF_DORMANT) == 0u &&
           (p->flags & RS_MP_PF_ALIVE) != 0u;
}

static struct rs_mp_showcase_pose mp_find_team_lead(const struct rs_mp_client *c,
                                                    const struct rs_session *s,
                                                    int team_filter, bool prefer_local)
{
    struct rs_basis vd = mp_viaduct_or_default(s);
    if (prefer_local && c->local_slot < RS_MP_MAX_PLAYERS) {
        const struct rs_mp_player *lp = &c->players[c->local_slot];
        if (mp_player_live(lp) && (team_filter < 0 || (int)lp->team == team_filter)) {
            return mp_pose_from_player(lp);
        }
    }
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        const struct rs_mp_player *p = &c->players[i];
        if (mp_player_live(p) && (team_filter < 0 || (int)p->team == team_filter)) {
            return mp_pose_from_player(p);
        }
    }
    return mp_pose_fallback(s, vd);
}

static struct rs_vec3 mp_team_centroid(const struct rs_mp_client *c, int team_filter,
                                       struct rs_vec3 fallback)
{
    struct rs_vec3 sum = rs_v3(0.0f, 0.0f, 0.0f);
    int count = 0;
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        const struct rs_mp_player *p = &c->players[i];
        if (!mp_player_live(p)) {
            continue;
        }
        if (team_filter >= 0 && (int)p->team != team_filter) {
            continue;
        }
        sum = rs_v3_add(sum, p->pos);
        count++;
    }
    if (count == 0) {
        return fallback;
    }
    return rs_v3_mul(sum, 1.0f / (float)count);
}

static void mp_find_drone_pair(const struct rs_mp_client *c, struct rs_vec3 fallback,
                               struct rs_vec3 *drone_out, struct rs_vec3 *owner_out)
{
    for (int i = 0; i < RS_MP_MAX_DRONES; ++i) {
        const struct rs_mp_drone *d = &c->drones[i];
        if (!d->active || d->owner_slot >= RS_MP_MAX_PLAYERS) {
            continue;
        }
        const struct rs_mp_player *owner = &c->players[d->owner_slot];
        if (mp_player_live(owner)) {
            *drone_out = d->pos;
            *owner_out = owner->pos;
            return;
        }
    }
    *drone_out = rs_v3_add(fallback, rs_v3(9.0f, 3.0f, -6.0f));
    *owner_out = fallback;
}

static struct rs_vec3 mp_nearest_aircraft_pos(const struct rs_mp_client *c,
                                              struct rs_vec3 ref, struct rs_vec3 fallback)
{
    float best_d2 = 1e18f;
    struct rs_vec3 best = fallback;
    for (int i = 0; i < RS_MP_MAX_PLAYERS; ++i) {
        const struct rs_mp_player *p = &c->players[i];
        if (!mp_player_live(p)) {
            continue;
        }
        struct rs_vec3 d = rs_v3_sub(p->pos, ref);
        float d2 = rs_v3_dot(d, d);
        if (d2 < best_d2) {
            best_d2 = d2;
            best = p->pos;
        }
    }
    return best;
}

static struct rs_mp_showcase_shot mp_showcase_early(const struct rs_mp_client *c,
                                                    const struct rs_session *s,
                                                    float t, struct rs_basis vd)
{
    struct rs_vec3 vd_sky = rs_basis_local(vd, 0.0f, 65.0f, 0.0f);
    struct rs_vec3 fleet_c = mp_team_centroid(c, -1, vd_sky);

    if (t < 9.0f) {
        float u = mp_smoothstep(t, 0.0f, 9.0f);
        struct rs_vec3 eye = rs_basis_local(vd, 175.0f - 135.0f * u, 88.0f - 28.0f * u,
                                            -195.0f + 95.0f * u);
        struct rs_vec3 tgt = rs_v3_mix(rs_basis_local(vd, 0.0f, 22.0f, 15.0f), fleet_c, 0.25f);
        return (struct rs_mp_showcase_shot){eye, tgt, 56.0f, 0.04f * sinf(u * RS_MP_PI), 0.0f, 0.08f, false};
    }
    if (t < 18.0f) {
        float u = mp_smoothstep(t, 9.0f, 18.0f);
        struct rs_mp_showcase_pose red = mp_find_team_lead(c, s, RS_MP_TEAM_RED, true);
        struct rs_basis b = rs_basis_facing(red.pos, red.fwd, 0.0f);
        struct rs_vec3 eye = rs_basis_local(b, 10.5f - 3.5f * u, 3.2f + 0.8f * u, -13.0f - 3.5f * u);
        struct rs_vec3 tgt = rs_basis_local(b, -1.0f, 1.0f, 12.0f);
        return (struct rs_mp_showcase_shot){eye, tgt, 54.0f, red.roll * 0.28f, 0.01f, 0.10f, false};
    }
    if (t < 28.0f) {
        float u = mp_smoothstep(t, 18.0f, 28.0f);
        struct rs_mp_showcase_pose red = mp_find_team_lead(c, s, RS_MP_TEAM_RED, true);
        struct rs_vec3 near_eye = rs_v3_add(red.pos, rs_v3(16.0f, 8.0f, -22.0f));
        struct rs_vec3 wide_eye = rs_v3_add(fleet_c, rs_v3(260.0f * sinf(0.4f + u * 0.7f),
                                                           165.0f, 260.0f * cosf(0.4f + u * 0.7f)));
        struct rs_vec3 eye = rs_v3_mix(near_eye, wide_eye, u);
        struct rs_vec3 tgt = rs_v3_mix(red.pos, fleet_c, u);
        return (struct rs_mp_showcase_shot){eye, tgt, mp_lerpf(56.0f, 72.0f, u), 0.0f, 0.0f, 0.04f, false};
    }
    if (t < 38.0f) {
        float u = mp_smoothstep(t, 28.0f, 38.0f);
        struct rs_vec3 red_c = mp_team_centroid(c, RS_MP_TEAM_RED, rs_basis_local(vd, -140.0f, 80.0f, 0.0f));
        struct rs_vec3 blu_c = mp_team_centroid(c, RS_MP_TEAM_BLUE, rs_basis_local(vd, 140.0f, 80.0f, 0.0f));
        struct rs_vec3 mid = rs_v3_mix(red_c, blu_c, 0.5f);
        float ang = -0.55f + 1.1f * u;
        struct rs_vec3 eye = rs_v3_add(mid, rs_v3(220.0f * sinf(ang), 145.0f - 25.0f * u,
                                                  220.0f * cosf(ang)));
        return (struct rs_mp_showcase_shot){eye, mid, 64.0f, 0.0f, 0.0f, 0.05f, false};
    }
    float u = mp_smoothstep(t, 38.0f, 48.0f);
    struct rs_mp_showcase_pose lead = mp_find_team_lead(c, s, -1, true);
    struct rs_vec3 drone_p;
    struct rs_vec3 owner_p;
    mp_find_drone_pair(c, lead.pos, &drone_p, &owner_p);
    struct rs_vec3 mid = rs_v3_mix(owner_p, drone_p, 0.45f);
    float ang = u * 1.45f;
    struct rs_vec3 eye = rs_v3_add(mid, rs_v3(18.0f * cosf(ang), 5.5f + 2.0f * sinf(ang),
                                              -18.0f * sinf(ang) - 8.0f));
    return (struct rs_mp_showcase_shot){eye, mid, 54.0f, 0.08f * sinf(ang), 0.01f, 0.14f, false};
}

static struct rs_mp_showcase_shot mp_showcase_late(const struct rs_mp_client *c,
                                                   const struct rs_session *s,
                                                   float t, struct rs_basis vd)
{
    struct rs_vec3 vd_sky = rs_basis_local(vd, 0.0f, 65.0f, 0.0f);
    struct rs_vec3 fleet_c = mp_team_centroid(c, -1, vd_sky);

    if (t < 58.0f) {
        struct rs_mp_showcase_pose lead = mp_find_team_lead(c, s, -1, true);
        struct rs_basis b = rs_basis_facing(lead.pos, lead.fwd, lead.roll);
        struct rs_vec3 eye = rs_basis_local(b, 0.0f, 0.92f, -0.46f);
        struct rs_vec3 tgt = rs_basis_local(b, 0.0f, 0.22f, 28.0f);
        return (struct rs_mp_showcase_shot){eye, tgt, 68.0f, lead.roll, 0.018f, 0.0f, true};
    }
    if (t < 68.0f) {
        float u = mp_smoothstep(t, 58.0f, 68.0f);
        float ang = 0.6f + u * 2.1f;
        struct rs_vec3 eye = rs_v3_add(fleet_c, rs_v3(190.0f * sinf(ang), 78.0f,
                                                      190.0f * cosf(ang)));
        return (struct rs_mp_showcase_shot){eye, fleet_c, 64.0f, 0.05f * sinf(u * RS_MP_PI), 0.0f, 0.06f, false};
    }
    if (t < 76.0f) {
        float u = mp_smoothstep(t, 68.0f, 76.0f);
        struct rs_vec3 arch_c = rs_basis_local(vd, 0.0f, 13.0f, 0.0f);
        struct rs_vec3 nearest = mp_nearest_aircraft_pos(c, arch_c, rs_basis_local(vd, 0.0f, 14.0f, 24.0f));
        struct rs_vec3 eye = rs_basis_local(vd, 10.5f - 4.0f * u, 11.5f + 2.5f * sinf(u * RS_MP_PI),
                                            -28.0f + 16.0f * u);
        struct rs_vec3 tgt = rs_v3_mix(rs_basis_local(vd, 0.0f, 13.5f, 18.0f), nearest, 0.35f);
        return (struct rs_mp_showcase_shot){eye, tgt, 60.0f, 0.0f, 0.012f, 0.12f, false};
    }
    if (t < 84.0f) {
        float u = mp_smoothstep(t, 76.0f, 84.0f);
        struct rs_vec3 eye = rs_v3_add(fleet_c, rs_v3(-165.0f + 110.0f * u, 42.0f + 32.0f * u,
                                                      -175.0f + 45.0f * u));
        struct rs_vec3 tgt = rs_v3_add(fleet_c, rs_v3(0.0f, 18.0f, 0.0f));
        return (struct rs_mp_showcase_shot){eye, tgt, 58.0f, -0.04f, 0.0f, 0.06f, false};
    }
    float u = mp_smoothstep(t, 84.0f, 90.0f);
    int win_team = (c->env.team_score[RS_MP_TEAM_BLUE] > c->env.team_score[RS_MP_TEAM_RED])
                       ? RS_MP_TEAM_BLUE
                       : RS_MP_TEAM_RED;
    struct rs_mp_showcase_pose hero = mp_find_team_lead(c, s, win_team, true);
    struct rs_basis b = rs_basis_facing(hero.pos, hero.fwd, 0.0f);
    struct rs_vec3 eye = rs_basis_local(b, 8.0f + 22.0f * u, 3.0f + 12.0f * u, 14.0f + 18.0f * u);
    struct rs_vec3 tgt = rs_v3_mix(hero.pos, fleet_c, 0.35f * u);
    return (struct rs_mp_showcase_shot){eye, tgt, mp_lerpf(54.0f, 64.0f, u), hero.roll * 0.15f, 0.0f, 0.08f, false};
}

void rs_mp_client_eval_showcase_cam(const struct rs_mp_client *c, const struct rs_session *s,
                                    struct rs_camera_state *cam_out)
{
    if (c == NULL || cam_out == NULL) {
        return;
    }
    float t = fmodf(fmaxf(0.0f, c->showcase_time_s), 90.0f);
    struct rs_basis vd = mp_viaduct_or_default(s);
    struct rs_mp_showcase_shot shot = (t < 48.0f)
                                          ? mp_showcase_early(c, s, t, vd)
                                          : mp_showcase_late(c, s, t, vd);
    if (!shot.cockpit) {
        float floor_y = rs_sim_terrain_height(shot.eye.x, shot.eye.z) + 5.0f;
        if (shot.eye.y < floor_y) {
            shot.eye.y = floor_y;
        }
    }
    struct rs_vec3 look = rs_v3_sub(shot.target, shot.eye);
    struct rs_basis view = rs_basis_facing(shot.eye, look, shot.bank);
    float focus_m = fmaxf(1.0f, rs_v3_len(look));
    float mist = (s != NULL) ? rs_sim_cloud_density(s, shot.eye) : 0.0f;
    *cam_out = (struct rs_camera_state){
        .eye = shot.eye,
        .target = shot.target,
        .up = view.y,
        .fov_deg = shot.fov_deg,
        .bank = shot.bank,
        .dof_strength = shot.dof_strength,
        .dof_focus_m = focus_m,
        .shake = shot.shake,
        .cloud_mist = mist,
        .speed_factor = shot.cockpit ? 0.85f : 0.35f,
        .cockpit = shot.cockpit,
        .closeup = false,
        .future_era = false,
    };
}
