/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: Production-protocol headless UDP client swarm (1..1000 clients) for Redshift 256-player multiplayer testing. */

#include "sky_combat/openworld_redshift_mp.h"
#include "sky_combat/openworld_redshift_live.h"

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void rs_mp_sleep_ms(uint32_t ms);

enum {
    RS_BOT_MAX_CLIENTS = 1000,
    RS_BOT_RTT_RING = 64,
    RS_BOT_MAX_RECV_PASS = 16,
    RS_BOT_MAX_SNAP_ENTS = 32,
};

static const float RS_BOT_PI = 3.14159265358979323846f;
static const double RS_BOT_INPUT_PERIOD_S = 1.0 / 30.0;
static const double RS_BOT_JOIN_RETRY_S = 0.12;

struct rs_mp_bot_client {
    int id;
    intptr_t sock_fd;
    enum rs_mp_conn_state state;
    uint64_t session_token;
    uint16_t slot;
    uint16_t generation;
    uint32_t player_id;
    uint8_t team;
    char callsign[RS_MP_CALLSIGN_CAP];

    bool joined_once;
    double join_start_s;
    double join_latency_ms;
    double last_join_tx_s;
    double last_input_tx_s;
    double last_rx_s;
    double last_snap_s;

    bool reconn_planned;
    bool reconn_attempted;
    bool reconn_slot_ok;
    bool reconn_awaiting_snap;
    bool reconn_ok;
    uint16_t pre_reconn_slot;
    uint16_t pre_reconn_score_lo;
    double drop_at_s;
    double reconn_at_s;

    uint32_t input_seq;
    uint32_t client_tick;
    uint32_t server_tick;
    double seq_tx_s[RS_BOT_RTT_RING];
    uint32_t seq_tx_id[RS_BOT_RTT_RING];
    double rtt_ms;
    bool has_rtt;

    bool has_pose;
    bool was_alive;
    struct rs_vec3 pos;
    struct rs_vec3 vel;
    float yaw;
    uint16_t score_lo;
    double max_div_m;

    uint64_t inputs_tx;
    uint64_t snaps_rx;
    uint64_t events_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
};

struct rs_mp_swarm_ctx {
    struct rs_mp_swarm_cfg cfg;
    struct rs_mp_bot_client *bots;
    int count;
    double start_s;
    double duration_s;
    uint64_t rng_state;
};

static uint64_t bot_rng_next(struct rs_mp_swarm_ctx *ctx)
{
    uint64_t x = ctx->rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    ctx->rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static double bot_rng_unit(struct rs_mp_swarm_ctx *ctx)
{
    return (double)(bot_rng_next(ctx) >> 11) * (1.0 / 9007199254740992.0);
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

static bool init_bot_clients(struct rs_mp_swarm_ctx *ctx)
{
    int n = ctx->count;
    int reconn_target = ctx->cfg.test_reconnect ? ((n >= 10) ? (n / 10) : 1) : 0;
    int reconn_assigned = 0;
    for (int i = 0; i < n; ++i) {
        struct rs_mp_bot_client *b = &ctx->bots[i];
        b->id = i;
        b->sock_fd = rs_mp_udp_open("0.0.0.0", 0u, NULL);
        if (b->sock_fd < 0) {
            return false;
        }
        b->state = RS_MP_CONN_CONNECTING;
        b->session_token = (bot_rng_next(ctx) | 1ULL);
        b->team = (uint8_t)(i & 1);
        (void)snprintf(b->callsign, sizeof(b->callsign), "SWARM-%04d", i + 1);
        b->join_start_s = ctx->start_s + (double)(i / 16) * 0.012;
        b->last_join_tx_s = b->join_start_s - RS_BOT_JOIN_RETRY_S;
        b->last_input_tx_s = ctx->start_s + (double)(i % 30) * (RS_BOT_INPUT_PERIOD_S / 30.0);
        if (reconn_assigned < reconn_target && (i % 10 == 0 || n < 10)) {
            b->reconn_planned = true;
            double frac = (ctx->duration_s > 3.5) ? 0.35 : 0.25;
            b->drop_at_s = ctx->start_s + ctx->duration_s * frac + (double)(reconn_assigned % 10) * 0.04;
            reconn_assigned++;
        }
    }
    return true;
}

static void close_bot_clients(struct rs_mp_swarm_ctx *ctx)
{
    if (!ctx->bots) {
        return;
    }
    for (int i = 0; i < ctx->count; ++i) {
        if (ctx->bots[i].sock_fd >= 0) {
            rs_mp_udp_close(ctx->bots[i].sock_fd);
            ctx->bots[i].sock_fd = (intptr_t)-1;
        }
    }
}

static void bot_send_join(struct rs_mp_swarm_ctx *ctx, struct rs_mp_bot_client *b, double now_s)
{
    uint8_t pkt[RS_MP_MTU_BYTES];
    size_t len = rs_mp_encode_join_req(pkt, sizeof(pkt), b->session_token,
                                       b->team, b->team, 0u, b->callsign);
    if (len == 0u) {
        return;
    }
    int sent = rs_mp_udp_send_to(b->sock_fd, ctx->cfg.server_host, ctx->cfg.server_port, pkt, len);
    if (sent > 0) {
        b->bytes_tx += (uint64_t)sent;
        b->last_join_tx_s = now_s;
    }
}

static void bot_send_input(struct rs_mp_swarm_ctx *ctx, struct rs_mp_bot_client *b, double now_s)
{
    if (ctx->cfg.sim_loss_pct > 0.0 && bot_rng_unit(ctx) * 100.0 < ctx->cfg.sim_loss_pct) {
        b->last_input_tx_s = now_s;
        return;
    }
    float t = (float)(now_s - ctx->start_s);
    float orbit_r = ctx->cfg.converge_battle ? (180.0f + (float)((b->id * 23) % 190))
                                             : (700.0f + (float)((b->id * 53) % 900));
    float dir = (b->team == RS_MP_TEAM_RED) ? 1.0f : -1.0f;
    float ang = dir * (0.22f * t + (float)b->id * 0.19f);
    float tx = cosf(ang) * orbit_r;
    float tz = sinf(ang) * orbit_r;
    float roll_f = sinf(t * 0.8f + (float)b->id * 0.3f) * 0.55f;
    float pitch_f = cosf(t * 0.5f + (float)b->id * 0.2f) * 0.25f;
    if (b->has_pose) {
        float want_yaw = atan2f(tx - b->pos.x, tz - b->pos.z);
        float dy = fmodf(want_yaw - b->yaw + RS_BOT_PI, 2.0f * RS_BOT_PI);
        if (dy < 0.0f) {
            dy += 2.0f * RS_BOT_PI;
        }
        dy -= RS_BOT_PI;
        roll_f = fminf(1.0f, fmaxf(-1.0f, -dy * 1.2f));
        float want_y = 68.0f + (float)((b->id * 11) % 70);
        pitch_f = fminf(0.7f, fmaxf(-0.7f, (want_y - b->pos.y) * 0.02f));
    }

    struct rs_mp_input_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.seq = ++b->input_seq;
    cmd.client_tick = ++b->client_tick;
    cmd.ack_server_tick = b->server_tick;
    cmd.roll_i16 = (int16_t)(roll_f * 32767.0f);
    cmd.pitch_i16 = (int16_t)(pitch_f * 32767.0f);
    cmd.throttle_u16 = (uint16_t)(50000u + (uint16_t)((b->id * 101) % 12000));
    cmd.buttons = ((b->client_tick + (uint32_t)b->id) % 30u < 4u) ? 2u : 0u;
    if (((b->client_tick + (uint32_t)b->id) % 90u) < 12u) {
        cmd.buttons = (uint8_t)(cmd.buttons | 1u);
    }
    cmd.drone_cmd = (uint8_t)((b->client_tick / 120u + (uint32_t)b->id) % RS_DRONE_CMD_COUNT);
    cmd.defend_x = tx * 0.35f;
    cmd.defend_z = tz * 0.35f;

    uint8_t pkt[RS_MP_MTU_BYTES];
    size_t len = rs_mp_encode_input(pkt, sizeof(pkt), b->slot, b->session_token, &cmd);
    if (len == 0u) {
        return;
    }
    int sent = rs_mp_udp_send_to(b->sock_fd, ctx->cfg.server_host, ctx->cfg.server_port, pkt, len);
    if (sent > 0) {
        b->bytes_tx += (uint64_t)sent;
        b->inputs_tx++;
        b->last_input_tx_s = now_s;
        uint32_t ridx = cmd.seq & (RS_BOT_RTT_RING - 1u);
        b->seq_tx_id[ridx] = cmd.seq;
        b->seq_tx_s[ridx] = now_s;
    }
}

static void bot_handle_join_ack(struct rs_mp_bot_client *b, const uint8_t *buf, size_t len,
                                double now_s)
{
    uint16_t slot = 0u;
    uint16_t gen = 0u;
    uint32_t pid = 0u;
    uint64_t token = 0u;
    uint8_t team = 0u;
    uint32_t stick = 0u;
    uint8_t cell = 0u;
    if (!rs_mp_decode_join_ack(buf, len, &slot, &gen, &pid, &token, &team, &stick, &cell)) {
        return;
    }
    if (token != b->session_token) {
        return;
    }
    b->slot = slot;
    b->generation = gen;
    b->player_id = pid;
    b->team = team;
    b->server_tick = stick;
    b->last_rx_s = now_s;
    if (b->state == RS_MP_CONN_CONNECTING) {
        b->state = RS_MP_CONN_JOINED;
        if (!b->joined_once) {
            b->joined_once = true;
            b->join_latency_ms = fmax(0.0, (now_s - b->join_start_s) * 1000.0);
        }
    } else if (b->state == RS_MP_CONN_RECONNECTING) {
        b->state = RS_MP_CONN_JOINED;
        b->reconn_slot_ok = (slot == b->pre_reconn_slot);
        b->reconn_awaiting_snap = true;
    }
}

static void bot_update_own_entity(struct rs_mp_bot_client *b, const struct rs_mp_wire_entity *e,
                                  double now_s)
{
    struct rs_vec3 srv_pos = rs_v3((float)e->pos_dm[0] * 0.1f,
                                   (float)e->pos_dm[1] * 0.1f,
                                   (float)e->pos_dm[2] * 0.1f);
    struct rs_vec3 srv_vel = rs_v3((float)e->vel_dmps[0] * 0.1f,
                                   (float)e->vel_dmps[1] * 0.1f,
                                   (float)e->vel_dmps[2] * 0.1f);
    bool now_alive = (e->flags & RS_MP_PF_ALIVE) != 0u && e->hp > 0u;
    if (b->has_pose && b->was_alive && now_alive && b->last_snap_s > 0.0) {
        double dt = now_s - b->last_snap_s;
        if (dt > 0.0 && dt < 0.25) {
            struct rs_vec3 pred = rs_v3_mad(b->pos, b->vel, (float)dt);
            double div = (double)rs_v3_len(rs_v3_sub(srv_pos, pred));
            if (div > b->max_div_m) {
                b->max_div_m = div;
            }
        }
    }
    b->pos = srv_pos;
    b->vel = srv_vel;
    b->yaw = rs_mp_unpack_angle_u16(e->yaw_u16);
    b->score_lo = e->score_lo;
    b->has_pose = true;
    b->was_alive = now_alive;
    b->last_snap_s = now_s;
    if (b->reconn_awaiting_snap) {
        bool score_ok = (e->score_lo >= b->pre_reconn_score_lo);
        b->reconn_ok = b->reconn_slot_ok && score_ok;
        b->reconn_awaiting_snap = false;
    }
}

static void bot_handle_snapshot(struct rs_mp_bot_client *b, const uint8_t *buf, size_t len,
                                double now_s)
{
    uint32_t stick = 0u;
    uint32_t ack_seq = 0u;
    struct rs_mp_wire_entity ents[RS_BOT_MAX_SNAP_ENTS];
    size_t ent_count = 0u;
    if (!rs_mp_decode_snapshot(buf, len, &stick, &ack_seq, NULL, NULL, NULL,
                               ents, RS_BOT_MAX_SNAP_ENTS, &ent_count)) {
        return;
    }
    b->snaps_rx++;
    b->server_tick = stick;
    b->last_rx_s = now_s;
    if (ack_seq > 0u) {
        uint32_t ridx = ack_seq & (RS_BOT_RTT_RING - 1u);
        if (b->seq_tx_id[ridx] == ack_seq) {
            double sample_ms = (now_s - b->seq_tx_s[ridx]) * 1000.0;
            if (sample_ms >= 0.0 && sample_ms < 5000.0) {
                b->rtt_ms = b->has_rtt ? (b->rtt_ms * 0.8 + sample_ms * 0.2) : sample_ms;
                b->has_rtt = true;
            }
        }
    }
    for (size_t i = 0u; i < ent_count; ++i) {
        if (ents[i].slot == b->slot) {
            bot_update_own_entity(b, &ents[i], now_s);
            break;
        }
    }
}

static int poll_bot_rx(struct rs_mp_bot_client *b, double now_s)
{
    if (b->sock_fd < 0) {
        return 0;
    }
    uint8_t buf[RS_MP_MTU_BYTES];
    int got = 0;
    for (int k = 0; k < RS_BOT_MAX_RECV_PASS; ++k) {
        int n = rs_mp_udp_recv_from(b->sock_fd, buf, sizeof(buf), NULL, 0u, NULL);
        if (n <= 0) {
            break;
        }
        got++;
        b->bytes_rx += (uint64_t)n;
        if (n < 8) {
            continue;
        }
        uint8_t kind = buf[5];
        if (kind == RS_MP_PKT_JOIN_ACK) {
            bot_handle_join_ack(b, buf, (size_t)n, now_s);
        } else if (kind == RS_MP_PKT_SNAPSHOT) {
            bot_handle_snapshot(b, buf, (size_t)n, now_s);
        } else if (kind == RS_MP_PKT_EVENT) {
            b->events_rx++;
            b->last_rx_s = now_s;
        } else if (kind == RS_MP_PKT_WORLD_ENV || kind == RS_MP_PKT_DRONE_BATCH) {
            b->last_rx_s = now_s;
        }
    }
    return got;
}

static bool maybe_trigger_reconnect_drop(struct rs_mp_bot_client *b, double now_s)
{
    if (!b->reconn_planned || b->reconn_attempted) {
        return false;
    }
    if (b->state != RS_MP_CONN_JOINED || now_s < b->drop_at_s) {
        return false;
    }
    b->reconn_attempted = true;
    b->pre_reconn_slot = b->slot;
    b->pre_reconn_score_lo = b->score_lo;
    rs_mp_udp_close(b->sock_fd);
    b->sock_fd = (intptr_t)-1;
    b->state = RS_MP_CONN_RECONNECTING;
    b->reconn_at_s = now_s + 1.0;
    b->has_pose = false;
    return true;
}

static bool maybe_reopen_reconnecting(struct rs_mp_bot_client *b, double now_s)
{
    if (b->state != RS_MP_CONN_RECONNECTING || b->sock_fd >= 0) {
        return false;
    }
    if (now_s >= b->reconn_at_s) {
        b->sock_fd = rs_mp_udp_open("0.0.0.0", 0u, NULL);
        b->last_join_tx_s = now_s - RS_BOT_JOIN_RETRY_S;
    }
    return true;
}

static void step_bot_lifecycle(struct rs_mp_swarm_ctx *ctx, struct rs_mp_bot_client *b,
                               double now_s)
{
    if (maybe_trigger_reconnect_drop(b, now_s)) {
        return;
    }
    if (maybe_reopen_reconnecting(b, now_s) || b->sock_fd < 0) {
        return;
    }
    bool need_join = (b->state == RS_MP_CONN_CONNECTING || b->state == RS_MP_CONN_RECONNECTING);
    if (need_join) {
        if (now_s >= b->join_start_s && (now_s - b->last_join_tx_s) >= RS_BOT_JOIN_RETRY_S) {
            bot_send_join(ctx, b, now_s);
        }
        return;
    }
    if (b->state == RS_MP_CONN_JOINED && (now_s - b->last_input_tx_s) >= RS_BOT_INPUT_PERIOD_S) {
        bot_send_input(ctx, b, now_s);
    }
}

static void accum_bot_metrics(const struct rs_mp_bot_client *b, double end_s,
                              struct rs_mp_swarm_report *rep,
                              double *join_ms, int *join_n,
                              double *rtt_ms, int *rtt_n,
                              uint64_t *sum_rx, uint64_t *sum_tx)
{
    if (b->joined_once) {
        rep->clients_joined++;
        if (join_ms) {
            join_ms[(*join_n)++] = b->join_latency_ms;
        }
    }
    if (b->state == RS_MP_CONN_JOINED && b->snaps_rx > 0u && (end_s - b->last_rx_s) < 3.0) {
        rep->clients_active_end++;
    }
    if (b->reconn_attempted) {
        rep->reconnects_attempted++;
        if (b->reconn_ok || (b->reconn_slot_ok && b->state == RS_MP_CONN_JOINED)) {
            rep->reconnects_succeeded++;
        }
    }
    if (b->has_rtt && rtt_ms) {
        rtt_ms[(*rtt_n)++] = b->rtt_ms;
    }
    if (b->max_div_m > rep->max_divergence_m) {
        rep->max_divergence_m = b->max_div_m;
    }
    rep->total_inputs_tx += b->inputs_tx;
    rep->total_snapshots_rx += b->snaps_rx;
    rep->total_events_rx += b->events_rx;
    *sum_rx += b->bytes_rx;
    *sum_tx += b->bytes_tx;
}

static void compute_p50_p95(double *arr, int n, double *p50_out, double *p95_out)
{
    if (!arr || n <= 0) {
        return;
    }
    qsort(arr, (size_t)n, sizeof(double), cmp_double_asc);
    *p50_out = percentile_sorted(arr, n, 50.0);
    *p95_out = percentile_sorted(arr, n, 95.0);
}

static bool eval_swarm_pass(const struct rs_mp_swarm_ctx *ctx,
                            const struct rs_mp_swarm_report *rep)
{
    int expected = (ctx->count < RS_MP_MAX_PLAYERS) ? ctx->count : RS_MP_MAX_PLAYERS;
    if (rep->clients_joined < expected || rep->clients_active_end < expected) {
        return false;
    }
    if (rep->total_snapshots_rx == 0u) {
        return false;
    }
    if (ctx->cfg.test_reconnect) {
        return rep->reconnects_attempted > 0
               && rep->reconnects_succeeded == rep->reconnects_attempted;
    }
    return true;
}

static void finalize_swarm_report(const struct rs_mp_swarm_ctx *ctx, double elapsed_s,
                                  double end_s, double rss_start, double rss_end,
                                  struct rs_mp_swarm_report *rep)
{
    memset(rep, 0, sizeof(*rep));
    rep->clients_requested = ctx->count;
    rep->rss_start_mb = rss_start;
    rep->rss_end_mb = rss_end;

    double *join_ms = calloc((size_t)ctx->count, sizeof(double));
    double *rtt_ms = calloc((size_t)ctx->count, sizeof(double));
    int join_n = 0;
    int rtt_n = 0;
    uint64_t sum_rx = 0u;
    uint64_t sum_tx = 0u;

    for (int i = 0; i < ctx->count; ++i) {
        accum_bot_metrics(&ctx->bots[i], end_s, rep, join_ms, &join_n,
                          rtt_ms, &rtt_n, &sum_rx, &sum_tx);
    }
    compute_p50_p95(join_ms, join_n, &rep->join_p50_ms, &rep->join_p95_ms);
    compute_p50_p95(rtt_ms, rtt_n, &rep->rtt_p50_ms, &rep->rtt_p95_ms);
    free(join_ms);
    free(rtt_ms);

    int denom = (rep->clients_joined > 0) ? rep->clients_joined : ctx->count;
    if (elapsed_s > 0.001 && denom > 0) {
        rep->avg_rx_kbps_per_client = ((double)sum_rx * 8.0) / (elapsed_s * 1000.0 * (double)denom);
        rep->avg_tx_kbps_per_client = ((double)sum_tx * 8.0) / (elapsed_s * 1000.0 * (double)denom);
    }
    rep->all_passed = eval_swarm_pass(ctx, rep);
}

static void write_swarm_report_json(const char *path, const struct rs_mp_swarm_report *r)
{
    if (!path || !path[0]) {
        return;
    }
    char json[2048];
    int n = snprintf(json, sizeof(json),
                     "{\n"
                     "  \"schema\": \"zcl.rs_mp_swarm.v1\",\n"
                     "  \"clients_requested\": %d,\n"
                     "  \"clients_joined\": %d,\n"
                     "  \"clients_active_end\": %d,\n"
                     "  \"reconnects_attempted\": %d,\n"
                     "  \"reconnects_succeeded\": %d,\n"
                     "  \"total_inputs_tx\": %llu,\n"
                     "  \"total_snapshots_rx\": %llu,\n"
                     "  \"total_events_rx\": %llu,\n"
                     "  \"join_p50_ms\": %.3f,\n"
                     "  \"join_p95_ms\": %.3f,\n"
                     "  \"rtt_p50_ms\": %.3f,\n"
                     "  \"rtt_p95_ms\": %.3f,\n"
                     "  \"max_divergence_m\": %.3f,\n"
                     "  \"avg_rx_kbps_per_client\": %.3f,\n"
                     "  \"avg_tx_kbps_per_client\": %.3f,\n"
                     "  \"rss_start_mb\": %.2f,\n"
                     "  \"rss_end_mb\": %.2f,\n"
                     "  \"all_passed\": %s\n"
                     "}\n",
                     r->clients_requested, r->clients_joined, r->clients_active_end,
                     r->reconnects_attempted, r->reconnects_succeeded,
                     (unsigned long long)r->total_inputs_tx,
                     (unsigned long long)r->total_snapshots_rx,
                     (unsigned long long)r->total_events_rx,
                     r->join_p50_ms, r->join_p95_ms, r->rtt_p50_ms, r->rtt_p95_ms,
                     r->max_divergence_m, r->avg_rx_kbps_per_client,
                     r->avg_tx_kbps_per_client, r->rss_start_mb, r->rss_end_mb,
                     r->all_passed ? "true" : "false");
    if (n > 0 && (size_t)n < sizeof(json)) {
        (void)rs_live_write_file_atomic(path, json, (size_t)n);
    }
}

static bool validate_swarm_cfg(const struct rs_mp_swarm_cfg *cfg)
{
    if (!cfg || !cfg->server_host || !cfg->server_host[0] || cfg->server_port == 0u) {
        return false;
    }
    return cfg->client_count > 0 && cfg->client_count <= RS_BOT_MAX_CLIENTS;
}

static double run_swarm_event_loop(struct rs_mp_swarm_ctx *ctx)
{
    double end_s = ctx->start_s;
    for (;;) {
        double now = rs_mp_now_s();
        end_s = now;
        if ((now - ctx->start_s) >= ctx->duration_s) {
            break;
        }
        int rx_total = 0;
        for (int i = 0; i < ctx->count; ++i) {
            rx_total += poll_bot_rx(&ctx->bots[i], now);
            step_bot_lifecycle(ctx, &ctx->bots[i], now);
        }
        if (rx_total == 0) {
            rs_mp_sleep_ms(1u);
        }
    }
    return end_s;
}

bool rs_mp_run_headless_swarm(const struct rs_mp_swarm_cfg *cfg,
                              struct rs_mp_swarm_report *report_out)
{
    if (report_out) {
        memset(report_out, 0, sizeof(*report_out));
    }
    if (!validate_swarm_cfg(cfg) || !rs_mp_net_init()) {
        return false;
    }
    struct rs_mp_swarm_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cfg = *cfg;
    ctx.count = cfg->client_count;
    ctx.duration_s = (cfg->duration_s > 0.0) ? cfg->duration_s : 10.0;
    uint64_t t_ent = (uint64_t)(rs_mp_now_s() * 1000000000.0);
    uint64_t ptr_ent = (uint64_t)(uintptr_t)&ctx;
    ctx.rng_state = 0xD1B54A32D192ED03ULL ^ ((uint64_t)cfg->server_port << 12) ^
                    (t_ent * 0x9E3779B97F4A7C15ULL) ^ (ptr_ent * 0xBF58476D1CE4E5B9ULL);
    if (ctx.rng_state == 0u) {
        ctx.rng_state = 0xD1B54A32D192ED03ULL;
    }
    ctx.bots = calloc((size_t)ctx.count, sizeof(*ctx.bots));
    if (!ctx.bots) {
        rs_mp_net_shutdown();
        return false;
    }
    for (int i = 0; i < ctx.count; ++i) {
        ctx.bots[i].sock_fd = (intptr_t)-1;
    }
    double rss_start = rs_live_rss_mb();
    ctx.start_s = rs_mp_now_s();
    if (!init_bot_clients(&ctx)) {
        close_bot_clients(&ctx);
        free(ctx.bots);
        rs_mp_net_shutdown();
        return false;
    }
    double end_s = run_swarm_event_loop(&ctx);
    double rss_end = rs_live_rss_mb();
    struct rs_mp_swarm_report rep;
    finalize_swarm_report(&ctx, end_s - ctx.start_s, end_s, rss_start, rss_end, &rep);
    write_swarm_report_json(cfg->report_json_path, &rep);
    close_bot_clients(&ctx);
    free(ctx.bots);
    rs_mp_net_shutdown();
    if (report_out) {
        *report_out = rep;
    }
    return rep.all_passed;
}
