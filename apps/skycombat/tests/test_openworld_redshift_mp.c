/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: End-to-end loopback UDP test suite for Z23 Sky War 256 multiplayer open world. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "sky_combat/openworld_redshift_mp.h"

#include <math.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#include <time.h>
#endif

static int g_failures;
static int g_checks;

static void check_impl(bool ok, const char *expr, int line)
{
    ++g_checks;
    if (!ok) {
        fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)

static void sleep_ms(unsigned ms)
{
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts = {
        .tv_sec = (time_t)(ms / 1000u),
        .tv_nsec = (long)((ms % 1000u) * 1000000u),
    };
    nanosleep(&ts, NULL);
#endif
}

/* ── Background server pump for concurrent swarm tests ───────────────────── */

struct srv_thread_ctx {
    struct rs_mp_server *srv;
    atomic_bool stop;
    atomic_int peak_drones;
    atomic_int peak_players;
};

static void srv_thread_body(struct srv_thread_ctx *ctx)
{
    double last_sample = 0.0;
    while (!atomic_load(&ctx->stop)) {
        double now = rs_mp_now_s();
        rs_mp_server_poll_and_step(ctx->srv, now);
        if (now - last_sample >= 0.04) {
            struct rs_mp_server_metrics m;
            rs_mp_server_get_metrics(ctx->srv, &m);
            if (m.active_drones > atomic_load(&ctx->peak_drones))
                atomic_store(&ctx->peak_drones, m.active_drones);
            if (m.active_players > atomic_load(&ctx->peak_players))
                atomic_store(&ctx->peak_players, m.active_players);
            last_sample = now;
        }
        sleep_ms(1);
    }
}

#ifdef _WIN32
static DWORD WINAPI srv_thread_main(LPVOID arg)
{
    srv_thread_body((struct srv_thread_ctx *)arg);
    return 0;
}
#else
static void *srv_thread_main(void *arg)
{
    srv_thread_body((struct srv_thread_ctx *)arg);
    return NULL;
}
#endif

struct srv_runner {
    struct srv_thread_ctx ctx;
#ifdef _WIN32
    HANDLE handle;
#else
    pthread_t tid;
    bool started;
#endif
};

static bool srv_runner_start(struct srv_runner *r, struct rs_mp_server *srv)
{
    memset(r, 0, sizeof(*r));
    r->ctx.srv = srv;
    atomic_store(&r->ctx.stop, false);
    atomic_store(&r->ctx.peak_drones, 0);
    atomic_store(&r->ctx.peak_players, 0);
#ifdef _WIN32
    r->handle = CreateThread(NULL, 0, srv_thread_main, &r->ctx, 0, NULL);
    return r->handle != NULL;
#else
    r->started = (pthread_create(&r->tid, NULL, srv_thread_main, &r->ctx) == 0);
    return r->started;
#endif
}

static void srv_runner_stop(struct srv_runner *r)
{
    atomic_store(&r->ctx.stop, true);
#ifdef _WIN32
    if (r->handle) {
        WaitForSingleObject(r->handle, INFINITE);
        CloseHandle(r->handle);
        r->handle = NULL;
    }
#else
    if (r->started) {
        pthread_join(r->tid, NULL);
        r->started = false;
    }
#endif
}

/* ── Test 1: Wire Codec Roundtrip & Fuzz Bounds ──────────────────────────── */

static struct rs_mp_world_env make_sample_env(void)
{
    struct rs_mp_world_env e = {0};
    e.version = 7u;
    e.activate_tick = 1200u;
    e.match_tick = 3600u;
    e.match_duration_ticks = RS_MP_MATCH_SECS * RS_MP_SIM_HZ;
    e.sun_warmth = 0.75f;
    e.haze_scale = 1.40f;
    e.cloud_density = 1.15f;
    e.bloom_scale = 1.25f;
    e.team_score[0] = 1450;
    e.team_score[1] = 1320;
    e.red_alive = 124;
    e.blue_alive = 122;
    e.active_players = 256;
    e.active_drones = 1024;
    e.match_over = 0;
    e.winning_team = RS_MP_TEAM_RED;
    e.weather_preset = 2;
    return e;
}

static bool env_approx_eq(const struct rs_mp_world_env *a,
                          const struct rs_mp_world_env *b)
{
    if (a->version != b->version || a->match_tick != b->match_tick)
        return false;
    if (a->team_score[0] != b->team_score[0] || a->team_score[1] != b->team_score[1])
        return false;
    if (a->active_players != b->active_players || a->active_drones != b->active_drones)
        return false;
    if (fabsf(a->sun_warmth - b->sun_warmth) > 0.01f)
        return false;
    if (fabsf(a->haze_scale - b->haze_scale) > 0.01f)
        return false;
    return a->match_over == b->match_over && a->winning_team == b->winning_team;
}

static bool wire_ent_pose_eq(const struct rs_mp_wire_entity *a,
                             const struct rs_mp_wire_entity *b)
{
    for (int k = 0; k < 3; ++k) {
        if (a->pos_dm[k] != b->pos_dm[k] || a->vel_dmps[k] != b->vel_dmps[k])
            return false;
    }
    return a->yaw_u16 == b->yaw_u16 && a->pitch_i16 == b->pitch_i16 &&
           a->roll_i16 == b->roll_i16;
}

static bool wire_ent_meta_eq(const struct rs_mp_wire_entity *a,
                             const struct rs_mp_wire_entity *b)
{
    return a->slot == b->slot && a->generation == b->generation &&
           a->team_aircraft == b->team_aircraft && a->hp == b->hp &&
           a->flags == b->flags && a->cell_id == b->cell_id &&
           a->score_lo == b->score_lo;
}

static bool wire_drone_eq(const struct rs_mp_wire_drone *a,
                          const struct rs_mp_wire_drone *b)
{
    for (int k = 0; k < 3; ++k) {
        if (a->rel_dm[k] != b->rel_dm[k])
            return false;
    }
    return a->drone_idx == b->drone_idx && a->owner_slot == b->owner_slot &&
           a->yaw_u16 == b->yaw_u16 && a->team_cmd == b->team_cmd &&
           a->hp == b->hp;
}

static void check_truncated_rejects(const uint8_t *pkt, size_t len, int kind)
{
    uint64_t tok = 0;
    uint16_t u16 = 0;
    uint32_t u32 = 0;
    uint8_t u8 = 0;
    char cs[RS_MP_CALLSIGN_CAP];
    struct rs_mp_input_cmd ic;
    struct rs_mp_world_env env;
    struct rs_mp_wire_entity ents[32];
    struct rs_mp_wire_drone drs[48];
    struct rs_mp_kill_event ev;
    size_t cnt = 0;

    size_t cuts[5] = {0, 1, 4, len / 2, len > 0 ? len - 1 : 0};
    for (int i = 0; i < 5; ++i) {
        size_t clen = cuts[i];
        bool ok = false;
        if (kind == RS_MP_PKT_JOIN_REQ)
            ok = rs_mp_decode_join_req(pkt, clen, &tok, &u8, &u8, &u8, cs);
        else if (kind == RS_MP_PKT_JOIN_ACK)
            ok = rs_mp_decode_join_ack(pkt, clen, &u16, &u16, &u32, &tok, &u8, &u32, &u8);
        else if (kind == RS_MP_PKT_INPUT)
            ok = rs_mp_decode_input(pkt, clen, &u16, &tok, &ic);
        else if (kind == RS_MP_PKT_SNAPSHOT)
            ok = rs_mp_decode_snapshot(pkt, clen, &u32, &u32, &u8, &u8, &env, ents, 32, &cnt);
        else if (kind == RS_MP_PKT_DRONE_BATCH)
            ok = rs_mp_decode_drone_batch(pkt, clen, &u32, drs, 48, &cnt);
        else if (kind == RS_MP_PKT_EVENT)
            ok = rs_mp_decode_event(pkt, clen, &ev);
        else if (kind == RS_MP_PKT_WORLD_ENV)
            ok = rs_mp_decode_world_env(pkt, clen, &env);
        CHECK(!ok);
    }
}

static void check_bad_magic_rejects(const uint8_t *pkt, size_t len, int kind)
{
    uint8_t bad[RS_MP_MTU_BYTES];
    if (len == 0 || len > sizeof(bad))
        return;
    memcpy(bad, pkt, len);
    bad[0] ^= 0xFFu;
    uint64_t tok = 0;
    uint16_t u16 = 0;
    uint32_t u32 = 0;
    uint8_t u8 = 0;
    char cs[RS_MP_CALLSIGN_CAP];
    struct rs_mp_input_cmd ic;
    struct rs_mp_world_env env;
    struct rs_mp_wire_entity ents[32];
    struct rs_mp_wire_drone drs[48];
    struct rs_mp_kill_event ev;
    size_t cnt = 0;
    bool ok = false;
    if (kind == RS_MP_PKT_JOIN_REQ)
        ok = rs_mp_decode_join_req(bad, len, &tok, &u8, &u8, &u8, cs);
    else if (kind == RS_MP_PKT_JOIN_ACK)
        ok = rs_mp_decode_join_ack(bad, len, &u16, &u16, &u32, &tok, &u8, &u32, &u8);
    else if (kind == RS_MP_PKT_INPUT)
        ok = rs_mp_decode_input(bad, len, &u16, &tok, &ic);
    else if (kind == RS_MP_PKT_SNAPSHOT)
        ok = rs_mp_decode_snapshot(bad, len, &u32, &u32, &u8, &u8, &env, ents, 32, &cnt);
    else if (kind == RS_MP_PKT_DRONE_BATCH)
        ok = rs_mp_decode_drone_batch(bad, len, &u32, drs, 48, &cnt);
    else if (kind == RS_MP_PKT_EVENT)
        ok = rs_mp_decode_event(bad, len, &ev);
    else if (kind == RS_MP_PKT_WORLD_ENV)
        ok = rs_mp_decode_world_env(bad, len, &env);
    CHECK(!ok);
}

static void test_codec_join_and_input(void)
{
    uint8_t buf[RS_MP_MTU_BYTES];
    uint64_t tok_in = 0x1122334455667788ULL;
    size_t n = rs_mp_encode_join_req(buf, sizeof(buf), tok_in, RS_MP_TEAM_BLUE,
                                     1, RS_MP_PF_GPU_CLIENT, "Redshift-01");
    CHECK(n > 0);
    CHECK(n <= RS_MP_MTU_BYTES);
    uint64_t tok_out = 0;
    uint8_t team = 0, ac = 0, flags = 0;
    char cs[RS_MP_CALLSIGN_CAP] = {0};
    CHECK(rs_mp_decode_join_req(buf, n, &tok_out, &team, &ac, &flags, cs));
    CHECK(tok_out == tok_in);
    CHECK(team == RS_MP_TEAM_BLUE);
    CHECK(ac == 1);
    CHECK(flags == RS_MP_PF_GPU_CLIENT);
    CHECK(strcmp(cs, "Redshift-01") == 0);
    check_truncated_rejects(buf, n, RS_MP_PKT_JOIN_REQ);
    check_bad_magic_rejects(buf, n, RS_MP_PKT_JOIN_REQ);

    n = rs_mp_encode_join_ack(buf, sizeof(buf), 42, 7, 1042u, tok_in,
                              RS_MP_TEAM_RED, 9876u, 11);
    CHECK(n > 0);
    uint16_t slot = 0, gen = 0;
    uint32_t pid = 0, tick = 0;
    uint8_t cell = 0;
    CHECK(rs_mp_decode_join_ack(buf, n, &slot, &gen, &pid, &tok_out, &team, &tick, &cell));
    CHECK(slot == 42);
    CHECK(gen == 7);
    CHECK(pid == 1042u);
    CHECK(tok_out == tok_in);
    CHECK(team == RS_MP_TEAM_RED);
    CHECK(tick == 9876u);
    CHECK(cell == 11);
    check_truncated_rejects(buf, n, RS_MP_PKT_JOIN_ACK);
    check_bad_magic_rejects(buf, n, RS_MP_PKT_JOIN_ACK);

    struct rs_mp_input_cmd ic_in = {
        .seq = 321u, .client_tick = 654u, .ack_server_tick = 987u,
        .roll_i16 = -12345, .pitch_i16 = 23456, .throttle_u16 = 54321u,
        .buttons = 0x03u, .drone_cmd = RS_DRONE_CMD_DEFEND,
        .defend_x = 125.5f, .defend_z = -340.25f,
    };
    n = rs_mp_encode_input(buf, sizeof(buf), 19, tok_in, &ic_in);
    CHECK(n > 0);
    struct rs_mp_input_cmd ic_out = {0};
    CHECK(rs_mp_decode_input(buf, n, &slot, &tok_out, &ic_out));
    CHECK(slot == 19);
    CHECK(tok_out == tok_in);
    CHECK(ic_out.seq == ic_in.seq);
    CHECK(ic_out.roll_i16 == ic_in.roll_i16);
    CHECK(ic_out.pitch_i16 == ic_in.pitch_i16);
    CHECK(ic_out.throttle_u16 == ic_in.throttle_u16);
    CHECK(ic_out.buttons == ic_in.buttons);
    CHECK(ic_out.drone_cmd == ic_in.drone_cmd);
    CHECK(fabsf(ic_out.defend_x - ic_in.defend_x) < 0.01f);
    CHECK(fabsf(ic_out.defend_z - ic_in.defend_z) < 0.01f);
    check_truncated_rejects(buf, n, RS_MP_PKT_INPUT);
    check_bad_magic_rejects(buf, n, RS_MP_PKT_INPUT);
}

static void test_codec_snapshot_and_drones(void)
{
    uint8_t buf[RS_MP_MTU_BYTES];
    struct rs_mp_world_env env_in = make_sample_env();
    struct rs_mp_wire_entity ents_in[32];
    for (int i = 0; i < 32; ++i) {
        ents_in[i] = (struct rs_mp_wire_entity){
            .slot = (uint16_t)(i * 3),
            .generation = (uint16_t)(i + 1),
            .pos_dm = {i * 100 - 1500, 1200 + i * 15, -800 + i * 70},
            .vel_dmps = {(int16_t)(100 + i), (int16_t)(-20 + i), (int16_t)(850 - i * 5)},
            .yaw_u16 = (uint16_t)(i * 2000),
            .pitch_i16 = (int16_t)(i * 300 - 4000),
            .roll_i16 = (int16_t)(i * 400 - 5000),
            .team_aircraft = (uint8_t)(i & 3),
            .hp = (uint8_t)(100 - i),
            .flags = (uint8_t)(RS_MP_PF_ALIVE | ((i & 1) ? RS_MP_PF_BOOSTING : 0)),
            .cell_id = (uint8_t)(i % RS_MP_CELL_COUNT),
            .score_lo = (uint16_t)(i * 50),
        };
    }
    size_t n = rs_mp_encode_snapshot(buf, sizeof(buf), 4096u, 777u, 2, 8,
                                     &env_in, ents_in, 32);
    CHECK(n > 0);
    CHECK(n <= RS_MP_MTU_BYTES);
    uint32_t stick = 0, ack = 0;
    uint8_t pidx = 0, pcnt = 0;
    struct rs_mp_world_env env_out = {0};
    struct rs_mp_wire_entity ents_out[32];
    size_t ecnt = 0;
    CHECK(rs_mp_decode_snapshot(buf, n, &stick, &ack, &pidx, &pcnt,
                                &env_out, ents_out, 32, &ecnt));
    CHECK(stick == 4096u);
    CHECK(ack == 777u);
    CHECK(pidx == 2);
    CHECK(pcnt == 8);
    CHECK(ecnt == 32);
    CHECK(env_approx_eq(&env_in, &env_out));
    for (int i = 0; i < 32; ++i) {
        CHECK(wire_ent_pose_eq(&ents_in[i], &ents_out[i]));
        CHECK(wire_ent_meta_eq(&ents_in[i], &ents_out[i]));
    }
    check_truncated_rejects(buf, n, RS_MP_PKT_SNAPSHOT);
    check_bad_magic_rejects(buf, n, RS_MP_PKT_SNAPSHOT);

    struct rs_mp_wire_drone drs_in[48];
    for (int i = 0; i < 48; ++i) {
        drs_in[i] = (struct rs_mp_wire_drone){
            .drone_idx = (uint16_t)(i * 17),
            .owner_slot = (uint16_t)(i * 4),
            .rel_dm = {(int16_t)(i * 12 - 200), (int16_t)(20 + i), (int16_t)(-150 + i * 7)},
            .yaw_u16 = (uint16_t)(i * 1200),
            .team_cmd = (uint8_t)((i & 1) | ((i % RS_DRONE_CMD_COUNT) << 1) | (1u << 5)),
            .hp = (uint8_t)(80 + (i % 21)),
            .pad = 0,
        };
    }
    n = rs_mp_encode_drone_batch(buf, sizeof(buf), 5120u, drs_in, 48);
    CHECK(n > 0);
    CHECK(n <= RS_MP_MTU_BYTES);
    struct rs_mp_wire_drone drs_out[48];
    size_t dcnt = 0;
    CHECK(rs_mp_decode_drone_batch(buf, n, &stick, drs_out, 48, &dcnt));
    CHECK(stick == 5120u);
    CHECK(dcnt == 48);
    for (int i = 0; i < 48; ++i)
        CHECK(wire_drone_eq(&drs_in[i], &drs_out[i]));
    check_truncated_rejects(buf, n, RS_MP_PKT_DRONE_BATCH);
    check_bad_magic_rejects(buf, n, RS_MP_PKT_DRONE_BATCH);
}

static void test_codec_event_env_and_fuzz(void)
{
    uint8_t buf[RS_MP_MTU_BYTES];
    struct rs_mp_kill_event ev_in = {
        .seq = 88u, .server_tick = 2400u,
        .killer_slot = 3, .victim_slot = 9,
        .killer_team = RS_MP_TEAM_RED, .victim_team = RS_MP_TEAM_BLUE,
        .kind = 0, .age_s = 0.0f,
    };
    snprintf(ev_in.text, sizeof(ev_in.text), "Alpha-Red splashed Bravo-Blue");
    size_t n = rs_mp_encode_event(buf, sizeof(buf), &ev_in);
    CHECK(n > 0);
    struct rs_mp_kill_event ev_out = {0};
    CHECK(rs_mp_decode_event(buf, n, &ev_out));
    CHECK(ev_out.seq == ev_in.seq);
    CHECK(ev_out.killer_slot == ev_in.killer_slot);
    CHECK(ev_out.victim_slot == ev_in.victim_slot);
    CHECK(strcmp(ev_out.text, ev_in.text) == 0);
    check_truncated_rejects(buf, n, RS_MP_PKT_EVENT);
    check_bad_magic_rejects(buf, n, RS_MP_PKT_EVENT);

    struct rs_mp_world_env env_in = make_sample_env();
    n = rs_mp_encode_world_env(buf, sizeof(buf), &env_in);
    CHECK(n > 0);
    struct rs_mp_world_env env_out = {0};
    CHECK(rs_mp_decode_world_env(buf, n, &env_out));
    CHECK(env_approx_eq(&env_in, &env_out));
    check_truncated_rejects(buf, n, RS_MP_PKT_WORLD_ENV);
    check_bad_magic_rejects(buf, n, RS_MP_PKT_WORLD_ENV);

    /* Angle quantization & cell partitioning bounds */
    uint16_t a_u16 = rs_mp_pack_angle_u16(1.25f);
    CHECK(fabsf(rs_mp_unpack_angle_u16(a_u16) - 1.25f) < 0.01f);
    int16_t a_i16 = rs_mp_pack_signed_angle(-0.75f, 1.5707963f);
    CHECK(fabsf(rs_mp_unpack_signed_angle(a_i16, 1.5707963f) + 0.75f) < 0.01f);
    uint8_t c_neg = rs_mp_cell_for_pos((struct rs_vec3){-1500.0f, 100.0f, -1500.0f});
    uint8_t c_pos = rs_mp_cell_for_pos((struct rs_vec3){1500.0f, 100.0f, 1500.0f});
    CHECK(c_neg < RS_MP_CELL_COUNT);
    CHECK(c_pos < RS_MP_CELL_COUNT);
    CHECK(c_neg != c_pos);

    /* Small capacity rejections and deterministic fuzz payloads */
    CHECK(rs_mp_encode_world_env(buf, 4, &env_in) == 0);
    CHECK(rs_mp_encode_event(buf, 4, &ev_in) == 0);
    uint32_t rng = 0xDEADBEEFu;
    for (int t = 0; t < 32; ++t) {
        size_t flen = (size_t)(t * 19 + 3);
        if (flen > sizeof(buf))
            flen = sizeof(buf);
        for (size_t b = 0; b < flen; ++b) {
            rng = rng * 1664525u + 1013904223u;
            buf[b] = (uint8_t)(rng >> 24);
        }
        CHECK(!rs_mp_decode_world_env(buf, flen, &env_out));
        CHECK(!rs_mp_decode_event(buf, flen, &ev_out));
    }
}

static void run_test_1_codec(void)
{
    printf("[Test 1] Wire Codec Roundtrip & Fuzz Bounds...\n");
    test_codec_join_and_input();
    test_codec_snapshot_and_drones();
    test_codec_event_env_and_fuzz();
    printf("[Test 1] Done.\n");
}

/* ── Test 2: M1 Two Local Networked Clients ──────────────────────────────── */

static float wrap_pi(float a)
{
    const float pi = 3.14159265f;
    const float two_pi = 6.28318530f;
    while (a > pi)
        a -= two_pi;
    while (a < -pi)
        a += two_pi;
    return a;
}

static void steer_toward(const struct rs_mp_player *self,
                         const struct rs_mp_player *target,
                         float *roll_out, float *pitch_out)
{
    float dx = target->pos.x - self->pos.x;
    float dy = target->pos.y - self->pos.y;
    float dz = target->pos.z - self->pos.z;
    float horiz = sqrtf(dx * dx + dz * dz);
    float want_yaw = atan2f(dx, dz);
    float want_pitch = atan2f(dy, horiz > 1.0f ? horiz : 1.0f);
    float dyaw = wrap_pi(want_yaw - self->yaw);
    float dpitch = want_pitch - self->pitch;
    *roll_out = fmaxf(-1.0f, fminf(1.0f, dyaw * 2.2f));
    *pitch_out = fmaxf(-1.0f, fminf(1.0f, dpitch * 2.4f));
}

static float vec3_dist(struct rs_vec3 a, struct rs_vec3 b)
{
    float dx = a.x - b.x;
    float dy = a.y - b.y;
    float dz = a.z - b.z;
    return sqrtf(dx * dx + dy * dy + dz * dz);
}

static void step_pair(struct rs_mp_server *srv,
                      struct rs_mp_client *c1, struct rs_session *s1,
                      float r1, float p1, float pw1, bool b1, bool f1,
                      struct rs_mp_client *c2, struct rs_session *s2,
                      float r2, float p2, float pw2, bool b2, bool f2)
{
    double now = rs_mp_now_s();
    rs_mp_server_poll_and_step(srv, now);
    if (c1 && c1->enabled)
        rs_mp_client_update(c1, s1, r1, p1, pw1, b1, f1, now);
    if (c2 && c2->enabled)
        rs_mp_client_update(c2, s2, r2, p2, pw2, b2, f2, now);
    rs_mp_server_poll_and_step(srv, rs_mp_now_s());
    sleep_ms(2);
}

static void test2_wait_join(struct rs_mp_server *srv,
                            struct rs_mp_client *c1, struct rs_session *s1,
                            struct rs_mp_client *c2, struct rs_session *s2)
{
    double t0 = rs_mp_now_s();
    while (rs_mp_now_s() - t0 < 3.0) {
        step_pair(srv, c1, s1, 0.0f, 0.0f, 0.7f, false, false,
                  c2, s2, 0.0f, 0.0f, 0.7f, false, false);
        if (c1->state == RS_MP_CONN_JOINED && c2->state == RS_MP_CONN_JOINED &&
            c1->env.active_players >= 2 && c2->env.active_players >= 2 &&
            c1->env.active_drones == 8) {
            break;
        }
    }
    CHECK(c1->state == RS_MP_CONN_JOINED);
    CHECK(c2->state == RS_MP_CONN_JOINED);
    CHECK(c1->local_slot != c2->local_slot);
    CHECK(c1->first_join_latency_ms >= 0.0 && c1->first_join_latency_ms < 2000.0);
    CHECK(c2->first_join_latency_ms >= 0.0 && c2->first_join_latency_ms < 2000.0);
    CHECK(c1->env.active_drones == 8);
}

static void test2_sync_and_handoff(struct rs_mp_server *srv,
                                   struct rs_mp_client *c1, struct rs_session *s1,
                                   struct rs_mp_client *c2, struct rs_session *s2)
{
    uint16_t slot1 = c1->local_slot;
    uint64_t tok1 = c1->session_token;
    struct rs_vec3 p1_start = c1->players[slot1].pos;
    rs_mp_client_issue_drone_cmd(c1, RS_DRONE_CMD_FORM_UP, p1_start);
    CHECK(c1->active_drone_cmd == RS_DRONE_CMD_FORM_UP);

    double t0 = rs_mp_now_s();
    while (rs_mp_now_s() - t0 < 2.2) {
        step_pair(srv, c1, s1, 0.05f, 0.0f, 1.0f, true, false,
                  c2, s2, -0.05f, 0.0f, 0.9f, false, false);
        struct rs_mp_server_metrics m;
        rs_mp_server_get_metrics(srv, &m);
        if (m.total_cell_handoffs > 0 && rs_mp_now_s() - t0 > 0.8)
            break;
    }

    float moved_m = vec3_dist(p1_start, c1->players[slot1].pos);
    CHECK(moved_m > 5.0f);
    CHECK(c2->players[slot1].occupied);
    CHECK(c2->players[slot1].last_seen_tick > 0u);
    CHECK(c1->local_slot == slot1);
    CHECK(c1->session_token == tok1);
    CHECK(c1->players[slot1].cell_id < RS_MP_CELL_COUNT);
    struct rs_mp_server_metrics m;
    rs_mp_server_get_metrics(srv, &m);
    CHECK(m.duplicate_ownerships == 0u);
}

static void test2_combat_and_sunset(struct rs_mp_server *srv,
                                    struct rs_mp_client *c1, struct rs_session *s1,
                                    struct rs_mp_client *c2, struct rs_session *s2)
{
    uint16_t s1_idx = c1->local_slot;
    uint16_t s2_idx = c2->local_slot;
    double t0 = rs_mp_now_s();
    bool engaged = false;
    while (rs_mp_now_s() - t0 < 5.0) {
        float r1 = 0.0f, p1 = 0.0f, r2 = 0.0f, p2 = 0.0f;
        steer_toward(&c1->players[s1_idx], &c1->players[s2_idx], &r1, &p1);
        steer_toward(&c2->players[s2_idx], &c2->players[s1_idx], &r2, &p2);
        step_pair(srv, c1, s1, r1, p1, 0.95f, true, true,
                  c2, s2, r2, p2, 0.65f, false, false);
        struct rs_mp_server_metrics m;
        rs_mp_server_get_metrics(srv, &m);
        if (m.total_kills > 0u || c2->players[s2_idx].hp < 100) {
            engaged = true;
            if (m.total_kills > 0u)
                break;
        }
    }
    struct rs_mp_server_metrics m;
    rs_mp_server_get_metrics(srv, &m);
    CHECK(m.duplicate_awards == 0u);
    CHECK(c1->stats.duplicate_awards == 0u);
    CHECK(c2->stats.duplicate_awards == 0u);
    printf("  [M1 combat] kills=%llu engaged=%d c1_score=%d c2_hp=%u dup_awards=%llu\n",
           (unsigned long long)m.total_kills, engaged ? 1 : 0,
           (int)c1->players[s1_idx].score, (unsigned)c2->players[s2_idx].hp,
           (unsigned long long)m.duplicate_awards);

    /* Synchronized live sunset WORLD_ENV propagation */
    rs_mp_server_set_world_env(srv, 0.85f, 1.45f, 1.15f, 1.35f);
    t0 = rs_mp_now_s();
    while (rs_mp_now_s() - t0 < 1.5) {
        step_pair(srv, c1, s1, 0.0f, 0.0f, 0.7f, false, false,
                  c2, s2, 0.0f, 0.0f, 0.7f, false, false);
        if (fabsf(c1->env.sun_warmth - 0.85f) < 0.05f &&
            fabsf(c2->env.sun_warmth - 0.85f) < 0.05f) {
            break;
        }
    }
    CHECK(fabsf(c1->env.sun_warmth - 0.85f) < 0.05f);
    CHECK(fabsf(c2->env.sun_warmth - 0.85f) < 0.05f);
    CHECK(fabsf(c1->env.haze_scale - 1.45f) < 0.05f);
    CHECK(fabsf(c2->env.haze_scale - 1.45f) < 0.05f);
    CHECK(c1->env.version == c2->env.version);
}

static void test2_reconnect_restore(struct rs_mp_server *srv,
                                    struct rs_mp_client *c1, struct rs_session *s1,
                                    struct rs_mp_client *c2, struct rs_session *s2)
{
    uint16_t saved_slot = c1->local_slot;
    uint32_t saved_id = c1->local_player_id;
    int32_t saved_score = c1->players[saved_slot].score;

    /* Simulate socket drop + fresh ephemeral socket reconnect with same token */
    rs_mp_udp_close(c1->sock_fd);
    c1->sock_fd = rs_mp_udp_open("127.0.0.1", 0, NULL);
    CHECK(c1->sock_fd >= 0);
    c1->state = RS_MP_CONN_RECONNECTING;
    c1->last_join_tx_s = 0.0;
    c1->connect_start_s = rs_mp_now_s();

    double t0 = rs_mp_now_s();
    while (rs_mp_now_s() - t0 < 2.5) {
        step_pair(srv, c1, s1, 0.0f, 0.0f, 0.7f, false, false,
                  c2, s2, 0.0f, 0.0f, 0.7f, false, false);
        if (c1->state == RS_MP_CONN_JOINED)
            break;
    }
    CHECK(c1->state == RS_MP_CONN_JOINED);
    CHECK(c1->local_slot == saved_slot);
    CHECK(c1->local_player_id == saved_id);
    CHECK(c1->players[saved_slot].score == saved_score);

    struct rs_mp_server_metrics m;
    rs_mp_server_get_metrics(srv, &m);
    CHECK(m.duplicate_ownerships == 0u);
    CHECK(m.duplicate_awards == 0u);
}

static void run_test_2_two_clients(void)
{
    printf("[Test 2] M1 Two Local Networked UDP Clients...\n");
    struct rs_mp_server_cfg scfg = {
        .bind_host = "127.0.0.1",
        .port = 0,
        .max_players = 16,
        .ai_bot_fill = 0,
        .drones_per_player = 4,
        .match_secs = RS_MP_MATCH_SECS,
        .converge_battle = false,
        .enable_live_sunset = false,
    };
    struct rs_mp_server *srv = rs_mp_server_create(&scfg);
    CHECK(srv != NULL);
    if (!srv)
        return;
    uint16_t port = rs_mp_server_port(srv);
    CHECK(port > 0);

    struct rs_mp_client *c1 = calloc(1, sizeof(*c1));
    struct rs_mp_client *c2 = calloc(1, sizeof(*c2));
    struct rs_session *s1 = calloc(1, sizeof(*s1));
    struct rs_session *s2 = calloc(1, sizeof(*s2));
    CHECK(c1 != NULL && c2 != NULL && s1 != NULL && s2 != NULL);
    if (c1 && c2 && s1 && s2) {
        CHECK(rs_mp_client_init(c1, "127.0.0.1", port, "Alpha-Red", RS_MP_TEAM_RED, true));
        CHECK(rs_mp_client_init(c2, "127.0.0.1", port, "Bravo-Blue", RS_MP_TEAM_BLUE, true));
        test2_wait_join(srv, c1, s1, c2, s2);
        test2_sync_and_handoff(srv, c1, s1, c2, s2);
        test2_combat_and_sunset(srv, c1, s1, c2, s2);
        test2_reconnect_restore(srv, c1, s1, c2, s2);
        rs_mp_client_shutdown(c1);
        rs_mp_client_shutdown(c2);
    }
    free(s2);
    free(s1);
    free(c2);
    free(c1);
    rs_mp_server_destroy(srv);
    printf("[Test 2] Done.\n");
}

/* ── Test 3: M3 Eight Networked Clients ──────────────────────────────────── */

static void run_test_3_eight_clients(void)
{
    printf("[Test 3] M3 Eight Networked Clients + Reconnect...\n");
    struct rs_mp_server_cfg scfg = {
        .bind_host = "127.0.0.1",
        .port = 0,
        .max_players = 32,
        .ai_bot_fill = 0,
        .drones_per_player = 4,
        .match_secs = RS_MP_MATCH_SECS,
        .converge_battle = true,
        .enable_live_sunset = true,
    };
    struct rs_mp_server *srv = rs_mp_server_create(&scfg);
    CHECK(srv != NULL);
    if (!srv)
        return;

    struct srv_runner runner;
    CHECK(srv_runner_start(&runner, srv));
    struct rs_mp_swarm_cfg sw = {
        .server_host = "127.0.0.1",
        .server_port = rs_mp_server_port(srv),
        .client_count = 8,
        .duration_s = 2.0,
        .converge_battle = true,
        .test_reconnect = true,
    };
    struct rs_mp_swarm_report rep = {0};
    bool ok = rs_mp_run_headless_swarm(&sw, &rep);
    srv_runner_stop(&runner);

    struct rs_mp_server_metrics m = {0};
    rs_mp_server_get_metrics(srv, &m);
    CHECK(ok);
    CHECK(rep.clients_joined == 8);
    CHECK(rep.reconnects_attempted > 0);
    CHECK(rep.reconnects_succeeded == rep.reconnects_attempted);
    CHECK(rep.all_passed);
    CHECK(isfinite(rep.max_divergence_m));
    CHECK(m.duplicate_ownerships == 0u);
    CHECK(m.duplicate_awards == 0u);

    printf("  [M3 8P] joined=%d/8 reconn=%d/%d max_div=%.2fm join_p95=%.1fms rtt_p95=%.1fms\n",
           rep.clients_joined, rep.reconnects_succeeded, rep.reconnects_attempted,
           rep.max_divergence_m, rep.join_p95_ms, rep.rtt_p95_ms);
    rs_mp_server_destroy(srv);
    printf("[Test 3] Done.\n");
}

/* ── Test 4: M7/M8 256-Player + 1,024-Drone Concentrated Battle Stress ───── */

static void print_256p_summary(const struct rs_mp_swarm_report *rep,
                               const struct rs_mp_server_metrics *m,
                               int observed_drones)
{
    printf("  +----------------------------------------------------------------+\n");
    printf("  | Z23 SKY WAR 256 — 256P + 1,024 DRONE BATTLE STRESS SUMMARY     |\n");
    printf("  +----------------------------------------------------------------+\n");
    printf("  | Clients Joined       : %d / %d (peak server=%d)              \n",
           rep->clients_joined, rep->clients_requested, m->peak_players);
    printf("  | Companion Drones     : %d active/peak (target 1024)          \n",
           observed_drones);
    printf("  | Server Ticks         : %llu ticks (p50=%.2fms p95=%.2fms p99=%.2fms max=%.2fms)\n",
           (unsigned long long)m->ticks_completed, m->tick_p50_ms, m->tick_p95_ms,
           m->tick_p99_ms, m->tick_max_ms);
    printf("  | Server Bandwidth     : TX %.2f Mbps  |  RX %.2f Mbps         \n",
           m->tx_mbps, m->rx_mbps);
    printf("  | Client Bandwidth     : RX %.1f kbps  |  TX %.1f kbps (avg)   \n",
           rep->avg_rx_kbps_per_client, rep->avg_tx_kbps_per_client);
    printf("  | Latency              : join p95=%.1fms  |  RTT p95=%.1fms    \n",
           rep->join_p95_ms, rep->rtt_p95_ms);
    printf("  | Invariants           : dup_own=%llu dup_award=%llu handoffs=%llu kills=%llu\n",
           (unsigned long long)m->duplicate_ownerships,
           (unsigned long long)m->duplicate_awards,
           (unsigned long long)m->total_cell_handoffs,
           (unsigned long long)m->total_kills);
    printf("  | Memory (RSS)         : %.1f MB -> %.1f MB (srv %.1f MB)      \n",
           rep->rss_start_mb, rep->rss_end_mb, m->rss_mb);
    printf("  +----------------------------------------------------------------+\n");
}

static void run_test_4_stress_256p(void)
{
    printf("[Test 4] M7/M8 256-Player + 1,024-Drone Concentrated Battle Stress...\n");
    struct rs_mp_server_cfg scfg = {
        .bind_host = "127.0.0.1",
        .port = 0,
        .max_players = 256,
        .ai_bot_fill = 0,
        .drones_per_player = 4,
        .match_secs = RS_MP_MATCH_SECS,
        .converge_battle = true,
        .enable_live_sunset = true,
    };
    struct rs_mp_server *srv = rs_mp_server_create(&scfg);
    CHECK(srv != NULL);
    if (!srv)
        return;

    struct srv_runner runner;
    CHECK(srv_runner_start(&runner, srv));
    struct rs_mp_swarm_cfg sw = {
        .server_host = "127.0.0.1",
        .server_port = rs_mp_server_port(srv),
        .client_count = 256,
        .duration_s = 3.0,
        .converge_battle = true,
        .test_reconnect = false,
    };
    struct rs_mp_swarm_report rep = {0};
    bool ok = rs_mp_run_headless_swarm(&sw, &rep);
    srv_runner_stop(&runner);

    struct rs_mp_server_metrics m = {0};
    rs_mp_server_get_metrics(srv, &m);
    int peak_drones = atomic_load(&runner.ctx.peak_drones);
    int observed_drones = m.active_drones > peak_drones ? m.active_drones : peak_drones;

    print_256p_summary(&rep, &m, observed_drones);

    CHECK(ok);
    CHECK(rep.clients_joined == 256);
    CHECK(observed_drones == 1024);
    CHECK(m.duplicate_ownerships == 0u);
    CHECK(m.duplicate_awards == 0u);
    CHECK(m.ticks_completed > 0u);
    CHECK(m.tick_p95_ms < 16.67);

    rs_mp_server_destroy(srv);
    printf("[Test 4] Done.\n");
}

int main(void)
{
    if (!rs_mp_net_init()) {
        fprintf(stderr, "FAIL: rs_mp_net_init failed\n");
        return 1;
    }
    run_test_1_codec();
    run_test_2_two_clients();
    run_test_3_eight_clients();
    run_test_4_stress_256p();
    rs_mp_net_shutdown();

    printf("test_openworld_redshift_mp: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
