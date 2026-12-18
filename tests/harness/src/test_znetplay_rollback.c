/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Deterministic rollback convergence and ring boundary tests. */

#include "test/test_core.h"
#include "znetplay/znetplay.h"

#include <string.h>

/* ── 6. Deterministic Rollback Convergence (2 Peers, 4-Tick Latency) ─── */

struct sim_fighter_state {
    int32_t x[2];
    int32_t vx[2];
    int32_t hp[2];
    uint32_t tick_hash;
};

static void sim_fighter_step(struct sim_fighter_state *st,
                             znetplay_input_t in0, znetplay_input_t in1)
{
    znetplay_input_t ins[2] = {in0, in1};
    for (size_t p = 0u; p < 2u; ++p) {
        int32_t accel = 0;
        if (ins[p] & 0x01u) accel -= 10;
        if (ins[p] & 0x02u) accel += 10;
        st->vx[p] += accel;
        if (st->vx[p] > 60) st->vx[p] = 60;
        if (st->vx[p] < -60) st->vx[p] = -60;
        st->x[p] += st->vx[p];
        if ((ins[p] & 0x04u) != 0u) {
            int32_t dist = st->x[0] - st->x[1];
            if (dist < 0) dist = -dist;
            if (dist < 300) st->hp[1u - p] -= 3;
        }
    }
    st->tick_hash = (st->tick_hash * 2654435761u) ^
                    (uint32_t)(st->x[0] * 31 + st->x[1] * 17 +
                               st->hp[0] * 7 + st->hp[1] * 13);
}

static int resimulate_client(struct znetplay_rollback *rb,
                             struct sim_fighter_state *client_st,
                             uint32_t from_tick, uint32_t through_tick)
{
    if (znetplay_rollback_load_state(rb, from_tick, client_st,
                                     sizeof(*client_st)) != ZNETPLAY_OK)
        return -1;
    for (uint32_t rt = from_tick; rt <= through_tick; ++rt) {
        znetplay_input_t i0 = 0u, i1 = 0u;
        if (znetplay_rollback_get_input(rb, rt, 0u, &i0, NULL) != ZNETPLAY_OK ||
            znetplay_rollback_get_input(rb, rt, 1u, &i1, NULL) != ZNETPLAY_OK)
            return -2;
        sim_fighter_step(client_st, i0, i1);
        if (rt < through_tick) {
            if (znetplay_rollback_save_state(rb, rt + 1u, client_st,
                                             sizeof(*client_st)) != ZNETPLAY_OK)
                return -3;
        }
    }
    return 0;
}

static int test_rollback_convergence(void)
{
    int failures = 0;
    TEST("znetplay: 2-peer 4-tick latency rollback achieves 0-bit divergence") {
        enum { k_ticks = 40, k_latency = 4 };
        znetplay_input_t p0_in[k_ticks];
        znetplay_input_t p1_in[k_ticks];

        for (uint32_t t = 0u; t < k_ticks; ++t) {
            p0_in[t] = ((t % 5u) < 3u ? 0x02u : 0x01u) | ((t % 4u == 0u) ? 0x04u : 0u);
            p1_in[t] = ((t % 3u) == 0u ? 0x01u : 0x02u) | ((t % 6u == 2u) ? 0x04u : 0u);
        }

        struct sim_fighter_state init_st = {
            .x = {-100, 100}, .vx = {0, 0}, .hp = {100, 100}, .tick_hash = 1u
        };
        struct sim_fighter_state server_st = init_st;
        struct sim_fighter_state client_st = init_st;

        for (uint32_t t = 0u; t < k_ticks; ++t)
            sim_fighter_step(&server_st, p0_in[t], p1_in[t]);

        struct znetplay_rollback rb;
        struct sim_fighter_state storage[32];
        ASSERT_EQ(znetplay_rollback_init(&rb, 32u, 2u, 0u, storage,
                                         sizeof(storage), sizeof(init_st)),
                  ZNETPLAY_OK);

        uint32_t rollbacks = 0u;
        for (uint32_t t = 0u; t < k_ticks; ++t) {
            if (t >= k_latency) {
                uint32_t arr_tick = t - k_latency;
                struct znetplay_rollback_event ev;
                ASSERT_EQ(znetplay_rollback_receive_remote_input(
                              &rb, arr_tick, 1u, p1_in[arr_tick], &ev),
                          ZNETPLAY_OK);
                if (ev.rollback_needed) {
                    ASSERT_EQ(ev.resim_from_tick, arr_tick);
                    ASSERT_EQ(resimulate_client(&rb, &client_st,
                                                ev.resim_from_tick, t - 1u),
                              0);
                    rollbacks++;
                }
            }
            ASSERT_EQ(znetplay_rollback_save_state(&rb, t, &client_st,
                                                   sizeof(client_st)),
                      ZNETPLAY_OK);
            ASSERT_EQ(znetplay_rollback_record_local_input(&rb, t, p0_in[t]),
                      ZNETPLAY_OK);
            znetplay_input_t i0 = 0u, i1 = 0u;
            bool pred0 = true, pred1 = false;
            ASSERT_EQ(znetplay_rollback_get_input(&rb, t, 0u, &i0, &pred0),
                      ZNETPLAY_OK);
            ASSERT_EQ(znetplay_rollback_get_input(&rb, t, 1u, &i1, &pred1),
                      ZNETPLAY_OK);
            ASSERT(!pred0);
            ASSERT(pred1);
            sim_fighter_step(&client_st, i0, i1);
        }

        for (uint32_t arr = k_ticks - k_latency; arr < k_ticks; ++arr) {
            struct znetplay_rollback_event ev;
            ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, arr, 1u,
                                                             p1_in[arr], &ev),
                      ZNETPLAY_OK);
            if (ev.rollback_needed) {
                ASSERT_EQ(ev.resim_from_tick, arr);
                ASSERT_EQ(resimulate_client(&rb, &client_st,
                                            ev.resim_from_tick, k_ticks - 1u),
                          0);
                rollbacks++;
            }
        }

        ASSERT(rollbacks >= 10u);
        ASSERT(rb.has_confirmed_tick);
        ASSERT_EQ(rb.confirmed_tick, (uint32_t)(k_ticks - 1u));
        ASSERT_EQ(memcmp(&client_st, &server_st, sizeof(server_st)), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_rollback_edges(void)
{
    int failures = 0;
    TEST("znetplay: rollback ring bounds, idempotence, and conflict refusal") {
        struct znetplay_rollback rb;
        uint32_t storage[8];
        ASSERT_EQ(znetplay_rollback_init(&rb, 8u, 2u, 0u, storage,
                                         sizeof(storage), sizeof(uint32_t)),
                  ZNETPLAY_OK);

        for (uint32_t t = 0u; t <= 10u; ++t) {
            uint32_t st = t * 100u;
            ASSERT_EQ(znetplay_rollback_save_state(&rb, t, &st, sizeof(st)),
                      ZNETPLAY_OK);
            ASSERT_EQ(znetplay_rollback_record_local_input(&rb, t, 1u),
                      ZNETPLAY_OK);
            znetplay_input_t dummy = 0u;
            ASSERT_EQ(znetplay_rollback_get_input(&rb, t, 1u, &dummy, NULL),
                      ZNETPLAY_OK);
        }

        uint32_t loaded = 0u;
        struct znetplay_rollback_event ev;
        ASSERT_EQ(znetplay_rollback_load_state(&rb, 2u, &loaded, sizeof(loaded)),
                  ZNETPLAY_ERR_NOT_FOUND);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 2u, 1u, 7u, &ev),
                  ZNETPLAY_ERR_NOT_FOUND);

        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 18u, 1u, 7u, &ev),
                  ZNETPLAY_ERR_CAPACITY);

        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 5u, 1u, 99u, &ev),
                  ZNETPLAY_OK);
        ASSERT(ev.rollback_needed);
        ASSERT_EQ(ev.resim_from_tick, 5u);

        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 5u, 1u, 99u, &ev),
                  ZNETPLAY_OK);
        ASSERT(!ev.rollback_needed);

        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 5u, 1u, 42u, &ev),
                  ZNETPLAY_ERR_WIRE);

        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 6u, 0u, 1u, &ev),
                  ZNETPLAY_ERR_ARG);
        PASS();
    } _test_next:;
    return failures;
}

static int test_rollback_slot_alias_and_ooo(void)
{
    int failures = 0;
    TEST("znetplay: rollback preserves slot 0 on future get_input and handles OOO") {
        struct znetplay_rollback rb;
        uint32_t storage[8];
        ASSERT_EQ(znetplay_rollback_init(&rb, 8u, 2u, 0u, storage,
                                         sizeof(storage), sizeof(uint32_t)),
                  ZNETPLAY_OK);

        /* Fill exact window ticks 0..7. */
        for (uint32_t t = 0u; t < 8u; ++t) {
            uint32_t ckpt = 0xA000u + t;
            ASSERT_EQ(znetplay_rollback_save_state(&rb, t, &ckpt, sizeof(ckpt)),
                      ZNETPLAY_OK);
            ASSERT_EQ(znetplay_rollback_record_local_input(&rb, t, 1u),
                      ZNETPLAY_OK);
        }

        /* Sampling future tick 8 (8 % 8 == 0) MUST NOT clobber tick 0's checkpoint. */
        znetplay_input_t future_in = 123u;
        bool future_pred = false;
        ASSERT_EQ(znetplay_rollback_get_input(&rb, 8u, 1u, &future_in,
                                              &future_pred),
                  ZNETPLAY_OK);
        ASSERT(future_pred);
        ASSERT_EQ(future_in, 0u);

        /* Remote input for tick 8 while slot 0 holds active tick 0 MUST refuse. */
        struct znetplay_rollback_event ev;
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 8u, 1u, 77u, &ev),
                  ZNETPLAY_ERR_CAPACITY);

        uint32_t ckpt0 = 0u;
        ASSERT_EQ(znetplay_rollback_load_state(&rb, 0u, &ckpt0, sizeof(ckpt0)),
                  ZNETPLAY_OK);
        ASSERT_EQ(ckpt0, 0xA000u);

        /* Out-of-order arrival regression: tick 0 confirmed=10, ticks 1..3
         * simulated (tick 1 sampled, tick 2 unsampled). Tick 3 arrives FIRST
         * with 99; then tick 1 and tick 2 arrive with 99 -> BOTH must detect
         * misprediction against tick 0's 10 (NOT tick 3's newer 99!). */
        ASSERT_EQ(znetplay_rollback_init(&rb, 8u, 2u, 0u, storage,
                                         sizeof(storage), sizeof(uint32_t)),
                  ZNETPLAY_OK);
        for (uint32_t t = 0u; t <= 3u; ++t) {
            uint32_t ckpt = 0xB000u + t;
            ASSERT_EQ(znetplay_rollback_save_state(&rb, t, &ckpt, sizeof(ckpt)),
                      ZNETPLAY_OK);
            ASSERT_EQ(znetplay_rollback_record_local_input(&rb, t, 1u),
                      ZNETPLAY_OK);
            if (t == 0u) {
                ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 0u, 1u,
                                                                 10u, &ev),
                          ZNETPLAY_OK);
            } else if (t == 1u || t == 3u) {
                znetplay_input_t sampled = 0u;
                bool is_pred = false;
                ASSERT_EQ(znetplay_rollback_get_input(&rb, t, 1u, &sampled,
                                                      &is_pred),
                          ZNETPLAY_OK);
                ASSERT(is_pred);
                ASSERT_EQ(sampled, 10u);
            }
        }

        /* Tick 3 arrives out-of-order first (= 99). */
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 3u, 1u, 99u, &ev),
                  ZNETPLAY_OK);
        ASSERT(ev.rollback_needed);
        ASSERT_EQ(ev.resim_from_tick, 3u);

        /* Tick 1 arrives late with 99 (differs from predicted 10). */
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 1u, 1u, 99u, &ev),
                  ZNETPLAY_OK);
        ASSERT(ev.rollback_needed);
        ASSERT_EQ(ev.resim_from_tick, 1u);

        /* During resim at tick 2 (still unconfirmed), prediction uses tick 1's
         * confirmation (99); now test separate fresh ring where tick 1 confirms
         * as 55 while tick 3 is 99: get_input(2) MUST predict 55, NOT 99! */
        ASSERT_EQ(znetplay_rollback_init(&rb, 8u, 2u, 0u, storage,
                                         sizeof(storage), sizeof(uint32_t)),
                  ZNETPLAY_OK);
        for (uint32_t t = 0u; t <= 3u; ++t) {
            ASSERT_EQ(znetplay_rollback_record_local_input(&rb, t, 1u),
                      ZNETPLAY_OK);
        }
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 0u, 1u, 10u, &ev),
                  ZNETPLAY_OK);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 3u, 1u, 99u, &ev),
                  ZNETPLAY_OK);
        /* Tick 2 unsampled fallback compares against tick 0's 10, NOT tick 3's 99. */
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 1u, 1u, 55u, &ev),
                  ZNETPLAY_OK);
        ASSERT(ev.rollback_needed);
        ASSERT_EQ(ev.resim_from_tick, 1u);
        znetplay_input_t t2_pred = 0u;
        bool t2_is_pred = false;
        ASSERT_EQ(znetplay_rollback_get_input(&rb, 2u, 1u, &t2_pred, &t2_is_pred),
                  ZNETPLAY_OK);
        ASSERT(t2_is_pred);
        ASSERT_EQ(t2_pred, 55u);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 2u, 1u, 99u, &ev),
                  ZNETPLAY_OK);
        ASSERT(ev.rollback_needed);
        ASSERT_EQ(ev.resim_from_tick, 2u);
        PASS();
    } _test_next:;
    return failures;
}

/* ── 8-player convergence and player-count refusal ───────────────────── */

struct sim8_state {
    int32_t x[8];
    int32_t vx[8];
    uint32_t tick_hash;
};

static znetplay_input_t input_at(uint32_t tick, uint32_t player)
{
    uint32_t mix = tick * 17u + player * 3u;
    znetplay_input_t in = (mix % 5u < 3u) ? 0x02u : 0x01u;
    if ((mix % 4u) == 0u) in |= 0x04u;
    return in;
}

static void sim8_step(struct sim8_state *st, const znetplay_input_t in[8])
{
    for (uint32_t p = 0u; p < 8u; ++p) {
        int32_t accel = 0;
        if (in[p] & 0x01u) accel -= 10;
        if (in[p] & 0x02u) accel += 10;
        st->vx[p] += accel;
        if (st->vx[p] > 60) st->vx[p] = 60;
        if (st->vx[p] < -60) st->vx[p] = -60;
        st->x[p] += st->vx[p];
        st->tick_hash = st->tick_hash * 2654435761u ^ (uint32_t)st->x[p] ^
                        ((uint32_t)st->vx[p] << (p & 15u));
    }
}

static void sim8_run(struct sim8_state *st, uint32_t ticks)
{
    for (uint32_t t = 0u; t < ticks; ++t) {
        znetplay_input_t ins[8];
        for (uint32_t p = 0u; p < 8u; ++p) ins[p] = input_at(t, p);
        sim8_step(st, ins);
    }
}

static int resim8(struct znetplay_rollback *rb, struct sim8_state *st,
                  uint32_t from, uint32_t through)
{
    if (znetplay_rollback_load_state(rb, from, st, sizeof(*st)) != ZNETPLAY_OK)
        return -1;
    for (uint32_t t = from; t <= through; ++t) {
        znetplay_input_t ins[8];
        for (uint32_t p = 0u; p < 8u; ++p) {
            if (znetplay_rollback_get_input(rb, t, p, &ins[p], NULL) != ZNETPLAY_OK)
                return -2;
        }
        sim8_step(st, ins);
        if (t < through &&
            znetplay_rollback_save_state(rb, t + 1u, st, sizeof(*st)) != ZNETPLAY_OK)
            return -3;
    }
    return 0;
}

static int deliver8(struct znetplay_rollback *rb, struct sim8_state *st,
                    uint32_t arr, uint32_t player, uint32_t through)
{
    struct znetplay_rollback_event ev;
    if (znetplay_rollback_receive_remote_input(
            rb, arr, player, input_at(arr, player), &ev) != ZNETPLAY_OK)
        return -1;
    if (!ev.rollback_needed) return 0;
    if (ev.resim_from_tick != arr) return -2;
    return resim8(rb, st, ev.resim_from_tick, through);
}

static int deliver_due(struct znetplay_rollback *rb, struct sim8_state *st,
                       uint32_t tick)
{
    for (uint32_t p = 1u; p < 8u; ++p) {
        if (deliver8(rb, st, tick - 4u, p, tick - 1u) != 0) return -1;
    }
    return 0;
}

static int gather_inputs(struct znetplay_rollback *rb, uint32_t tick,
                         znetplay_input_t ins[8])
{
    for (uint32_t p = 0u; p < 8u; ++p) {
        bool pred = false;
        if (znetplay_rollback_get_input(rb, tick, p, &ins[p], &pred) != ZNETPLAY_OK)
            return -1;
        if ((p == 0u) == pred) return -2;
    }
    return 0;
}

static int client_tick(struct znetplay_rollback *rb, struct sim8_state *st,
                       uint32_t tick)
{
    znetplay_input_t ins[8];
    if (tick >= 4u && deliver_due(rb, st, tick) != 0) return -1;
    if (znetplay_rollback_save_state(rb, tick, st, sizeof(*st)) != ZNETPLAY_OK)
        return -2;
    if (znetplay_rollback_record_local_input(rb, tick, input_at(tick, 0u)) !=
        ZNETPLAY_OK)
        return -3;
    if (gather_inputs(rb, tick, ins) != 0) return -4;
    sim8_step(st, ins);
    return 0;
}

static int drain8(struct znetplay_rollback *rb, struct sim8_state *st)
{
    for (uint32_t arr = 36u; arr < 40u; ++arr) {
        for (uint32_t p = 1u; p < 8u; ++p) {
            if (deliver8(rb, st, arr, p, 39u) != 0) return -1;
        }
    }
    return 0;
}

static int sim8_same(const struct sim8_state *a, const struct sim8_state *b)
{
    for (size_t i = 0u; i < 8u; ++i) {
        if (a->x[i] != b->x[i]) return 0;
        if (a->vx[i] != b->vx[i]) return 0;
    }
    if (a->tick_hash != b->tick_hash) return 0;
    return 1;
}

static int sim8_client(struct sim8_state *client)
{
    struct znetplay_rollback rb;
    struct sim8_state storage[32];
    struct znetplay_rollback_stats stats;
    if (znetplay_rollback_init(&rb, 32u, 8u, 0u, storage, sizeof(storage),
                               sizeof(struct sim8_state)) != ZNETPLAY_OK)
        return -1;
    if (rb.player_count != 8u) return -2;
    for (uint32_t t = 0u; t < 40u; ++t) {
        if (client_tick(&rb, client, t) != 0) return -3;
    }
    if (drain8(&rb, client) != 0) return -4;
    if (znetplay_rollback_get_stats(&rb, &stats) != ZNETPLAY_OK) return -5;
    if (stats.rollback_count < 10u) return -6;
    return 0;
}

static int test_rollback_8_players(void)
{
    int failures = 0;
    TEST("znetplay: 8-player rollback init converges with 0-bit divergence") {
        struct sim8_state server = {
            .x = {-70, -50, -30, -10, 10, 30, 50, 70}, .tick_hash = 1u
        };
        struct sim8_state client = server;
        sim8_run(&server, 40u);
        ASSERT_EQ(sim8_client(&client), 0);
        ASSERT(sim8_same(&client, &server));
        PASS();
    } _test_next:;
    return failures;
}

static int slot_same(const struct znetplay_tick_slot *a,
                     const struct znetplay_tick_slot *b)
{
    if (a->tick != b->tick || a->occupied != b->occupied || a->has_state != b->has_state)
        return 0;
    if (memcmp(a->confirmed_input, b->confirmed_input, sizeof(a->confirmed_input)) != 0)
        return 0;
    if (memcmp(a->input_confirmed, b->input_confirmed, sizeof(a->input_confirmed)) != 0)
        return 0;
    if (memcmp(a->predicted_input, b->predicted_input, sizeof(a->predicted_input)) != 0)
        return 0;
    if (memcmp(a->input_predicted, b->input_predicted, sizeof(a->input_predicted)) != 0)
        return 0;
    return 1;
}

static int stats_same(const struct znetplay_rollback_stats *a,
                      const struct znetplay_rollback_stats *b)
{
    if (a->rollback_count != b->rollback_count) return 0;
    if (a->max_rollback_depth != b->max_rollback_depth) return 0;
    if (a->recovery_count != b->recovery_count) return 0;
    if (a->misprediction_count != b->misprediction_count) return 0;
    if (a->confirmed_tick != b->confirmed_tick) return 0;
    if (a->has_confirmed_tick != b->has_confirmed_tick) return 0;
    return 1;
}

static int rollback_head_same(const struct znetplay_rollback *a,
                              const struct znetplay_rollback *b)
{
    if (a->max_rollback_ticks != b->max_rollback_ticks) return 0;
    if (a->player_count != b->player_count) return 0;
    if (a->local_player != b->local_player) return 0;
    if (a->state_size != b->state_size) return 0;
    if (a->state_storage != b->state_storage) return 0;
    if (a->current_tick != b->current_tick || a->has_current_tick != b->has_current_tick)
        return 0;
    if (a->confirmed_tick != b->confirmed_tick ||
        a->has_confirmed_tick != b->has_confirmed_tick)
        return 0;
    if (a->snapshot_tick != b->snapshot_tick || a->has_snapshot != b->has_snapshot)
        return 0;
    return 1;
}

static int rollback_arrays_same(const struct znetplay_rollback *a,
                                const struct znetplay_rollback *b)
{
    if (memcmp(a->last_confirmed_input, b->last_confirmed_input,
               sizeof(a->last_confirmed_input)) != 0)
        return 0;
    if (memcmp(a->last_confirmed_tick, b->last_confirmed_tick,
               sizeof(a->last_confirmed_tick)) != 0)
        return 0;
    if (memcmp(a->has_last_confirmed, b->has_last_confirmed,
               sizeof(a->has_last_confirmed)) != 0)
        return 0;
    if (memcmp(a->evicted_confirmed_input, b->evicted_confirmed_input,
               sizeof(a->evicted_confirmed_input)) != 0)
        return 0;
    if (memcmp(a->evicted_confirmed_tick, b->evicted_confirmed_tick,
               sizeof(a->evicted_confirmed_tick)) != 0)
        return 0;
    if (memcmp(a->has_evicted_confirmed, b->has_evicted_confirmed,
               sizeof(a->has_evicted_confirmed)) != 0)
        return 0;
    return 1;
}

static int rollback_slots_same(const struct znetplay_rollback *a,
                               const struct znetplay_rollback *b)
{
    for (size_t i = 0u; i < ZNETPLAY_MAX_ROLLBACK_TICKS; ++i) {
        if (!slot_same(&a->slots[i], &b->slots[i])) return 0;
    }
    return 1;
}

static int rollback_same(const struct znetplay_rollback *a,
                         const struct znetplay_rollback *b)
{
    if (!rollback_head_same(a, b)) return 0;
    if (!stats_same(&a->stats, &b->stats)) return 0;
    if (!rollback_arrays_same(a, b)) return 0;
    return rollback_slots_same(a, b);
}

static int rollback_buf_intact(const struct znetplay_rollback *rb,
                               const struct znetplay_rollback *saved_rb,
                               const uint8_t *storage, const uint8_t *saved,
                               size_t bytes)
{
    if (!rollback_same(rb, saved_rb)) return -1;
    if (memcmp(storage, saved, bytes) != 0) return -2;
    return 0;
}

static int test_rollback_player_count_refusal(void)
{
    int failures = 0;
    TEST("znetplay: 0, 9 and 256 players refuse and leave buffers untouched") {
        struct znetplay_rollback rb = {0};
        struct znetplay_rollback saved_rb;
        uint8_t storage[64];
        uint8_t saved[64];
        const uint32_t bad[] = {0u, 9u, 256u};
        rb.max_rollback_ticks = 17u;
        rb.player_count = 3u;
        rb.local_player = 1u;
        rb.state_size = 12u;
        rb.state_storage = saved;
        rb.current_tick = 99u;
        rb.has_current_tick = true;
        rb.confirmed_tick = 42u;
        rb.has_confirmed_tick = true;
        rb.snapshot_tick = 7u;
        rb.has_snapshot = true;
        rb.slots[0].occupied = true;
        rb.slots[0].tick = 55u;
        memset(storage, 0x5C, sizeof(storage));
        saved_rb = rb;
        memcpy(saved, storage, sizeof(storage));
        for (size_t i = 0u; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            ASSERT_EQ(znetplay_rollback_init(&rb, 8u, bad[i], 0u, storage,
                                             sizeof(storage), sizeof(uint32_t)),
                      ZNETPLAY_ERR_ARG);
            ASSERT_EQ(rollback_buf_intact(&rb, &saved_rb, storage, saved,
                                          sizeof(storage)),
                      0);
        }
        PASS();
    } _test_next:;
    return failures;
}

int test_znetplay_rollbacks(void);
int test_znetplay_rollbacks(void)
{
    return test_rollback_convergence() + test_rollback_edges() +
           test_rollback_slot_alias_and_ooo() + test_rollback_8_players() +
           test_rollback_player_count_refusal();
}
