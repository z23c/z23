/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "sky_combat/world_aoi.h"
#include "sky_combat/world_flight.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void test_flight(void)
{
    struct world_aircraft a = {.pos = {0, 100, 0}, .speed = 48, .load = 1};
    struct world_aircraft b = a;
    const struct world_pilot_cmd level = {.throttle_permille = 710};
    world_flight_step(&a, &level);
    world_flight_step(&b, &level);
    assert(a.pos[0] == 0 && a.pos[1] == 100 && a.pos[2] > .79f && a.pos[2] < .81f);
    for (int i = 0; i < 600; ++i) {
        const struct world_pilot_cmd cmd = {
            .roll_mrad = (i % 200 - 100) * 7, .pitch_mrad = (i % 80 - 40) * 12,
            .throttle_permille = (uint16_t)i, .boost = i % 7 == 0, .fire = i % 2 == 0,
        };
        world_flight_step(&a, &cmd);
        world_flight_step(&b, &cmd);
        for (size_t k = 0; k < 3; ++k)
            assert(a.pos[k] == b.pos[k]);
        assert(a.yaw == b.yaw && a.pitch == b.pitch && a.roll == b.roll);
        assert(a.roll_rate == b.roll_rate && a.speed == b.speed && a.load == b.load);
        assert(a.fire_cooldown == b.fire_cooldown);
    }
}

static void test_limits(void)
{
    const struct world_pilot_cmd normal = {0}, boost = {.boost = true};
    struct world_aircraft ac = {.pos = {110, -40, 798}, .pitch = -2, .speed = -50};
    world_flight_step(&ac, &normal);
    assert(ac.speed >= 19 && ac.pitch >= -1.2f && ac.pos[1] == 4.07f);
    ac = (struct world_aircraft){.pos = {850, -10, 0}, .speed = 130, .pitch = 2};
    world_flight_step(&ac, &normal);
    assert(ac.speed <= 82 && ac.pitch <= 1.2f && ac.pos[1] > 8);
    ac.speed = 140;
    world_flight_step(&ac, &boost);
    assert(ac.speed <= 115 && ac.speed > 110);
    ac.speed = -1;
    world_flight_step(&ac, &boost);
    assert(ac.speed >= 18 && ac.speed < 19);

    ac = (struct world_aircraft){.pos = {1699, 100, 0}, .speed = 70,
                                 .yaw = 1.57079632679f, .load = 1};
    for (unsigned i = 0; i < 180; ++i) {
        world_flight_step(&ac, &normal);
        assert(ac.pos[0] >= -1500 && ac.pos[0] <= 1700);
        assert(ac.pos[2] >= -800 && ac.pos[2] <= 2500);
    }
    assert(ac.pos[0] < 1660 && sinf(ac.yaw) < 0);
}

static void test_rings(void)
{
    static const float centers[12][3] = {
        {82, 47, 578}, {0x1.ad22c8p+6f, 0x1.f00004p+3f, 0x1.84b232p+9f},
        {115, 72, 1000}, {117, 135, 1210}, {-85, 118, 1318}, {-351, 133, 1272},
        {-523, 110, 1109}, {-568, 84, 887}, {-495, 70, 681}, {-292, 66, 514},
        {-53, 66, 415}, {91, 65, 465},
    };
    static const float directions[12][2] = {
        {0, 1}, {0, 1}, {0, 1}, {-1, 1}, {-1, 0}, {-1, 0},
        {0, -1}, {0, -1}, {1, -1}, {1, -1}, {1, 0}, {1, 1},
    };
    struct world_aircraft ac = {.pos = {102, 47, 579}};
    uint32_t id = UINT32_MAX, laps = UINT32_MAX;
    assert(!world_flight_check_ring(&ac, (float[]){102, 47, 575}, &id, &laps));
    assert(id == UINT32_MAX && laps == UINT32_MAX);
    ac.pos[0] = 82;
    ac.pos[2] = 577;
    assert(!world_flight_check_ring(&ac, (float[]){82, 47, 579}, NULL, NULL));
    for (size_t i = 0; i < 12; ++i) {
        float from[3] = {centers[i][0] - directions[i][0], centers[i][1],
                         centers[i][2] - directions[i][1]};
        memcpy(ac.pos, centers[i], sizeof ac.pos);
        assert(world_flight_check_ring(&ac, from, &id, &laps));
        assert(id == i && laps == (i == 11) && ac.rings_cleared == i + 1u);
        assert(!world_flight_check_ring(&ac, from, NULL, NULL));
    }
    assert(ac.next_ring == 0 && ac.laps_completed == 1);
}

static void test_gun(void)
{
    struct world_aircraft shooter = {.pos = {0, 100, 0}, .speed = 40, .load = 1};
    const struct world_aircraft targets[] = {
        {.pos = {0, 100, 10}}, {.pos = {0, 100, 30}}, {.pos = {0, 100, 40}},
        {.pos = {0, 100, -20}}, {.pos = {60, 100, 100}}, {.pos = {0, 100, 500}},
        {.pos = {7, 100, 250}}, {.pos = {7, 100, 250}},
    };
    const uint8_t teams[] = {2, 1, 2, 2, 2, 2, 2, 2};
    const bool alive[] = {true, true, false, true, true, true, true, true};
    assert(world_flight_check_gun_hit(&shooter, 1, targets, teams, alive, 6, 0) == -1);
    assert(world_flight_check_gun_hit(&shooter, 1, targets, teams, alive, 8, -1) == 0);
    assert(world_flight_check_gun_hit(&shooter, 1, targets, teams, alive, 8, 0) == 6);
    const struct world_pilot_cmd fire = {.fire = true};
    unsigned shots = 0;
    for (unsigned tick = 0; tick < 60; ++tick) {
        world_flight_step(&shooter, &fire);
        int hit = world_flight_check_gun_hit(&shooter, 1, targets, teams, alive, 8, 0);
        if (shooter.fire_cooldown == WORLD_FLIGHT_FIRE_TICKS) {
            assert(tick % WORLD_FLIGHT_FIRE_TICKS == 0 && hit == 6);
            ++shots;
        } else {
            assert(hit == -1);
        }
    }
    assert(shots == 10);
}

static void test_quantization(void)
{
    struct world_aircraft ac = {.pos = {-1.25f, 4.07f, 2.125f}, .yaw = 1.57079632679f,
                                 .pitch = -.2f, .roll = .25f, .speed = 50};
    struct znetplay_entity_state state;
    world_flight_to_entity_state(&ac, 97, 84, 2, 12, &state);
    assert(state.entity_id == 97 && state.hp == 84 && state.team == 2 && state.flags == 12);
    assert(state.pos_mm[0] == -1250 && state.pos_mm[1] == 4070 && state.pos_mm[2] == 2125);
    assert(state.vel_mms[0] == 49003 && state.vel_mms[1] == -9933 && state.vel_mms[2] == 0);
    float yaw, pitch, roll;
    assert(znetplay_dequantize_angle_u16(state.yaw_u16, &yaw) == ZNETPLAY_OK);
    assert(znetplay_dequantize_angle_u16(state.pitch_u16, &pitch) == ZNETPLAY_OK);
    assert(znetplay_dequantize_angle_u16(state.roll_u16, &roll) == ZNETPLAY_OK);
    assert(fabsf(yaw - ac.yaw) <= .00005f);
    assert(fabsf(remainderf(pitch - ac.pitch, 6.28318530718f)) <= .00005f);
    assert(fabsf(roll - ac.roll) <= .00005f);

    ac = (struct world_aircraft){.pos = {NAN, INFINITY, 1e30f}, .yaw = INFINITY, .speed = NAN};
    world_flight_to_entity_state(&ac, 97, 84, 2, 12, &state);
    assert(state.pos_mm[0] == 0 && state.pos_mm[1] == 0 && state.pos_mm[2] == INT32_MAX);
    assert(state.vel_mms[0] == 0 && state.vel_mms[1] == 0 && state.vel_mms[2] == 0);
    assert(state.yaw_u16 == 0);
}

static bool contains(const struct znetplay_entity_state *rows, size_t count, uint32_t id)
{
    for (size_t i = 0; i < count; ++i)
        if (rows[i].entity_id == id)
            return true;
    return false;
}

static void check_rows(const struct znetplay_entity_state *rows, size_t count, uint32_t id)
{
    assert(count > 0 && count <= WORLD_AOI_MAX_ROWS && contains(rows, count, id));
    for (size_t i = 1; i < count; ++i)
        assert(rows[i - 1u].entity_id < rows[i].entity_id);
}

static void test_hysteresis(void)
{
    struct world_aoi_grid g;
    struct world_aoi_viewer viewer = {0}, fresh = {0};
    struct znetplay_entity_state rows[WORLD_AOI_MAX_ROWS];
    struct znetplay_entity_state e[] = {
        {.entity_id = 9, .pos_mm = {-2048001, 0, 0}},
        {.entity_id = 2, .pos_mm = {-248001, 0, 0}},
        {.entity_id = 3, .pos_mm = {-248000, 0, 0}},
        {.entity_id = 4, .pos_mm = {-2048001, 1300000, 1300000}},
        {.entity_id = 5, .pos_mm = {INT32_MAX, INT32_MIN, INT32_MAX}},
    };
    world_aoi_grid_rebuild(&g, e, 5);
    size_t count = world_aoi_select(&g, &viewer, 9, NULL, NULL, rows);
    assert(count == 2 && rows[0].entity_id == 2 && rows[1].entity_id == 9);
    e[0].pos_mm[0] -= 200000;
    world_aoi_grid_rebuild(&g, e, 5);
    assert(world_aoi_select(&g, &viewer, 9, NULL, NULL, rows) == 2);
    assert(world_aoi_select(&g, &fresh, 9, NULL, NULL, rows) == 1);
    --e[0].pos_mm[0];
    world_aoi_grid_rebuild(&g, e, 5);
    assert(world_aoi_select(&g, &viewer, 9, NULL, NULL, rows) == 1);
}

static void test_priority_and_ties(void)
{
    struct world_aoi_grid g;
    struct world_aoi_viewer viewer = {0};
    struct znetplay_entity_state e[30] = {0}, rows[WORLD_AOI_MAX_ROWS];
    uint16_t priority[30] = {0};
    for (size_t i = 0; i < 30; ++i) {
        e[i].entity_id = (uint32_t)i + 1u;
        e[i].pos_mm[1] = 9900;
    }
    priority[29] = 1;
    e[29].pos_mm[0] = 1700000;
    for (size_t i = 1; i < 10; ++i)
        e[i].pos_mm[0] = 2000000;
    world_aoi_grid_rebuild(&g, e, 30);
    size_t count = world_aoi_select(&g, &viewer, 1, NULL, priority, rows);
    assert(count == 21 && contains(rows, count, 30) && !contains(rows, count, 2));

    /* Nine lower IDs enter the distance tie. Only five may take fair rows. */
    for (size_t i = 1; i < 10; ++i)
        e[i].pos_mm[0] = 0;
    struct znetplay_entity_state swap = e[1];
    e[1] = e[29];
    e[29] = swap;
    priority[1] = 1;
    priority[29] = 0;
    world_aoi_grid_rebuild(&g, e, 30);
    count = world_aoi_select(&g, &viewer, 1, NULL, priority, rows);
    assert(count == 22 && contains(rows, count, 2) && contains(rows, count, 30));
    assert(contains(rows, count, 6) && !contains(rows, count, 7));
    check_rows(rows, count, 1);
}

static void test_history(void)
{
    struct world_viewer_history h = {0};
    struct znetplay_entity_state e = {.entity_id = 7, .hp = 10};
    assert(!world_viewer_history_ack(&h, 2));
    assert(world_viewer_history_record(&h, UINT32_MAX, 100, &e, 1));
    assert(world_viewer_history_ack(&h, UINT32_MAX));
    for (unsigned i = 0; i < 63; ++i)
        assert(world_viewer_history_record(&h, 2u * i, 101 + i, &e, 1));
    const struct world_view_snapshot *base = world_viewer_history_baseline(&h);
    assert(base && base->snapshot_id == UINT32_MAX && base->tick == 100);
    assert(base->count == 1 && base->entities[0].entity_id == 7 && base->entities[0].hp == 10);
    assert(!world_viewer_history_ack(&h, UINT32_MAX) && !world_viewer_history_ack(&h, 123));
    assert(!world_viewer_history_record(&h, 123, 164, &e, 1));
    assert(world_viewer_history_record(&h, 126, 164, &e, 1));
    assert(h.count == 64 && world_viewer_history_baseline(&h) == NULL);
    assert(!world_viewer_history_ack(&h, UINT32_MAX));

    uint8_t packet[WORLD_AOI_PACKET_BYTES];
    struct znetplay_delta_encode_result result;
    e.hp = 8;
    assert(world_viewer_history_encode(&h, &e, 1, 165, packet, ZNETPLAY_HEADER_BYTES, &result) ==
           ZNETPLAY_ERR_MTU);
    assert(world_viewer_history_encode(&h, &e, 1, 165, packet, sizeof packet, &result) ==
           ZNETPLAY_OK);
    struct znetplay_delta_header header;
    struct znetplay_entity_state decoded[WORLD_AOI_MAX_ROWS];
    size_t count;
    assert(znetplay_delta_decode(NULL, 0, packet, result.bytes_written, decoded,
                                 WORLD_AOI_MAX_ROWS, &count, &header) == ZNETPLAY_OK);
    assert(header.pkt_flags == ZNETPLAY_PKT_FULL && count == 1 && decoded[0].hp == 8);
    assert(world_viewer_history_record(&h, 128, 165, &e, 1));
    assert(world_viewer_history_ack(&h, 128) && !world_viewer_history_ack(&h, 126));
    e.hp = 6;
    assert(world_viewer_history_encode(&h, &e, 1, 166, packet, sizeof packet, &result) ==
           ZNETPLAY_OK);
    base = world_viewer_history_baseline(&h);
    assert(base && znetplay_delta_decode(base->entities, base->count, packet,
                                         result.bytes_written, decoded, WORLD_AOI_MAX_ROWS,
                                         &count, &header) == ZNETPLAY_OK);
    assert(header.pkt_flags == 0 && header.baseline_tick == 165 && decoded[0].hp == 6);
}

static void test_ack_serial_gap(void)
{
    struct world_viewer_history h = {0};
    assert(world_viewer_history_record(&h, 0, 1, NULL, 0));
    assert(world_viewer_history_ack(&h, 0));
    assert(world_viewer_history_record(&h, UINT32_C(0x7fffffff), 2, NULL, 0));
    assert(world_viewer_history_record(&h, UINT32_C(0xfffffffe), 3, NULL, 0));
    assert(!world_viewer_history_record(&h, 0, 4, NULL, 0));
    const struct world_view_snapshot *baseline = world_viewer_history_baseline(&h);
    assert(baseline && baseline->tick == 1);
    assert(world_viewer_history_ack(&h, UINT32_C(0xfffffffe)));
    assert(!world_viewer_history_ack(&h, UINT32_C(0x7fffffff)));
}

static void test_maximum_churn(void)
{
    struct world_viewer_history h = {0};
    struct znetplay_entity_state rows[WORLD_AOI_MAX_ROWS];
    struct znetplay_delta_encode_result result;
    uint8_t packet[WORLD_AOI_PACKET_BYTES];
    for (size_t i = 0; i < WORLD_AOI_MAX_ROWS; ++i) {
        rows[i] = (struct znetplay_entity_state){
            .entity_id = (uint32_t)i, .flags = 1, .hp = 100, .team = 1,
            .pos_mm = {1, 2, 3}, .vel_mms = {4, 5, 6}, .yaw_u16 = 7,
        };
    }
    assert(world_viewer_history_record(&h, 1, 1, rows, WORLD_AOI_MAX_ROWS));
    assert(world_viewer_history_ack(&h, 1));
    for (size_t i = 0; i < WORLD_AOI_MAX_ROWS; ++i)
        rows[i].entity_id += WORLD_AOI_MAX_ROWS;
    assert(world_viewer_history_encode(&h, rows, WORLD_AOI_MAX_ROWS, 2, packet, 128, &result) ==
           ZNETPLAY_ERR_MTU);
    assert(world_viewer_history_encode(&h, rows, WORLD_AOI_MAX_ROWS, 2, packet, sizeof packet,
                                       &result) == ZNETPLAY_OK);
    assert(!result.more && result.update_count == WORLD_AOI_MAX_ROWS &&
           result.despawn_count == WORLD_AOI_MAX_ROWS);
    assert(result.bytes_written == ZNETPLAY_HEADER_BYTES +
           WORLD_AOI_MAX_ROWS * (ZNETPLAY_MAX_RECORD_BYTES + 4u));
}

enum { BENCH_TICKS = 96, PLAYERS = WORLD_AOI_MAX_PLAYERS };

static struct world_aoi_viewer viewers[PLAYERS];
static struct world_viewer_history histories[PLAYERS];
static struct znetplay_entity_state views[PLAYERS][WORLD_AOI_MAX_ROWS];
static size_t view_counts[PLAYERS];
static bool visited[PLAYERS][PLAYERS];

static void populate(struct znetplay_entity_state entities[PLAYERS], bool pileup, unsigned tick)
{
    for (unsigned i = 0; i < PLAYERS; ++i) {
        struct world_aircraft ac = {
            .pos = {-1470.f + 205.f * (i % 16), 100.f + 2100.f * (i % 3),
                    -770.f + 215.f * (i / 16)},
            .speed = 56.f + .01f * tick, .yaw = .7f + .0007f * tick, .pitch = .05f, .roll = .1f,
        };
        if (pileup) {
            ac.pos[0] = 64.f + .01f * (i % 16);
            ac.pos[1] = 65.f + .01f * (i / 16);
            ac.pos[2] = 66.f;
        }
        ac.pos[2] += (float)tick;
        world_flight_to_entity_state(&ac, i + 1u, 100, 1, 1, &entities[PLAYERS - 1u - i]);
    }
}

static double elapsed_us(struct timespec start, struct timespec end)
{
    return 1e6 * (double)(end.tv_sec - start.tv_sec) + .001 * (end.tv_nsec - start.tv_nsec);
}

static size_t encode_tick(const struct world_aoi_grid *g, unsigned tick, bool pileup)
{
    size_t max_bytes = 0;
    for (unsigned i = 0; i < PLAYERS; ++i) {
        uint8_t packet[WORLD_AOI_PACKET_BYTES];
        struct znetplay_delta_encode_result result;
        size_t count = world_aoi_select(g, &viewers[i], i + 1u, NULL, NULL, views[i]);
        view_counts[i] = count;
        check_rows(views[i], count, i + 1u);
        if (pileup)
            assert(count == WORLD_AOI_MAX_ROWS);
        assert(world_viewer_history_encode(&histories[i], views[i], count,
                                           tick, packet, sizeof packet, &result) == ZNETPLAY_OK);
        assert(!result.more && result.bytes_written <= WORLD_AOI_PACKET_BYTES);
        if (result.bytes_written > max_bytes)
            max_bytes = result.bytes_written;
    }
    return max_bytes;
}

static void track_views(unsigned tick)
{
    for (unsigned i = 0; i < PLAYERS; ++i) {
        for (size_t row = 0; row < view_counts[i]; ++row)
            visited[i][views[i][row].entity_id - 1u] = true;
        assert(world_viewer_history_record(&histories[i], tick, tick, views[i], view_counts[i]));
        assert(world_viewer_history_ack(&histories[i], tick));
    }
}

static void check_fairness(void)
{
    for (unsigned i = 0; i < PLAYERS; ++i)
        for (unsigned j = 0; j < PLAYERS; ++j)
            assert(visited[i][j]);
    memset(visited, 0, sizeof visited);
}

static void benchmark(bool pileup)
{
    struct world_aoi_grid grid;
    struct znetplay_entity_state entities[PLAYERS];
    double total_us = 0, max_us = 0;
    size_t max_bytes = 0;
    memset(viewers, 0, sizeof viewers);
    memset(histories, 0, sizeof histories);
    for (unsigned tick = 1; tick <= BENCH_TICKS; ++tick) {
        populate(entities, pileup, tick);
        struct timespec start, end;
        assert(timespec_get(&start, TIME_UTC) == TIME_UTC);
        world_aoi_grid_rebuild(&grid, entities, PLAYERS);
        size_t bytes = encode_tick(&grid, tick, pileup);
        assert(timespec_get(&end, TIME_UTC) == TIME_UTC);
        double us = elapsed_us(start, end);
        total_us += us;
        if (us > max_us)
            max_us = us;
        if (bytes > max_bytes)
            max_bytes = bytes;
        track_views(tick);
        if (pileup && tick % 48 == 0)
            check_fairness();
    }
    printf("%s, %u viewers x %u entities, %u ticks: %.3f us/tick mean, %.3f us/tick max, "
           "%zu bytes max wire packet\n", pileup ? "pileup" : "distributed",
           (unsigned)PLAYERS, (unsigned)PLAYERS, (unsigned)BENCH_TICKS,
           total_us / BENCH_TICKS, max_us, max_bytes);
}

int main(void)
{
    test_flight();
    test_limits();
    test_rings();
    test_gun();
    test_quantization();
    test_hysteresis();
    test_priority_and_ties();
    test_history();
    test_ack_serial_gap();
    test_maximum_churn();
    benchmark(false);
    benchmark(true);
    puts("world flight and AOI tests passed");
    return 0;
}
