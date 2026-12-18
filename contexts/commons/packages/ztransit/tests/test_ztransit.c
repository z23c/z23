/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "scenario.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void test_holding(ztr_state *state)
{
    const ztr_vehicle *second = &state->vehicles[1];
    assert(ztr_step(state, 70));
    assert(second->boarded == 10 && second->onboard == 10);
    assert(state->waiting[0][0][2] == 0);
    assert(ztr_step(state, 15));
    assert(second->phase == ZTR_HOLDING && second->event_s == 325);
    assert(ztr_step(state, 60));
    assert(second->phase == ZTR_EN_ROUTE && second->visit == 0);
    assert(ztr_step(state, 140));
    assert(second->phase == ZTR_HOLDING && second->visit == 2);
    assert(second->alighted == 10 && second->event_s == 505);
    assert(ztr_step(state, 1335));
    assert(state->now_s == 1800);
}

static void test_fleet(void)
{
    ztr_state state;
    assert(ztr_init(&state, &city));
    assert(ztr_enqueue(&state, 10, 1, 3, 30));
    assert(ztr_step(&state, 0));
    const ztr_vehicle *first = &state.vehicles[0];
    assert(first->phase == ZTR_BOARDING && first->event_s == 25);
    assert(first->boarded == 20 && first->onboard == 20);
    assert(state.waiting[0][0][2] == 10);
    assert(ztr_step(&state, 55));

    double before, after, fraction;
    assert(ztr_next_arrival(&state, 10, 2, &before) && before == 85);
    assert(ztr_progress(&state, 11, &fraction) && fraction == 0.5);
    assert(ztr_set_delay(&state, 11, 1, 2, 2));
    assert(ztr_progress(&state, 11, &fraction) && fraction == 0.5);
    assert(ztr_next_arrival(&state, 10, 2, &after) && after == 115);
    assert(ztr_next_arrival(&state, 10, 3, &after) && after == 180);
    assert(ztr_step(&state, 60));
    assert(first->phase == ZTR_BOARDING && first->visit == 1);
    assert(ztr_step(&state, 65));
    assert(first->alighted == 20 && first->onboard == 0 && first->event_s == 205);
    assert(state.waiting[0][0][2] == 10);

    test_holding(&state);
}

static void test_planner(void)
{
    ztr_state state;
    ztr_trip trip;
    assert(ztr_init(&state, &city));
    assert(ztr_plan_trip(&state, 2, 9, 10, 20, &trip));
    assert(trip.leg_count == 2 && trip.legs[0].line_id == 10 && trip.legs[1].line_id == 20);
    assert(trip.legs[0].to_stop == 3 && trip.legs[1].from_stop == 3);
    assert(trip.wait_s == 55 && trip.walk_s == 20 && trip.transfer_wait_s == 200);
    assert(trip.legs[0].arrive_s == 125 && trip.legs[1].board_s == 345);
    assert(trip.total_time_s == 420);
    assert(trip.total_time_s == trip.wait_s + trip.walk_s + trip.transfer_wait_s
           + (trip.legs[0].arrive_s - trip.legs[0].board_s)
           + (trip.legs[1].arrive_s - trip.legs[1].board_s));
    assert(ztr_plan_trip(&state, 2, 9, 10, 221, &trip));
    assert(trip.legs[1].board_s == 645 && trip.total_time_s == 720);
    assert(ztr_plan_trip(&state, 2, 6, 10, 20, &trip));
    assert(trip.leg_count == 1 && trip.total_time_s == 310);
    assert(ztr_plan_trip(&state, 2, 2, 10, 20, &trip));
    assert(trip.leg_count == 0 && trip.total_time_s == 0);
}

static void test_shuttle_direction(void)
{
    ztr_state state;
    assert(ztr_init(&state, &city));
    assert(ztr_enqueue(&state, 20, 3, 7, 1));
    assert(ztr_step(&state, 50));
    const ztr_vehicle *bus = &state.vehicles[2];
    assert(bus->visit == 1 && bus->onboard == 0);
    assert(state.waiting[1][1][0] == 1);

    ztr_trip trip;
    assert(ztr_plan_trip(&state, 3, 7, 0, 0, &trip));
    assert(trip.leg_count == 1 && trip.legs[0].line_id == 20);
    assert(trip.legs[0].board_s == 225 && trip.legs[0].arrive_s == 265);
    assert(ztr_plan_trip(&state, 3, 9, 50, 0, &trip));
    assert(trip.leg_count == 1 && trip.legs[0].board_s == 345);

    assert(ztr_step(&state, 175));
    assert(bus->visit == 5 && bus->boarded == 1 && bus->onboard == 1);
    assert(state.waiting[1][1][0] == 0);
    assert(ztr_step(&state, 46));
    assert(bus->visit == 0 && bus->alighted == 1 && bus->onboard == 0);
}

static void test_alight_then_reboard(void)
{
    ztr_state state;
    assert(ztr_init(&state, &city));
    assert(ztr_enqueue(&state, 10, 1, 2, 20));
    assert(ztr_enqueue(&state, 10, 2, 3, 21));
    assert(ztr_step(&state, 84));
    const ztr_vehicle *bus = &state.vehicles[0];
    assert(bus->onboard == 20 && state.waiting[0][1][2] == 21);
    assert(ztr_step(&state, 1));
    assert(bus->phase == ZTR_BOARDING && bus->visit == 1);
    assert(bus->alighted == 20 && bus->boarded == 20);
    assert(bus->onboard == 20 && state.waiting[0][1][2] == 1);
    assert(bus->event_s == 130);
}

static void test_timetable(void)
{
    ztr_state state;
    ztr_trip trip;
    assert(ztr_init(&state, &city));
    assert(ztr_plan_trip(&state, 7, 3, 899, 0, &trip));
    assert(trip.legs[0].board_s == 900 && trip.legs[0].arrive_s == 940);
    assert(ztr_plan_trip(&state, 7, 3, 901, 0, &trip));
    assert(trip.legs[0].board_s == 1050);
    assert(ztr_plan_trip(&state, 7, 3, 1051, 0, &trip));
    assert(trip.legs[0].board_s == 1200);
    assert(ztr_plan_trip(&state, 9, 3, 0, 0, &trip));
    assert(trip.legs[0].board_s == 135 && trip.legs[0].arrive_s == 220);
    assert(ztr_plan_trip(&state, 6, 2, 0, 0, &trip));
    assert(trip.legs[0].board_s == 325 && trip.legs[0].arrive_s == 660);
    assert(!ztr_plan_trip(&state, 6, 2, 1600, 0, &trip));
    assert(!ztr_plan_trip(&state, 7, 3, 1800, 0, &trip));
    assert(ztr_step(&state, 2600));
    assert(state.vehicles[0].phase == ZTR_OFF && state.vehicles[1].phase == ZTR_OFF
           && state.vehicles[2].phase == ZTR_OFF);
    double eta = -1;
    assert(!ztr_next_arrival(&state, 10, 1, &eta) && eta == -1);
}

static void test_competing_journeys(void)
{
    ztr_config config = city;
    config.line_count = 3;
    config.lines[2] = (ztr_line){
        .id = 30, .capacity = 20, .call_count = 2, .calls = {{2, 600, true}, {9, 0, true}},
        .open_s = 20, .close_s = 1800, .headway_s = 300, .peak_headway_s = 300
    };
    ztr_state state;
    ztr_trip trip;
    assert(ztr_init(&state, &config));
    assert(ztr_plan_trip(&state, 2, 9, 10, 20, &trip) && trip.leg_count == 2);
    config.lines[2].calls[0].travel_s = 90;
    assert(ztr_init(&state, &config));
    assert(ztr_plan_trip(&state, 2, 9, 10, 20, &trip));
    assert(trip.leg_count == 1 && trip.legs[0].line_id == 30 && trip.total_time_s == 100);
}

static void test_event_order(void)
{
    ztr_state one, many;
    assert(ztr_init(&one, &city));
    assert(ztr_enqueue(&one, 10, 1, 3, 30));
    memcpy(&many, &one, sizeof many);
    assert(ztr_step(&one, 1800));
    for (unsigned i = 0; i < 1800; ++i)
        assert(ztr_step(&many, 1));
    assert(memcmp(&one, &many, sizeof one) == 0);

    ztr_config same_time = city;
    same_time.fleet[1].early_s = 300;
    assert(ztr_init(&one, &same_time));
    assert(ztr_enqueue(&one, 10, 1, 3, 30) && ztr_step(&one, 0));
    assert(one.vehicles[0].onboard == 20 && one.vehicles[1].onboard == 10);
}

static void test_final_run(void)
{
    ztr_config config = city;
    config.lines[0].close_s = 301;
    ztr_state state;
    assert(ztr_init(&state, &config));
    assert(ztr_enqueue(&state, 10, 6, 2, 4));
    assert(ztr_enqueue(&state, 10, 6, 1, 3));
    assert(ztr_step(&state, 393));
    const ztr_vehicle *bus = &state.vehicles[0];
    assert(bus->onboard == 0 && bus->alighted == 3 && bus->phase == ZTR_BOARDING);
    assert(bus->event_s == 401 && state.waiting[0][5][1] == 4);
    assert(ztr_step(&state, 8) && bus->phase == ZTR_OFF);
}

static void test_init_errors(void)
{
    struct { size_t field; double value; } cases[] = {
        {offsetof(ztr_line, headway_s), 0}, {offsetof(ztr_line, peak_headway_s), INFINITY},
        {offsetof(ztr_line, headway_s), NAN}, {offsetof(ztr_line, open_s), NAN},
        {offsetof(ztr_line, close_s), INFINITY}, {offsetof(ztr_line, per_pax_s), -1},
        {offsetof(ztr_line, calls) + offsetof(ztr_call, travel_s), 0},
        {offsetof(ztr_line, calls) + offsetof(ztr_call, travel_s), NAN}
    };
    ztr_state state;
    assert(ztr_init(&state, &city));
    unsigned char original[sizeof state];
    memcpy(original, &state, sizeof state);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
        ztr_config bad = city;
        memcpy((unsigned char *)&bad.lines[0] + cases[i].field,
               &cases[i].value, sizeof cases[i].value);
        assert(!ztr_init(&state, &bad));
        assert(memcmp(&state, original, sizeof state) == 0);
    }
    ztr_config bad = city;
    bad.lines[0].calls[1].stop_id = 999;
    assert(!ztr_init(&state, &bad));
    bad = city;
    bad.lines[0].capacity = 0;
    assert(!ztr_init(&state, &bad));
    bad = city;
    bad.lines[0].call_count = 1;
    assert(!ztr_init(&state, &bad));
    bad = city;
    bad.fleet[0].line_id = 999;
    assert(!ztr_init(&state, &bad));
    assert(!ztr_init(NULL, &city) && !ztr_init(&state, NULL));
    assert(!ztr_init(&state, &state.config));
    assert(memcmp(&state, original, sizeof state) == 0);
}

static void test_call_errors(void)
{
    ztr_state state;
    assert(ztr_init(&state, &city));
    assert(ztr_enqueue(&state, 10, 1, 3, UINT32_MAX));
    unsigned char original[sizeof state];
    memcpy(original, &state, sizeof state);
    const double bad_times[] = {NAN, INFINITY, -INFINITY, -1};
    for (size_t i = 0; i < sizeof bad_times / sizeof *bad_times; ++i) {
        assert(!ztr_step(&state, bad_times[i]));
        assert(!ztr_set_delay(&state, 11, 1, 2, bad_times[i]));
        assert(memcmp(&state, original, sizeof state) == 0);
    }
    double eta = -1;
    ztr_trip trip;
    memset(&trip, 0x5a, sizeof trip);
    unsigned char original_trip[sizeof trip];
    memcpy(original_trip, &trip, sizeof trip);
    assert(!ztr_step(NULL, 1));
    assert(!ztr_enqueue(&state, 10, 1, 3, 1));
    assert(!ztr_enqueue(&state, 10, 1, 999, 1));
    assert(!ztr_enqueue(&state, 999, 1, 3, 1));
    assert(!ztr_set_delay(&state, 999, 1, 2, 2));
    assert(!ztr_set_delay(&state, 11, 1, 3, 2));
    assert(!ztr_set_delay(&state, 11, 1, 2, 0.5));
    assert(!ztr_next_arrival(&state, 10, 999, &eta) && eta == -1);
    assert(!ztr_next_arrival(&state, 10, 2, &state.now_s));
    assert(!ztr_next_arrival(&state, 10, 2, NULL));
    assert(!ztr_progress(&state, 999, &eta) && eta == -1);
    assert(!ztr_plan_trip(&state, 2, 999, 10, 20, &trip));
    assert(!ztr_plan_trip(&state, 2, 9, NAN, 20, &trip));
    assert(!ztr_plan_trip(&state, 2, 9, 10, INFINITY, &trip));
    assert(!ztr_plan_trip(&state, 2, 9, 10, 20, NULL));
    assert(memcmp(&trip, original_trip, sizeof trip) == 0);
    assert(memcmp(&state, original, sizeof state) == 0);
}

int main(void)
{
    test_fleet();
    test_planner();
    test_shuttle_direction();
    test_alight_then_reboard();
    test_timetable();
    test_competing_journeys();
    test_event_order();
    test_final_run();
    test_init_errors();
    test_call_errors();
    ztr_trip trip;
    uint64_t digest;
    assert(ztr_city_demo(&digest, &trip));
    assert(digest == UINT64_C(0xc749ba1a0168b1c9));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
