/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROADNET_SCENARIO_H
#define ZROADNET_SCENARIO_H

#include "zroadnet/zroadnet.h"

#include <stdio.h>

enum { NORTH_WEST = 0, NORTH_EAST = 2, CENTER = 4, SOUTH_WEST = 6, SOUTH_EAST = 8 };
static struct zroadnet_network net;
static struct zroadnet_route_work work;

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "zroadnet scenario line %d: %s\n", __LINE__, #condition); \
        return false; \
    } \
} while (0)
#define OK(call) CHECK((call) == ZCONTRACT_OK)

static void digest_u32(struct zcontract_digest *digest, uint32_t value)
{
    uint8_t bytes[4];
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static bool scenario_city(struct zcontract_digest *digest)
{
    static struct zcity_road_node nodes[9];
    static struct zcity_road_edge edges[12];
    static struct zcity_block blocks[4];
    static struct zcity_building buildings[ZCITY_MAX_BUILDINGS];
    static struct zcity_room rooms[ZCITY_MAX_ROOMS];
    static struct zcity_lane lanes[24];
    static struct zcity_lot lots[ZCITY_MAX_BUILDINGS];
    struct zcity_layout city = {
        .plan = { .nodes = nodes, .node_cap = 9, .edges = edges, .edge_cap = 12,
                  .blocks = blocks, .block_cap = 4,
                  .buildings = buildings, .building_cap = ZCITY_MAX_BUILDINGS,
                  .rooms = rooms, .room_cap = ZCITY_MAX_ROOMS },
        .lanes = lanes, .lane_cap = 24, .lots = lots, .lot_cap = ZCITY_MAX_BUILDINGS,
    };
    const struct zcity_layout_cfg cfg = {
        .grid = {197, 2, 2, 80, 12, 1, 1},
        .arterial_width_mm = 16000, .sidewalk_mm = 2000, .min_lot_w = 12000,
        .max_lot_w = 22000, .setback_mm = 1500,
    };
    CHECK(zcity_layout_generate(&cfg, &city));
    CHECK(city.plan.node_count == 9 && city.plan.edge_count == 12);
    OK(zroadnet_init(&net, &city.plan));
    CHECK(net.lane_count == 48);
    digest_u32(digest, net.node_count);
    digest_u32(digest, net.road_count);
    digest_u32(digest, net.lane_count);
    return true;
}

static bool digest_route(struct zcontract_digest *digest, const struct zroadnet_route *route,
                         uint32_t from, uint32_t to)
{
    digest_u32(digest, (uint32_t)route->count);
    for (size_t i = 0; i < route->count; ++i) {
        CHECK(route->lanes[i] < net.lane_count);
        const struct zroadnet_lane *lane = &net.lanes[route->lanes[i]];
        CHECK(lane->from == from);
        from = lane->to;
        digest_u32(digest, route->lanes[i]);
    }
    CHECK(from == to);
    digest_u32(digest, (uint32_t)(route->travel_s * 1000 + 0.5));
    return true;
}

static bool scenario_lane_costs(uint32_t first, uint32_t next)
{
    uint32_t direct_ids[8];
    uint32_t from = net.lanes[first].from, to = net.lanes[first].to;
    double speed = net.lanes[first].speed_m_s;
    struct zroadnet_route direct = {.lanes = direct_ids, .capacity = 8};

    OK(zroadnet_set_bus_only(&net, first, true));
    OK(zroadnet_find_route(&net, from, to, ZROADNET_GENERAL, &work, &direct));
    CHECK(direct.count == 1 && direct.lanes[0] != first);
    OK(zroadnet_find_route(&net, from, to, ZROADNET_BUS_LANE_ACCESS, &work, &direct));
    CHECK(direct.count == 1 && direct.lanes[0] == first);
    OK(zroadnet_set_bus_only(&net, first, false));
    OK(zroadnet_set_lane_blocked(&net, first, true));
    OK(zroadnet_find_route(&net, from, to, ZROADNET_GENERAL, &work, &direct));
    CHECK(direct.count == 1 && direct.lanes[0] != first);
    OK(zroadnet_set_lane_blocked(&net, first, false));
    OK(zroadnet_set_lane_cost(&net, first, speed, 60));
    OK(zroadnet_find_route(&net, from, to, ZROADNET_GENERAL, &work, &direct));
    CHECK(direct.count == 1 && direct.lanes[0] != first);
    OK(zroadnet_set_lane_cost(&net, first, speed, 0));
    OK(zroadnet_set_turn(&net, first, next, false));
    CHECK(!zroadnet_turn_allowed(&net, first, next, ZROADNET_GENERAL));
    OK(zroadnet_find_route(&net, from, net.lanes[next].to, ZROADNET_GENERAL, &work, &direct));
    CHECK(direct.count == 2);
    CHECK(direct.lanes[0] != first || direct.lanes[1] != next);
    OK(zroadnet_set_turn(&net, first, next, true));
    return true;
}

static bool scenario_route_errors(uint32_t road, uint32_t other_road)
{
    uint32_t canary = UINT32_MAX;
    struct zroadnet_route route = {.lanes = &canary, .capacity = 1, .travel_s = 7};
    CHECK(zroadnet_find_route(&net, net.node_count, NORTH_EAST, ZROADNET_GENERAL,
                              &work, &route) == ZCONTRACT_OUT_OF_RANGE);
    CHECK(zroadnet_find_route(&net, SOUTH_WEST, NORTH_EAST, ZROADNET_GENERAL,
                              &work, &route) == ZCONTRACT_CAPACITY);
    OK(zroadnet_set_road_blocked(&net, road, true));
    OK(zroadnet_set_road_blocked(&net, other_road, true));
    CHECK(zroadnet_find_route(&net, SOUTH_WEST, NORTH_EAST, ZROADNET_GENERAL,
                              &work, &route) == ZCONTRACT_NOT_FOUND);
    CHECK(route.count == 0 && route.travel_s == 7 && canary == UINT32_MAX);
    OK(zroadnet_set_road_blocked(&net, road, false));
    OK(zroadnet_set_road_blocked(&net, other_road, false));
    OK(zroadnet_find_route(&net, SOUTH_WEST, SOUTH_WEST, ZROADNET_GENERAL, &work, &route));
    CHECK(route.count == 0 && route.travel_s == 0);
    return true;
}

static bool scenario_routes(struct zcontract_digest *digest)
{
    uint32_t primary_ids[8], detour_ids[8], repeat_ids[8];
    struct zroadnet_route primary = {.lanes = primary_ids, .capacity = 8};
    struct zroadnet_route detour = {.lanes = detour_ids, .capacity = 8};
    struct zroadnet_route repeat = {.lanes = repeat_ids, .capacity = 8};
    OK(zroadnet_find_route(&net, SOUTH_WEST, NORTH_EAST, ZROADNET_GENERAL, &work, &primary));
    CHECK(primary.count == 4 && digest_route(digest, &primary, SOUTH_WEST, NORTH_EAST));
    uint32_t road = net.lanes[primary_ids[0]].road;
    CHECK(net.lanes[primary_ids[0]].speed_m_s == 15);
    CHECK(net.roads[road].end_lane - net.roads[road].first_lane == 4);
    CHECK(scenario_lane_costs(primary_ids[0], primary_ids[1]));

    OK(zroadnet_set_road_blocked(&net, road, true));
    OK(zroadnet_find_route(&net, SOUTH_WEST, NORTH_EAST, ZROADNET_GENERAL, &work, &detour));
    OK(zroadnet_find_route(&net, SOUTH_WEST, NORTH_EAST, ZROADNET_GENERAL, &work, &repeat));
    CHECK(detour.count == repeat.count && detour.travel_s == repeat.travel_s);
    CHECK(detour.count > 0 && detour.count <= detour.capacity);
    for (size_t i = 0; i < detour.count; ++i) {
        CHECK(net.lanes[detour_ids[i]].road != road);
        CHECK(detour_ids[i] == repeat_ids[i]);
    }
    CHECK(digest_route(digest, &detour, SOUTH_WEST, NORTH_EAST));
    CHECK(scenario_route_errors(road, net.lanes[detour_ids[0]].road));
    return true;
}

static uint32_t lane_from_to(uint32_t from, uint32_t to)
{
    for (uint32_t i = 0; i < net.lane_count; ++i)
        if (net.lanes[i].from == from && net.lanes[i].to == to)
            return i;
    return UINT32_MAX;
}

static bool scenario_clearance(struct zroadnet_signal *signal, uint32_t in, uint32_t out)
{
    zcontract_handle first = zcontract_handle_pack(1, 1, 1);
    zcontract_handle stale = zcontract_handle_pack(1, 2, 1);
    OK(zroadnet_signal_enter(&net, signal, CENTER, in, out, ZROADNET_GENERAL, first));
    CHECK(zroadnet_signal_enter(&net, signal, CENTER, in, out, ZROADNET_GENERAL, stale) ==
          ZCONTRACT_DENIED);
    CHECK(zroadnet_signal_leave(signal, stale) == ZCONTRACT_STALE_HANDLE);
    for (unsigned step = 0; step < 16; ++step)
        OK(zroadnet_signal_step(signal, ZTRF_MAX_DT));
    enum zroadnet_phase phase;
    OK(zroadnet_signal_phase(signal, &phase));
    CHECK(phase == ZROADNET_ALL_RED);
    OK(zroadnet_signal_leave(signal, first));
    OK(zroadnet_signal_step(signal, ZTRF_MAX_DT));
    OK(zroadnet_signal_phase(signal, &phase));
    CHECK(phase == ZROADNET_ALL_RED);
    for (unsigned step = 0; step < 3; ++step)
        OK(zroadnet_signal_step(signal, ZTRF_MAX_DT));
    OK(zroadnet_signal_phase(signal, &phase));
    CHECK(phase == ZROADNET_EW_GREEN);
    return true;
}

static bool scenario_signal_cycle(struct zcontract_digest *digest, struct zroadnet_signal *signal,
                                  uint32_t ns_in, uint32_t ns_out, uint32_t ew_in, uint32_t ew_out)
{
    const struct zroadnet_signal_cfg cfg = {.vehicle = {2, 1, 1}, .walk_s = 2};
    zcontract_handle vehicle = zcontract_handle_pack(1, 1, 1);
    enum zroadnet_phase prev = ZROADNET_NS_GREEN;
    static const enum zroadnet_phase sequence[] = {
        ZROADNET_NS_YELLOW, ZROADNET_ALL_RED, ZROADNET_EW_GREEN, ZROADNET_EW_YELLOW,
        ZROADNET_ALL_RED, ZROADNET_PED_WALK, ZROADNET_ALL_RED, ZROADNET_NS_GREEN,
    };
    unsigned transitions = 0, walk_ticks = 0;
    OK(zroadnet_signal_init(signal, &cfg, &net, CENTER));
    for (unsigned step = 0; step < 88; ++step) {
        enum zroadnet_phase phase;
        enum ztrf_light ns, ew;
        OK(zroadnet_signal_step(signal, ZTRF_MAX_DT));
        OK(zroadnet_signal_phase(signal, &phase));
        OK(zroadnet_signal_light(signal, ZTRF_NS, &ns));
        OK(zroadnet_signal_light(signal, ZTRF_EW, &ew));
        CHECK(ns != ZTRF_GREEN || ew != ZTRF_GREEN);
        if (phase == ZROADNET_PED_WALK) {
            CHECK(ns == ZTRF_RED && ew == ZTRF_RED);
            CHECK(zroadnet_signal_enter(&net, signal, CENTER, ns_in, ns_out,
                                        ZROADNET_GENERAL, vehicle) == ZCONTRACT_DENIED);
            CHECK(zroadnet_signal_enter(&net, signal, CENTER, ew_in, ew_out,
                                        ZROADNET_GENERAL, vehicle) == ZCONTRACT_DENIED);
            ++walk_ticks;
        }
        if (phase != prev) {
            CHECK(phase == sequence[transitions % 8]);
            ++transitions;
            digest_u32(digest, phase);
            digest_u32(digest, step + 1);
            prev = phase;
        }
    }
    CHECK(transitions == 16 && walk_ticks == 16);
    return true;
}

static bool scenario_signals(struct zcontract_digest *digest)
{
    const struct zroadnet_signal_cfg cfg = {.vehicle = {2, 1, 1}, .walk_s = 2};
    struct zroadnet_signal signal;
    uint32_t ns_in = lane_from_to(1, CENTER), ns_out = lane_from_to(CENTER, 7);
    uint32_t ew_in = lane_from_to(3, CENTER), ew_out = lane_from_to(CENTER, 5);
    enum zroadnet_turn kind;
    OK(zroadnet_turn_kind(&net, ns_in, ns_out, &kind));
    CHECK(kind == ZROADNET_STRAIGHT);
    OK(zroadnet_turn_kind(&net, ns_in, ew_out, &kind));
    CHECK(kind == ZROADNET_LEFT);
    OK(zroadnet_turn_kind(&net, ns_in, lane_from_to(CENTER, 3), &kind));
    CHECK(kind == ZROADNET_RIGHT);
    CHECK(!zroadnet_turn_allowed(&net, ns_in, lane_from_to(CENTER, 1), ZROADNET_GENERAL));
    OK(zroadnet_signal_init(&signal, &cfg, &net, CENTER));
    CHECK(zroadnet_turn_allowed(&net, ns_in, ns_out, ZROADNET_GENERAL));
    CHECK(zroadnet_turn_allowed(&net, ew_in, ew_out, ZROADNET_GENERAL));
    CHECK(scenario_clearance(&signal, ns_in, ns_out));
    return scenario_signal_cycle(digest, &signal, ns_in, ns_out, ew_in, ew_out);
}

static bool scenario_parking(struct zcontract_digest *digest)
{
    struct zroadnet_parking parking;
    zcontract_handle first = zcontract_handle_pack(1, 1, 1);
    zcontract_handle second = zcontract_handle_pack(2, 1, 1);
    uint32_t curb_lane = lane_from_to(SOUTH_WEST, 7);
    CHECK(curb_lane != UINT32_MAX);
    uint32_t road = net.lanes[curb_lane].road;
    uint32_t stall;
    OK(zroadnet_parking_init(&parking, &net));
    for (uint32_t i = 0; i < 8; ++i) {
        enum zroadnet_stall_kind kind = i % 2 ? ZROADNET_LOT : ZROADNET_CURBSIDE;
        OK(zroadnet_stall_add(&parking, road, 1000 * (i + 1), kind, &stall));
        CHECK(stall == i && parking.stalls[i].kind == kind);
    }
    OK(zroadnet_stall_nearest(&parking, SOUTH_WEST, &stall));
    CHECK(stall == 0);
    OK(zroadnet_stall_reserve(&parking, stall, first));
    CHECK(parking.stalls[stall].state == ZROADNET_RESERVED);
    OK(zroadnet_stall_park(&parking, stall, first));
    CHECK(parking.stalls[stall].state == ZROADNET_PARKED);
    CHECK(zroadnet_stall_reserve(&parking, stall, second) == ZCONTRACT_DENIED);
    OK(zroadnet_stall_nearest(&parking, SOUTH_WEST, &stall));
    CHECK(stall == 1);
    digest_u32(digest, stall);
    OK(zroadnet_stall_reserve(&parking, stall, second));
    OK(zroadnet_stall_park(&parking, stall, second));
    OK(zroadnet_stall_release(&parking, 0, first));
    OK(zroadnet_stall_release(&parking, stall, second));
    CHECK(parking.stalls[stall].state == ZROADNET_VACANT);
    OK(zroadnet_stall_nearest(&parking, SOUTH_WEST, &stall));
    CHECK(stall == 0);
    digest_u32(digest, parking.count);
    digest_u32(digest, stall);
    return true;
}

static bool scenario_transit(struct zcontract_digest *digest)
{
    struct zroadnet_transit transit;
    const struct zroadnet_line_cfg cfg = {
        .stop_count = 4, .capacity = 12, .kind = ZROADNET_BUS,
        .stops = {SOUTH_WEST, SOUTH_EAST, NORTH_EAST, NORTH_WEST},
        .travel_s = {10, 10, 10, 10}, .dwell_s = {2, 2, 2, 2},
        .departure_s = {3, 15, 27, 39}, .period_s = 50,
    };
    uint32_t index;
    OK(zroadnet_transit_init(&transit, net.node_count));
    OK(zroadnet_transit_add(&transit, &cfg, &index));
    const struct zroadnet_line *line = &transit.lines[index];
    OK(zroadnet_transit_exchange(&transit, index, 0, 5));
    for (uint32_t stop = 0; stop < cfg.stop_count; ++stop) {
        CHECK(line->stop == stop && !line->moving);
        digest_u32(digest, line->cfg.stops[stop]);
        OK(zroadnet_transit_step(&transit, index, 1));
        CHECK(!line->moving);
        OK(zroadnet_transit_step(&transit, index, stop == 0 ? 2 : 1));
        CHECK(line->moving);
        CHECK(zroadnet_transit_exchange(&transit, index, 0, 1) == ZCONTRACT_DENIED);
        OK(zroadnet_transit_step(&transit, index, cfg.travel_s[stop]));
        CHECK(!line->moving);
        OK(zroadnet_transit_exchange(&transit, index, 1, 2));
        CHECK(line->onboard == 6 + stop);
        digest_u32(digest, line->onboard);
    }
    CHECK(line->loops == 0 && line->elapsed_s == 49);
    OK(zroadnet_transit_step(&transit, index, 1));
    CHECK(line->loops == 1 && line->elapsed_s == 0 && line->stop == 0 && !line->moving);
    digest_u32(digest, (uint32_t)line->loops);
    return true;
}

static bool scenario_run(uint64_t *value)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (!scenario_city(&digest) || !scenario_routes(&digest) || !scenario_signals(&digest) ||
        !scenario_parking(&digest) || !scenario_transit(&digest))
        return false;
    *value = zcontract_digest_finish(&digest);
    return true;
}

#undef OK
#undef CHECK
#endif
