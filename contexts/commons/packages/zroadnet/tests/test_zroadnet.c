/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>

static bool rejected_lane_costs(void)
{
    double speed = net.lanes[0].speed_m_s;
    double delay = net.lanes[0].delay_s;
    uint64_t generation = net.graph[ZROADNET_GENERAL].generation;
    return zroadnet_set_lane_cost(&net, 0, NAN, 0) == ZCONTRACT_OUT_OF_RANGE
        && zroadnet_set_lane_cost(&net, 0, INFINITY, 0) == ZCONTRACT_OUT_OF_RANGE
        && zroadnet_set_lane_cost(&net, 0, speed, DBL_MAX) == ZCONTRACT_OUT_OF_RANGE
        && net.lanes[0].speed_m_s == speed && net.lanes[0].delay_s == delay
        && net.graph[ZROADNET_GENERAL].generation == generation;
}

static bool parking_closure(void)
{
    struct zroadnet_parking parking;
    zcontract_handle car = zcontract_handle_pack(3, 1, 1);
    uint32_t stall;
    return zroadnet_parking_init(&parking, &net) == ZCONTRACT_OK
        && zroadnet_stall_add(&parking, 0, 0, ZROADNET_CURBSIDE, &stall) == ZCONTRACT_OK
        && zroadnet_stall_reserve(&parking, stall, car) == ZCONTRACT_OK
        && zroadnet_set_road_blocked(&net, 0, true) == ZCONTRACT_OK
        && zroadnet_stall_park(&parking, stall, car) == ZCONTRACT_DENIED
        && parking.stalls[stall].state == ZROADNET_RESERVED
        && zroadnet_stall_release(&parking, stall, car) == ZCONTRACT_OK
        && zroadnet_set_road_blocked(&net, 0, false) == ZCONTRACT_OK;
}

static bool transit_rejections(void)
{
    struct zroadnet_transit transit;
    struct zroadnet_line_cfg cfg = {
        .stop_count = 2, .capacity = 2, .kind = ZROADNET_TRAM, .stops = {0, 1},
        .travel_s = {2, 2}, .dwell_s = {1, 1}, .departure_s = {1, 3}, .period_s = 6,
    };
    uint32_t id = UINT32_MAX;
    if (zroadnet_transit_init(&transit, net.node_count) != ZCONTRACT_OK
        || zroadnet_transit_add(&transit, &cfg, &id) != ZCONTRACT_INVALID_ARG
        || transit.line_count != 0 || id != UINT32_MAX)
        return false;
    cfg.departure_s[1] = 4;
    return zroadnet_transit_add(&transit, &cfg, &id) == ZCONTRACT_OK
        && zroadnet_transit_exchange(&transit, id, 0, 2) == ZCONTRACT_OK
        && zroadnet_transit_exchange(&transit, id, 3, 0) == ZCONTRACT_OUT_OF_RANGE
        && zroadnet_transit_exchange(&transit, id, 1, 2) == ZCONTRACT_CAPACITY
        && zroadnet_transit_step(&transit, id, NAN) == ZCONTRACT_INVALID_ARG
        && zroadnet_transit_step(&transit, id, INFINITY) == ZCONTRACT_INVALID_ARG
        && transit.lines[id].onboard == 2 && transit.lines[id].elapsed_s == 0;
}

int main(void)
{
    uint64_t digest, replay;
    if (!scenario_run(&digest) || !scenario_run(&replay))
        return 1;
    if (!rejected_lane_costs() || !parking_closure() || !transit_rejections()) {
        fputs("zroadnet rejection check failed\n", stderr);
        return 1;
    }
    if (digest != UINT64_C(0x182268cc4b813d80)) {
        fprintf(stderr, "zroadnet unexpected scenario digest %016" PRIx64 "\n", digest);
        return 1;
    }
    if (digest != replay) {
        fprintf(stderr, "zroadnet replay digest changed from %016" PRIx64 " to %016" PRIx64 "\n",
                digest, replay);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
