/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTR_SCENARIO_H
#define ZTR_SCENARIO_H

#include "ztransit/ztransit.h"
#include "zcontract/zcontract.h"

static const ztr_config city = {
    .stop_count = 9, .line_count = 2, .vehicle_count = 3,
    .stops = {{1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}},
    .lines = {
        {.id = 10, .capacity = 20, .loop = true, .call_count = 6,
         .calls = {{1, 60, true}, {2, 60, false}, {3, 60, true},
                   {4, 60, false}, {5, 60, false}, {6, 60, false}},
         .close_s = 1800, .headway_s = 300, .peak_headway_s = 300,
         .base_dwell_s = 5, .per_pax_s = 1},
        {.id = 20, .capacity = 50, .call_count = 4,
         .calls = {{7, 40, true}, {3, 40, false}, {8, 40, false}, {9, 0, true}},
         .close_s = 1800, .peak_start_s = 900, .peak_end_s = 1200,
         .headway_s = 300, .peak_headway_s = 150, .base_dwell_s = 5, .per_pax_s = 1}
    },
    .fleet = {{11, 10, 0}, {12, 10, 50}, {21, 20, 0}}
};

static void record(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (uint8_t)value;
        value >>= 8;
    }
    zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void record_fleet(struct zcontract_digest *digest, const ztr_state *state)
{
    record(digest, (uint64_t)state->now_s);
    for (size_t i = 0; i < state->config.vehicle_count; ++i) {
        const ztr_vehicle *v = &state->vehicles[i];
        record(digest, v->id);
        record(digest, v->phase);
        record(digest, v->visit);
        record(digest, v->slot);
        record(digest, v->onboard);
        record(digest, v->boarded);
        record(digest, v->alighted);
        record(digest, (uint64_t)v->event_s);
    }
    record(digest, state->waiting[0][0][2]);
}

static bool ztr_city_demo(uint64_t *result, ztr_trip *trip)
{
    ztr_state state;
    if (!ztr_init(&state, &city) || !ztr_enqueue(&state, 10, 1, 3, 30)
        || !ztr_step(&state, 0))
        return false;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    record_fleet(&digest, &state);
    for (unsigned t = 5; t <= 1800; t += 5) {
        if (!ztr_step(&state, 5))
            return false;
        if (t == 55) {
            double eta;
            if (!ztr_set_delay(&state, 11, 1, 2, 2.0)
                || !ztr_next_arrival(&state, 10, 2, &eta))
                return false;
            record(&digest, (uint64_t)eta);
        }
        record_fleet(&digest, &state);
    }
    if (!ztr_plan_trip(&state, 2, 9, 10, 20, trip))
        return false;
    for (size_t i = 0; i < trip->leg_count; ++i) {
        const ztr_leg *leg = &trip->legs[i];
        record(&digest, leg->line_id);
        record(&digest, leg->from_stop);
        record(&digest, leg->to_stop);
        record(&digest, (uint64_t)leg->board_s);
        record(&digest, (uint64_t)leg->arrive_s);
    }
    record(&digest, (uint64_t)trip->wait_s);
    record(&digest, (uint64_t)trip->walk_s);
    record(&digest, (uint64_t)trip->transfer_wait_s);
    record(&digest, (uint64_t)trip->total_time_s);
    *result = zcontract_digest_finish(&digest);
    return true;
}
#endif
