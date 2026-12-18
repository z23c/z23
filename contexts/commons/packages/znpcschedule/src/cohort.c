/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zns_internal.h"

static zns_err validate_cohort(const zns_resident residents[], size_t count,
                               double world_time_sec, uint32_t weather_flags,
                               const zns_override overrides[], size_t override_count)
{
    if (count && !residents)
        return ZNS_INVALID_ARG;
    for (size_t i = 0; i < count; ++i) {
        zns_state state;
        zns_err error = zns_eval(residents[i].schedule, residents[i].resident_id,
                                 world_time_sec, weather_flags, overrides,
                                 override_count, &state);
        if (error != ZNS_OK)
            return error;
    }
    return ZNS_OK;
}

zns_err zns_step_cohort(const zns_resident residents[], size_t resident_count,
                        double world_time_sec, uint32_t weather_flags,
                        const zns_override active_overrides[], size_t override_count,
                        zns_state out_states[], size_t out_capacity,
                        size_t *returned_count)
{
    zns_err error;
    size_t count;
    if (!returned_count || (out_capacity && !out_states))
        return ZNS_INVALID_ARG;
    error = validate_cohort(residents, resident_count, world_time_sec, weather_flags,
                            active_overrides, override_count);
    if (error != ZNS_OK)
        return error;
    count = resident_count < out_capacity ? resident_count : out_capacity;
    for (size_t i = 0; i < count; ++i) {
        error = zns_eval(residents[i].schedule, residents[i].resident_id,
                         world_time_sec, weather_flags, active_overrides,
                         override_count, &out_states[i]);
        if (error != ZNS_OK)
            return error;
    }
    *returned_count = count;
    return count < resident_count ? ZNS_CAPACITY : ZNS_OK;
}

static bool at_location(const zns_state *state, uint32_t location_id)
{
    return state->location_id == location_id
        || (state->in_transit && state->destination_location_id == location_id);
}

zns_err zns_query_location(const zns_resident residents[], size_t resident_count,
                           uint32_t location_id, double world_time_sec,
                           uint32_t weather_flags,
                           const zns_override active_overrides[], size_t override_count,
                           uint64_t out_resident_ids[], zns_state out_states[],
                           size_t out_capacity, size_t *total_matches,
                           size_t *returned_count)
{
    zns_err error;
    size_t total = 0;
    size_t returned = 0;
    if (!total_matches || !returned_count)
        return ZNS_INVALID_ARG;
    if (out_capacity && (!out_resident_ids || !out_states))
        return ZNS_INVALID_ARG;
    error = validate_cohort(residents, resident_count, world_time_sec, weather_flags,
                            active_overrides, override_count);
    if (error != ZNS_OK)
        return error;
    for (size_t i = 0; i < resident_count; ++i) {
        zns_state state;
        error = zns_eval(residents[i].schedule, residents[i].resident_id,
                         world_time_sec, weather_flags, active_overrides,
                         override_count, &state);
        if (error != ZNS_OK)
            return error;
        if (!at_location(&state, location_id))
            continue;
        ++total;
        if (returned < out_capacity) {
            out_resident_ids[returned] = residents[i].resident_id;
            out_states[returned] = state;
            ++returned;
        }
    }
    *total_matches = total;
    *returned_count = returned;
    return total > out_capacity ? ZNS_CAPACITY : ZNS_OK;
}
