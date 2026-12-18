/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zns_internal.h"

#include <math.h>

typedef struct {
    const zns_block *block;
    uint64_t day_index;
    double start_sec;
    double end_sec;
    uint32_t index;
    bool is_override;
} occurrence;

static bool make_occurrence(const zns_block *block, uint32_t index, bool is_override,
                            uint64_t resident_id, uint64_t now_day, int delta,
                            occurrence *out)
{
    int weekday = ((int)(now_day % 7) + delta) % 7;
    weekday = (weekday + 7) % 7;
    if (!(block->day_mask & (1u << weekday)))
        return false;
    /* Encode pre-epoch days modulo 2^64 for the state and jitter key. */
    uint64_t day = now_day + (uint64_t)delta;
    uint64_t key_index = index;
    if (is_override)
        key_index |= UINT64_C(1) << 32;
    int32_t jitter = zns_jitter_for_key(resident_id, day, key_index,
                                        block->punctuality_jitter_sec);
    /* Keep epoch times split at today's midnight to preserve second precision. */
    double day_offset_sec = delta * (double)ZNS_DAY_SECONDS;
    out->block = block;
    out->index = index;
    out->is_override = is_override;
    out->day_index = day;
    out->start_sec = day_offset_sec + block->start_sec + jitter;
    out->end_sec = day_offset_sec + block->end_sec + jitter;
    if (block->end_sec <= block->start_sec)
        out->end_sec += ZNS_DAY_SECONDS;
    return true;
}

static bool preferred(const occurrence *candidate, const occurrence *current)
{
    if (candidate->block->priority != current->block->priority)
        return candidate->block->priority > current->block->priority;
    if (candidate->is_override != current->is_override)
        return candidate->is_override;
    if (candidate->start_sec != current->start_sec)
        return candidate->start_sec > current->start_sec;
    return candidate->index < current->index;
}

static bool active(const occurrence *candidate, double day_sec)
{
    return day_sec >= candidate->start_sec && day_sec < candidate->end_sec;
}

static bool current_base(const zns_schedule *schedule, uint64_t resident_id,
                         uint64_t now_day, double day_sec, occurrence *best)
{
    *best = (occurrence){0};
    bool found = false;
    for (size_t i = 0; i < schedule->block_count; ++i) {
        for (int delta = -2; delta <= 2; ++delta) {
            occurrence candidate;
            if (!make_occurrence(&schedule->blocks[i], (uint32_t)i, false,
                                 resident_id, now_day, delta, &candidate))
                continue;
            if (active(&candidate, day_sec) && (!found || preferred(&candidate, best))) {
                *best = candidate;
                found = true;
            }
        }
    }
    return found;
}

static occurrence apply_overrides(const zns_override overrides[], size_t count,
                                  uint64_t resident_id, uint64_t now_day,
                                  double day_sec, occurrence best)
{
    const uint32_t base_location = best.block->location_id;
    for (size_t i = 0; i < count; ++i) {
        if (overrides[i].target_location_id != ZNS_LOCATION_ANY
            && overrides[i].target_location_id != base_location)
            continue;
        for (int delta = -2; delta <= 2; ++delta) {
            occurrence candidate;
            if (!make_occurrence(&overrides[i].block, (uint32_t)i, true,
                                 resident_id, now_day, delta, &candidate))
                continue;
            if (active(&candidate, day_sec) && preferred(&candidate, &best))
                best = candidate;
        }
    }
    return best;
}

static bool next_base(const zns_schedule *schedule, uint64_t resident_id,
                      uint64_t now_day, double day_sec, occurrence *best)
{
    *best = (occurrence){0};
    bool found = false;
    for (size_t i = 0; i < schedule->block_count; ++i) {
        for (int delta = -1; delta <= 7; ++delta) {
            occurrence candidate;
            if (!make_occurrence(&schedule->blocks[i], (uint32_t)i, false,
                                 resident_id, now_day, delta, &candidate))
                continue;
            if (candidate.start_sec <= day_sec)
                continue;
            if (!found || candidate.start_sec < best->start_sec
                || (candidate.start_sec == best->start_sec && preferred(&candidate, best))) {
                *best = candidate;
                found = true;
            }
        }
    }
    return found;
}

static bool previous_base(const zns_schedule *schedule, uint64_t resident_id,
                          uint64_t now_day, double start_sec, occurrence *best)
{
    *best = (occurrence){0};
    bool found = false;
    for (size_t i = 0; i < schedule->block_count; ++i) {
        for (int delta = -8; delta <= 2; ++delta) {
            occurrence candidate;
            if (!make_occurrence(&schedule->blocks[i], (uint32_t)i, false,
                                 resident_id, now_day, delta, &candidate))
                continue;
            if (candidate.end_sec > start_sec)
                continue;
            if (!found || candidate.end_sec > best->end_sec
                || (candidate.end_sec == best->end_sec && preferred(&candidate, best))) {
                *best = candidate;
                found = true;
            }
        }
    }
    return found;
}

static bool storm_shelter(const zns_block *block, uint32_t weather_flags)
{
    return block->outdoor_flag
        && (weather_flags & (ZNS_WEATHER_HEAVY_RAIN | ZNS_WEATHER_SEVERE_STORM));
}

static void set_next(zns_state *state, const occurrence *next,
                     uint32_t shelter_location_id, uint32_t weather_flags,
                     double day_sec)
{
    state->next_activity_kind = next->block->activity_kind;
    state->next_location_id = next->block->location_id;
    if (storm_shelter(next->block, weather_flags)) {
        state->next_activity_kind = ZNS_SHELTER;
        state->next_location_id = shelter_location_id;
    }
    state->time_until_next_sec = next->start_sec - day_sec;
}

static void begin_state(zns_state *state, const occurrence *selected)
{
    *state = (zns_state){
        .activity_kind = selected->block->activity_kind,
        .scheduled_activity_kind = selected->block->activity_kind,
        .location_id = selected->block->location_id,
        .origin_location_id = selected->block->location_id,
        .destination_location_id = selected->block->location_id,
        .block_index = selected->is_override ? ZNS_INDEX_NONE : selected->index,
        .override_index = selected->is_override ? selected->index : ZNS_INDEX_NONE,
        .day_index = selected->day_index
    };
}

static zns_err build_state(const zns_schedule *schedule, uint64_t resident_id,
                           uint64_t now_day, double day_sec, uint32_t weather_flags,
                           const occurrence *selected, zns_state *state)
{
    occurrence previous;
    occurrence next;
    double elapsed = day_sec - selected->start_sec;
    begin_state(state, selected);
    if (previous_base(schedule, resident_id, now_day, selected->start_sec, &previous))
        state->origin_location_id = previous.block->location_id;
    if (storm_shelter(selected->block, weather_flags)) {
        state->activity_kind = ZNS_SHELTER;
        state->location_id = schedule->shelter_location_id;
        state->origin_location_id = schedule->shelter_location_id;
        state->destination_location_id = schedule->shelter_location_id;
        state->weather_sheltered = true;
    } else if (elapsed < selected->block->travel_duration_sec
               && state->origin_location_id != state->destination_location_id) {
        state->activity_kind = ZNS_COMMUTE;
        state->location_id = state->origin_location_id;
        state->in_transit = true;
        state->transit_progress = elapsed / selected->block->travel_duration_sec;
        state->next_activity_kind = selected->block->activity_kind;
        state->next_location_id = selected->block->location_id;
        state->time_until_next_sec = selected->block->travel_duration_sec - elapsed;
        if (selected->block->activity_kind != ZNS_COMMUTE)
            return ZNS_OK;
    }
    if (!next_base(schedule, resident_id, now_day, day_sec, &next))
        return ZNS_NOT_FOUND;
    set_next(state, &next, schedule->shelter_location_id, weather_flags, day_sec);
    return ZNS_OK;
}

zns_err zns_eval(const zns_schedule *schedule, uint64_t resident_id,
                 double world_time_sec, uint32_t weather_flags,
                 const zns_override active_overrides[], size_t override_count,
                 zns_state *out_state)
{
    zns_err error;
    occurrence base;
    occurrence selected;
    zns_state state;
    uint64_t now_day;
    double day_sec;
    if (!out_state)
        return ZNS_INVALID_ARG;
    error = zns_schedule_validate(schedule);
    if (error != ZNS_OK)
        return error;
    error = zns_overrides_validate(active_overrides, override_count);
    if (error != ZNS_OK)
        return error;
    if (!zns_world_valid(world_time_sec) || !zns_weather_valid(weather_flags))
        return ZNS_OUT_OF_RANGE;
    now_day = (uint64_t)floor(world_time_sec / ZNS_DAY_SECONDS);
    day_sec = fmod(world_time_sec, ZNS_DAY_SECONDS);
    if (!current_base(schedule, resident_id, now_day, day_sec, &base))
        return ZNS_NOT_FOUND;
    selected = apply_overrides(active_overrides, override_count, resident_id,
                               now_day, day_sec, base);
    error = build_state(schedule, resident_id, now_day, day_sec, weather_flags,
                        &selected, &state);
    if (error != ZNS_OK)
        return error;
    *out_state = state;
    return ZNS_OK;
}
