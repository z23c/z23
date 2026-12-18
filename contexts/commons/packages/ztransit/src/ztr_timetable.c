/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ztr_internal.h"

#include <string.h>

bool ztr_time(double seconds)
{
    return isfinite(seconds) && seconds >= 0 && seconds <= ZTR_TIME_MAX;
}

static bool interval(double seconds)
{
    return ztr_time(seconds) && seconds >= ZTR_INTERVAL_MIN;
}

bool ztr_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    if (!a_size || !b_size)
        return false;
    uintptr_t a_start = (uintptr_t)a;
    uintptr_t b_start = (uintptr_t)b;
    /* Compare the distance between starts without forming end addresses. */
    return a_start <= b_start ? b_start - a_start < a_size : a_start - b_start < b_size;
}

bool ztr_output(const ztr_state *state, const void *out, size_t size)
{
    return state && out && !ztr_overlap(state, sizeof *state, out, size)
        && state->initialized;
}

size_t ztr_find_stop(const ztr_config *config, uint32_t id)
{
    for (size_t i = 0; i < config->stop_count; ++i)
        if (config->stops[i].id == id)
            return i;
    return SIZE_MAX;
}

size_t ztr_find_line(const ztr_config *config, uint32_t id)
{
    for (size_t i = 0; i < config->line_count; ++i)
        if (config->lines[i].id == id)
            return i;
    return SIZE_MAX;
}

size_t ztr_find_vehicle(const ztr_state *state, uint32_t id)
{
    for (size_t i = 0; i < state->config.vehicle_count; ++i)
        if (state->vehicles[i].id == id)
            return i;
    return SIZE_MAX;
}

size_t ztr_find_call(const ztr_line *line, uint32_t id)
{
    for (size_t i = 0; i < line->call_count; ++i)
        if (line->calls[i].stop_id == id)
            return i;
    return SIZE_MAX;
}

size_t ztr_visits(const ztr_line *line)
{
    return line->loop ? line->call_count : 2 * (line->call_count - 1);
}

size_t ztr_call_index(const ztr_line *line, size_t visit)
{
    return visit < line->call_count ? visit : ztr_visits(line) - visit;
}

size_t ztr_follow(const ztr_line *line, size_t visit)
{
    return (visit + 1) % ztr_visits(line);
}

bool ztr_shuttle_reaches(const ztr_line *line, size_t visit, size_t destination)
{
    /* The visit at each terminal starts a new direction. */
    if (visit < line->call_count - 1)
        return destination > visit;
    return destination < ztr_call_index(line, visit);
}

double ztr_travel(const ztr_line *line, size_t visit)
{
    if (line->loop || visit < line->call_count - 1)
        return line->calls[visit].travel_s;
    return line->calls[ztr_call_index(line, visit) - 1].travel_s;
}

double ztr_offset(const ztr_line *line, size_t visit)
{
    double offset = 0;
    for (size_t i = 0; i < visit; ++i)
        offset += ztr_travel(line, i) + line->base_dwell_s;
    return offset;
}

/* Each service band opens with a departure and excludes its right boundary. */
typedef struct { double start, end, headway; } band;

static void service_bands(const ztr_line *line, band bands[3])
{
    double peak_start = line->peak_start_s;
    double peak_end = line->peak_end_s;
    if (peak_start == peak_end)
        peak_start = peak_end = line->close_s;
    bands[0] = (band){line->open_s, peak_start, line->headway_s};
    bands[1] = (band){peak_start, peak_end, line->peak_headway_s};
    bands[2] = (band){peak_end, line->close_s, line->headway_s};
}

static double departure(band period, uint64_t index)
{
    return fma((double)index, period.headway, period.start);
}

static uint64_t band_count(band period)
{
    if (period.start == period.end)
        return 0;
    uint64_t count = (uint64_t)ceil((period.end - period.start) / period.headway);
    if (departure(period, count) < period.end)
        ++count;
    if (count > 1 && departure(period, count - 1) >= period.end)
        --count;
    return count;
}

uint64_t ztr_slot_count(const ztr_line *line)
{
    band bands[3];
    service_bands(line, bands);
    return band_count(bands[0]) + band_count(bands[1]) + band_count(bands[2]);
}

double ztr_slot_time(const ztr_line *line, uint64_t slot, double *headway)
{
    band bands[3];
    service_bands(line, bands);
    for (size_t i = 0; i < 3; ++i) {
        uint64_t count = band_count(bands[i]);
        if (slot < count) {
            if (headway)
                *headway = bands[i].headway;
            return departure(bands[i], slot);
        }
        slot -= count;
    }
    return INFINITY;
}

static bool valid_window(const ztr_line *line)
{
    if (!ztr_time(line->open_s) || !ztr_time(line->close_s)
        || line->open_s >= line->close_s)
        return false;
    if (!ztr_time(line->peak_start_s) || !ztr_time(line->peak_end_s))
        return false;
    if (line->peak_start_s == line->peak_end_s)
        return true;
    return line->open_s <= line->peak_start_s
        && line->peak_start_s < line->peak_end_s && line->peak_end_s <= line->close_s;
}

static bool valid_calls(const ztr_config *config, const ztr_line *line)
{
    if (line->call_count < 2 || line->call_count > ZTR_MAX_LINE_STOPS)
        return false;
    for (size_t i = 0; i < line->call_count; ++i) {
        uint32_t id = line->calls[i].stop_id;
        if (ztr_find_stop(config, id) == SIZE_MAX || ztr_find_call(line, id) != i)
            return false;
        double travel = line->calls[i].travel_s;
        if (line->loop || i + 1 < line->call_count) {
            if (!interval(travel))
                return false;
        } else if (travel != 0) {
            return false;
        }
    }
    return true;
}

static bool valid_lines(const ztr_config *config)
{
    for (size_t i = 0; i < config->line_count; ++i) {
        const ztr_line *line = &config->lines[i];
        if (ztr_find_line(config, line->id) != i || !valid_window(line)
            || !valid_calls(config, line) || line->capacity == 0)
            return false;
        if (!interval(line->headway_s) || !interval(line->peak_headway_s)
            || !ztr_time(line->base_dwell_s) || !ztr_time(line->per_pax_s))
            return false;
        if (!ztr_time(line->base_dwell_s + (2.0 * line->capacity) * line->per_pax_s))
            return false;
    }
    return true;
}

static bool valid_fleet(const ztr_config *config)
{
    uint64_t counts[ZTR_MAX_LINES] = {0};
    for (size_t i = 0; i < config->vehicle_count; ++i) {
        const ztr_vehicle_spec *spec = &config->fleet[i];
        size_t line_index = ztr_find_line(config, spec->line_id);
        if (line_index == SIZE_MAX || !ztr_time(spec->early_s))
            return false;
        double slot = ztr_slot_time(&config->lines[line_index], counts[line_index]++, NULL);
        if (!isfinite(slot) || spec->early_s > slot)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (config->fleet[j].id == spec->id)
                return false;
    }
    return true;
}

static bool valid_config(const ztr_config *config)
{
    if (config->stop_count < 2 || config->stop_count > ZTR_MAX_STOPS
        || config->line_count == 0 || config->line_count > ZTR_MAX_LINES
        || config->vehicle_count > ZTR_MAX_VEHICLES)
        return false;
    for (size_t i = 0; i < config->stop_count; ++i)
        if (ztr_find_stop(config, config->stops[i].id) != i)
            return false;
    return valid_lines(config) && valid_fleet(config);
}

static void init_fleet(ztr_state *state)
{
    for (size_t i = 0; i < state->config.vehicle_count; ++i) {
        ztr_vehicle_spec spec = state->config.fleet[i];
        size_t index = ztr_find_line(&state->config, spec.line_id);
        const ztr_line *line = &state->config.lines[index];
        ztr_vehicle *vehicle = &state->vehicles[i];
        vehicle->id = spec.id;
        vehicle->line_id = spec.line_id;
        vehicle->line_index = index;
        vehicle->slot = state->fleet_size[index]++;
        vehicle->phase = ZTR_READY;
        vehicle->event_s = ztr_slot_time(line, vehicle->slot, NULL) - spec.early_s;
        for (size_t j = 0; j < ztr_visits(line); ++j)
            vehicle->delay[j] = 1.0;
    }
}

bool ztr_init(ztr_state *state, const ztr_config *config)
{
    if (!state || !config || ztr_overlap(state, sizeof *state, config, sizeof *config)
        || !valid_config(config))
        return false;
    *state = (ztr_state){ .config = *config, .initialized = true };
    for (size_t i = 0; i < config->line_count; ++i)
        for (size_t j = 0; j < ztr_visits(&config->lines[i]); ++j)
            state->last_departure[i][j] = -1;
    init_fleet(state);
    return true;
}
