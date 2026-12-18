/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ztr_internal.h"

bool ztr_enqueue(ztr_state *state, uint32_t line_id, uint32_t origin_stop,
                 uint32_t dest_stop, uint32_t count)
{
    if (!state || !state->initialized || !count || origin_stop == dest_stop)
        return false;
    size_t index = ztr_find_line(&state->config, line_id);
    if (index == SIZE_MAX)
        return false;
    const ztr_line *line = &state->config.lines[index];
    size_t from = ztr_find_call(line, origin_stop);
    size_t to = ztr_find_call(line, dest_stop);
    if (from == SIZE_MAX || to == SIZE_MAX)
        return false;
    uint32_t *waiting = &state->waiting[index][from][to];
    if (count > UINT32_MAX - *waiting)
        return false;
    *waiting += count;
    return true;
}

static bool can_board(const ztr_line *line, size_t visit, size_t dest, bool another_run)
{
    if (!line->loop)
        return ztr_shuttle_reaches(line, visit, dest);
    if (another_run)
        return true;
    do {
        visit = ztr_follow(line, visit);
        if (ztr_call_index(line, visit) == dest)
            return true;
    } while (visit != 0);
    return false;
}

static void board(ztr_state *state, ztr_vehicle *vehicle, const ztr_line *line, size_t call)
{
    uint32_t *queue = state->waiting[vehicle->line_index][call];
    uint64_t next = vehicle->slot + state->fleet_size[vehicle->line_index];
    bool another_run = next < ztr_slot_count(line);
    for (size_t i = 0; i < line->call_count && vehicle->onboard < line->capacity; ++i) {
        if (!queue[i] || !can_board(line, vehicle->visit, i, another_run))
            continue;
        uint32_t room = line->capacity - vehicle->onboard;
        uint32_t count = queue[i] < room ? queue[i] : room;
        queue[i] -= count;
        vehicle->destinations[i] += count;
        vehicle->onboard += count;
        vehicle->boarded += count;
    }
}

static void arrive(ztr_state *state, ztr_vehicle *vehicle, const ztr_line *line)
{
    size_t call = ztr_call_index(line, vehicle->visit);
    vehicle->alighted = vehicle->destinations[call];
    vehicle->destinations[call] = 0;
    vehicle->onboard -= vehicle->alighted;
    vehicle->boarded = 0;
    if (vehicle->slot < ztr_slot_count(line))
        board(state, vehicle, line, call);
    vehicle->phase = ZTR_BOARDING;
    double exchange = (double)vehicle->boarded + vehicle->alighted;
    vehicle->event_s = state->now_s + line->base_dwell_s + line->per_pax_s * exchange;
}

static double release_time(const ztr_state *state, const ztr_vehicle *vehicle,
                           const ztr_line *line)
{
    size_t visit = vehicle->visit;
    if (visit && !line->calls[ztr_call_index(line, visit)].timing_point)
        return state->now_s;

    double headway = 0;
    double slot = ztr_slot_time(line, vehicle->slot, &headway);
    double due = slot + ztr_offset(line, visit);
    double previous = state->last_departure[vehicle->line_index][visit];
    if (previous >= 0)
        due = fmax(due, previous + headway);
    return fmax(state->now_s, due);
}

static void depart(ztr_state *state, ztr_vehicle *vehicle, const ztr_line *line)
{
    if (vehicle->slot >= ztr_slot_count(line)) {
        vehicle->phase = ZTR_OFF;
        return;
    }
    double due = release_time(state, vehicle, line);
    if (due > state->now_s) {
        vehicle->phase = ZTR_HOLDING;
        vehicle->event_s = due;
        return;
    }
    state->last_departure[vehicle->line_index][vehicle->visit] = state->now_s;
    vehicle->phase = ZTR_EN_ROUTE;
    vehicle->segment_start_s = state->now_s;
    vehicle->progress_at_start = 0;
    vehicle->event_s = state->now_s + ztr_travel(line, vehicle->visit)
        * vehicle->delay[vehicle->visit];
}

static void run_event(ztr_state *state, size_t index)
{
    ztr_vehicle *vehicle = &state->vehicles[index];
    const ztr_line *line = &state->config.lines[vehicle->line_index];
    state->now_s = vehicle->event_s;
    switch (vehicle->phase) {
    case ZTR_EN_ROUTE:
        vehicle->visit = ztr_follow(line, vehicle->visit);
        if (vehicle->visit == 0)
            vehicle->slot += state->fleet_size[vehicle->line_index];
        arrive(state, vehicle, line);
        break;
    case ZTR_READY:
        arrive(state, vehicle, line);
        break;
    case ZTR_BOARDING:
    case ZTR_HOLDING:
        depart(state, vehicle, line);
        break;
    case ZTR_OFF:
        break;
    }
}

/* Earlier events win, with simultaneous events in fleet declaration order. */
static size_t next_event(const ztr_state *state, double end, size_t line_index)
{
    size_t best = SIZE_MAX;
    for (size_t i = 0; i < state->config.vehicle_count; ++i) {
        const ztr_vehicle *vehicle = &state->vehicles[i];
        if (vehicle->phase == ZTR_OFF || vehicle->event_s > end)
            continue;
        if (line_index != SIZE_MAX && vehicle->line_index != line_index)
            continue;
        if (best == SIZE_MAX || vehicle->event_s < state->vehicles[best].event_s)
            best = i;
    }
    return best;
}

bool ztr_step(ztr_state *state, double dt_s)
{
    if (!state || !state->initialized || !isfinite(dt_s) || dt_s < 0)
        return false;
    double end = state->now_s + dt_s;
    if (!isfinite(end) || (dt_s > 0 && end == state->now_s))
        return false;
    for (size_t i = next_event(state, end, SIZE_MAX); i != SIZE_MAX;
         i = next_event(state, end, SIZE_MAX))
        run_event(state, i);
    state->now_s = end;
    return true;
}

static double progress(const ztr_vehicle *vehicle, double now)
{
    double remaining = vehicle->event_s - vehicle->segment_start_s;
    if (remaining <= 0)
        return 1.0;
    double elapsed = (now - vehicle->segment_start_s) / remaining;
    return fmin(1.0, vehicle->progress_at_start
                + (1.0 - vehicle->progress_at_start) * elapsed);
}

bool ztr_progress(const ztr_state *state, uint32_t vehicle_id, double *fraction)
{
    if (!ztr_output(state, fraction, sizeof *fraction))
        return false;
    size_t index = ztr_find_vehicle(state, vehicle_id);
    if (index == SIZE_MAX || state->vehicles[index].phase != ZTR_EN_ROUTE)
        return false;
    *fraction = progress(&state->vehicles[index], state->now_s);
    return true;
}

static size_t find_segment(const ztr_line *line, uint32_t from, uint32_t to)
{
    for (size_t i = 0; i < ztr_visits(line); ++i) {
        size_t a = ztr_call_index(line, i);
        size_t b = ztr_call_index(line, ztr_follow(line, i));
        if (line->calls[a].stop_id == from && line->calls[b].stop_id == to)
            return i;
    }
    return SIZE_MAX;
}

bool ztr_set_delay(ztr_state *state, uint32_t vehicle_id, uint32_t from_stop,
                   uint32_t to_stop, double delay_factor)
{
    if (!state || !state->initialized || !isfinite(delay_factor) || delay_factor < 1.0)
        return false;
    size_t index = ztr_find_vehicle(state, vehicle_id);
    if (index == SIZE_MAX)
        return false;
    ztr_vehicle *vehicle = &state->vehicles[index];
    const ztr_line *line = &state->config.lines[vehicle->line_index];
    size_t visit = find_segment(line, from_stop, to_stop);
    if (visit == SIZE_MAX)
        return false;
    double duration = ztr_travel(line, visit) * delay_factor;
    if (!ztr_time(duration))
        return false;
    if (vehicle->phase == ZTR_EN_ROUTE && vehicle->visit == visit) {
        double fraction = progress(vehicle, state->now_s);
        vehicle->segment_start_s = state->now_s;
        vehicle->progress_at_start = fraction;
        vehicle->event_s = state->now_s + duration * (1.0 - fraction);
    }
    vehicle->delay[visit] = delay_factor;
    return true;
}

static bool at_stop(const ztr_state *state, size_t line_index, size_t call)
{
    const ztr_line *line = &state->config.lines[line_index];
    for (size_t i = 0; i < state->config.vehicle_count; ++i) {
        const ztr_vehicle *vehicle = &state->vehicles[i];
        if (vehicle->line_index == line_index
            && (vehicle->phase == ZTR_BOARDING || vehicle->phase == ZTR_HOLDING)
            && ztr_call_index(line, vehicle->visit) == call)
            return true;
    }
    return false;
}

static bool forecast(const ztr_state *state, size_t line_index, size_t call, double *arrival)
{
    if (at_stop(state, line_index, call)) {
        *arrival = state->now_s;
        return true;
    }
    ztr_state projected = *state;
    const ztr_line *line = &projected.config.lines[line_index];
    for (size_t i = next_event(&projected, INFINITY, line_index); i != SIZE_MAX;
         i = next_event(&projected, INFINITY, line_index)) {
        ztr_phase before = projected.vehicles[i].phase;
        run_event(&projected, i);
        if (before != ZTR_EN_ROUTE && before != ZTR_READY)
            continue;
        if (ztr_call_index(line, projected.vehicles[i].visit) == call) {
            *arrival = projected.now_s;
            return true;
        }
    }
    return false;
}

bool ztr_next_arrival(const ztr_state *state, uint32_t line_id, uint32_t stop_id,
                      double *arrival_s)
{
    if (!ztr_output(state, arrival_s, sizeof *arrival_s))
        return false;
    size_t index = ztr_find_line(&state->config, line_id);
    if (index == SIZE_MAX)
        return false;
    size_t call = ztr_find_call(&state->config.lines[index], stop_id);
    return call != SIZE_MAX && forecast(state, index, call, arrival_s);
}
