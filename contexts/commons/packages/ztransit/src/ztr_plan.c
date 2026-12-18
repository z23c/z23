/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ztr_internal.h"

static uint64_t first_slot(const ztr_line *line, double ready, double offset, uint64_t count)
{
    uint64_t first = 0;
    while (first < count) {
        uint64_t mid = first + (count - first) / 2;
        if (ztr_slot_time(line, mid, NULL) + offset < ready)
            first = mid + 1;
        else
            count = mid;
    }
    return first;
}

static double ride_arrival(const ztr_line *line, uint64_t slot, uint64_t stride,
                           size_t visit, size_t destination, double now)
{
    if (!line->loop && !ztr_shuttle_reaches(line, visit, destination))
        return INFINITY;
    for (;;) {
        now += ztr_travel(line, visit);
        visit = ztr_follow(line, visit);
        if (ztr_call_index(line, visit) == destination)
            return now;
        now += line->base_dwell_s;
        if (visit == 0)
            now = fmax(now, ztr_slot_time(line, slot + stride, NULL));
    }
}

static bool best_leg(const ztr_line *line, uint64_t stride, uint32_t from, uint32_t to,
                     double ready, ztr_leg *result)
{
    size_t origin = ztr_find_call(line, from);
    size_t destination = ztr_find_call(line, to);
    if (origin == SIZE_MAX || destination == SIZE_MAX || origin == destination)
        return false;

    uint64_t count = ztr_slot_count(line);
    double best = INFINITY;
    for (size_t visit = 0; visit < ztr_visits(line); ++visit) {
        if (ztr_call_index(line, visit) != origin)
            continue;
        double offset = ztr_offset(line, visit);
        uint64_t slot = first_slot(line, ready, offset, count);
        if (slot == count)
            continue;
        double starts = ztr_slot_time(line, slot, NULL) + offset;
        double arrives = ride_arrival(line, slot, stride, visit, destination, starts);
        if (arrives < best) {
            best = arrives;
            *result = (ztr_leg){line->id, from, to, starts, arrives};
        }
    }
    return isfinite(best);
}

static bool line_leg(const ztr_state *state, size_t index, uint32_t from, uint32_t to,
                     double ready, ztr_leg *leg)
{
    uint64_t stride = state->fleet_size[index];
    return best_leg(&state->config.lines[index], stride ? stride : 1, from, to, ready, leg);
}

static void consider_transfer(const ztr_state *state, size_t index, ztr_leg first,
                              uint32_t to, double depart, double walk, ztr_trip *best)
{
    if (first.line_id == state->config.lines[index].id)
        return;
    ztr_leg second;
    double ready = first.arrive_s + walk;
    if (!line_leg(state, index, first.to_stop, to, ready, &second))
        return;
    double total = second.arrive_s - depart;
    if (total < best->total_time_s)
        *best = (ztr_trip){2, {first, second}, first.board_s - depart,
                          walk, second.board_s - ready, total};
}

static void transfers(const ztr_state *state, size_t index, uint32_t from, uint32_t to,
                      double depart, double walk, ztr_trip *best)
{
    const ztr_line *line = &state->config.lines[index];
    for (size_t i = 0; i < line->call_count; ++i) {
        ztr_leg first;
        uint32_t common = line->calls[i].stop_id;
        if (!line_leg(state, index, from, common, depart, &first))
            continue;
        for (size_t j = 0; j < state->config.line_count; ++j)
            consider_transfer(state, j, first, to, depart, walk, best);
    }
}

bool ztr_plan_trip(const ztr_state *state, uint32_t origin_stop, uint32_t dest_stop,
                   double depart_time_s, double min_walk_s, ztr_trip *trip)
{
    if (!ztr_output(state, trip, sizeof *trip) || !ztr_time(depart_time_s)
        || !ztr_time(min_walk_s))
        return false;
    if (ztr_find_stop(&state->config, origin_stop) == SIZE_MAX
        || ztr_find_stop(&state->config, dest_stop) == SIZE_MAX)
        return false;

    ztr_trip best = {.total_time_s = INFINITY};
    if (origin_stop == dest_stop)
        best.total_time_s = 0;
    else
        for (size_t i = 0; i < state->config.line_count; ++i) {
            ztr_leg direct;
            if (line_leg(state, i, origin_stop, dest_stop, depart_time_s, &direct)
                && direct.arrive_s - depart_time_s <= best.total_time_s)
                best = (ztr_trip){1, {direct}, direct.board_s - depart_time_s,
                                  0, 0, direct.arrive_s - depart_time_s};
            transfers(state, i, origin_stop, dest_stop, depart_time_s, min_walk_s, &best);
        }

    if (!isfinite(best.total_time_s))
        return false;
    *trip = best;
    return true;
}
