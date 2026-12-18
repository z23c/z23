/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTRANSIT_H
#define ZTRANSIT_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZTR_MAX_STOPS = 64, ZTR_MAX_LINES = 16, ZTR_MAX_LINE_STOPS = 24,
    ZTR_MAX_VISITS = 2 * (ZTR_MAX_LINE_STOPS - 1), ZTR_MAX_VEHICLES = 64
};

typedef struct ztr_stop { uint32_t id; } ztr_stop;

typedef struct {
    uint32_t stop_id;
    double travel_s; /* Forward segment, including the last-to-first loop segment. */
    bool timing_point;
} ztr_call;

typedef struct ztr_line {
    uint32_t id, capacity;
    bool loop;
    size_t call_count;
    ztr_call calls[ZTR_MAX_LINE_STOPS];
    double open_s, close_s, peak_start_s, peak_end_s;
    double headway_s, peak_headway_s, base_dwell_s, per_pax_s;
} ztr_line;

typedef struct {
    uint32_t id, line_id;
    double early_s; /* Initial arrival at the terminal ahead of the first slot. */
} ztr_vehicle_spec;

typedef struct {
    size_t stop_count, line_count, vehicle_count;
    ztr_stop stops[ZTR_MAX_STOPS];
    ztr_line lines[ZTR_MAX_LINES];
    ztr_vehicle_spec fleet[ZTR_MAX_VEHICLES];
} ztr_config;

typedef enum { ZTR_READY, ZTR_EN_ROUTE, ZTR_BOARDING, ZTR_HOLDING, ZTR_OFF } ztr_phase;

typedef struct ztr_vehicle {
    uint32_t id, line_id, onboard, boarded, alighted;
    ztr_phase phase;
    size_t visit; /* Origin of the current segment while en route. */
    double event_s, segment_start_s, progress_at_start;
    uint32_t destinations[ZTR_MAX_LINE_STOPS];
    double delay[ZTR_MAX_VISITS];
    uint64_t slot;
    size_t line_index;
} ztr_vehicle;

/* Caller-owned. After init, use this storage as read-only between API calls. */
typedef struct {
    ztr_config config;
    double now_s;
    ztr_vehicle vehicles[ZTR_MAX_VEHICLES];
    uint32_t waiting[ZTR_MAX_LINES][ZTR_MAX_LINE_STOPS][ZTR_MAX_LINE_STOPS];
    double last_departure[ZTR_MAX_LINES][ZTR_MAX_VISITS];
    uint64_t fleet_size[ZTR_MAX_LINES];
    bool initialized;
} ztr_state;

typedef struct {
    uint32_t line_id, from_stop, to_stop;
    double board_s, arrive_s;
} ztr_leg;

typedef struct {
    size_t leg_count;
    ztr_leg legs[2];
    double wait_s, walk_s, transfer_wait_s, total_time_s;
} ztr_trip;

/* All times are seconds. On false, every caller object keeps its prior bytes. */
bool ztr_init(ztr_state *state, const ztr_config *config);
bool ztr_enqueue(ztr_state *state, uint32_t line_id, uint32_t origin_stop,
                 uint32_t dest_stop, uint32_t count);
bool ztr_step(ztr_state *state, double dt_s);
bool ztr_set_delay(ztr_state *state, uint32_t vehicle_id, uint32_t from_stop,
                   uint32_t to_stop, double delay_factor);
bool ztr_progress(const ztr_state *state, uint32_t vehicle_id, double *fraction);
bool ztr_next_arrival(const ztr_state *state, uint32_t line_id, uint32_t stop_id,
                      double *arrival_s);
bool ztr_plan_trip(const ztr_state *state, uint32_t origin_stop, uint32_t dest_stop,
                   double depart_time_s, double min_walk_s, ztr_trip *trip);

#endif
