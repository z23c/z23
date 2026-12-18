/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZFLIGHTQUAL_H
#define ZFLIGHTQUAL_H

#include <stdint.h>

enum zfq_scenario { ZFQ_CRUISE = 1, ZFQ_CLIMB, ZFQ_GUST, ZFQ_STALL };

struct zfq_metrics {
    double max_vertical_mps, max_alt_err_m, max_speed_err_mps, overshoot_m, settling_s;
    double gust_recovery_m, open_loop_err_m, min_airspeed_mps;
    double final_alt_err_m, final_speed_err_mps, final_vertical_mps;
    double max_bank_rad, max_heading_rad, final_heading_rad;
    double stall_exit_s, pitch_drop_rad, recovery_throttle;
    bool passed;
    uint64_t digest;
};

struct zfq_report {
    struct zfq_metrics missions[4]; /* Indexed by scenario minus one. */
    bool passed;
    uint64_t digest;
};

/* False means execution failed and any supplied output was cleared.
 * A completed simulation returns true. Check passed for qualification. */
bool zfq_run_mission(enum zfq_scenario scenario, struct zfq_metrics *out);
bool zfq_qualify_all(struct zfq_report *out);

enum zfq_phase {
    ZFQ_PHASE_TAKEOFF_ROLL, ZFQ_PHASE_CLIMB, ZFQ_PHASE_CRUISE, ZFQ_PHASE_DESCENT,
    ZFQ_PHASE_APPROACH_FLARE, ZFQ_PHASE_ROLLOUT, ZFQ_PHASE_PARKED
};

enum zfq_route_fault {
    ZFQ_FAULT_TAKEOFF_RUNWAY = 1u << 0,
    ZFQ_FAULT_TERRAIN_CLEARANCE = 1u << 1,
    ZFQ_FAULT_CRUISE_TRACKING = 1u << 2,
    ZFQ_FAULT_HARD_TOUCHDOWN = 1u << 3,
    ZFQ_FAULT_LANDING_RUNWAY = 1u << 4,
    ZFQ_FAULT_FUEL = 1u << 5,
    ZFQ_FAULT_INCOMPLETE = 1u << 6,
    ZFQ_FAULT_TERRAIN_CONTACT = 1u << 7
};

struct zfq_airport {
    double elevation_m, runway_heading_rad, runway_length_m;
    double pos_east_m, pos_north_m; /* Position of the runway threshold. */
};

struct zfq_route_cfg {
    struct zfq_airport origin, destination;
    double cruise_alt_m, cruise_airspeed_mps, crosswind_mps;
    double terrain_clearance_min_m, initial_fuel_kg;
};

struct zfq_route_report {
    enum zfq_phase phases[ZFQ_PHASE_PARKED + 1];
    double phase_start_s[ZFQ_PHASE_PARKED + 1];
    unsigned phase_count;
    unsigned faults; /* Bitwise combination of zfq_route_fault values. */
    bool passed;
    double takeoff_roll_m, landing_roll_m, touchdown_sink_mps;
    double touchdown_runway_m, touchdown_cross_track_m;
    double min_terrain_clearance_m; /* Measured over the mountain corridor. */
    double max_cruise_alt_err_m, max_cruise_speed_err_mps, max_cross_track_m;
    double fuel_consumed_kg, fuel_remaining_kg, duration_s;
    uint64_t digest;
};

/* Headings increase clockwise from north. Altitudes are above sea level. */
void zfq_default_mountain_route(struct zfq_route_cfg *out);

/* False clears any supplied output. True reports the simulated outcome,
 * including qualification faults and any terminal abort. */
bool zfq_run_airport_to_airport(const struct zfq_route_cfg *cfg, struct zfq_route_report *out);

#endif
