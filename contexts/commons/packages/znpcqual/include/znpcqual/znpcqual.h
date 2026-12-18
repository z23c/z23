/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZNPCQUAL_H
#define ZNPCQUAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { ZNQ_AGENTS = 12, ZNQ_TICKS = 180, ZNQ_HZ = 60 };
enum znq_mode { ZNQ_PATROL, ZNQ_EVADE, ZNQ_RECOVER, ZNQ_GOAL };

struct znq_report {
    uint64_t digest;
    double min_distance; /* Swept center distance in metres. */
    unsigned paths, longest_path, arrivals, avoidance_ticks;
    unsigned entries[4]; /* Includes initial patrol for each agent. */
    unsigned steps, running_steps;
};

/* Run two independent replays. On failure clear the entire non-null report. */
bool znq_run_suite(struct znq_report *out);

enum { ZNQ_CITY_MAX_ACTIVE = 1000, ZNQ_CITY_DISTRICTS = 16 };

struct znq_city_cfg {
    uint32_t active_agent_count, distant_resident_count, ticks;
    double dt_s;
};

/* Simulation storage. Callers allocate the array and may reuse it across runs. */
struct znq_city_agent {
    uint32_t position_mm, step_mm;
    uint16_t corridor, next_in_cell;
    uint8_t district;
};

struct znq_city_workspace {
    struct znq_city_agent *agents;
    size_t agent_cap;
};

enum znq_city_fault {
    ZNQ_CITY_COLLISION = 1u << 0,
    ZNQ_CITY_CONSERVATION = 1u << 1,
    ZNQ_CITY_COVERAGE = 1u << 2
};

struct znq_city_report {
    uint32_t active_agents, distant_residents;
    uint64_t total_population;
    double min_separation_m; /* Swept along-corridor distance. Zero without a pair. */
    uint64_t collision_count, schedule_arrivals, avoidance_maneuvers;
    uint64_t promotions, demotions, conservation_errors;
    uint32_t fault_flags;
    bool passed;
    uint64_t digest;
};

/* Supply disjoint objects. Invalid input clears a non-null out and leaves ws
 * untouched. A valid run overwrites only the first active_agent_count entries
 * and reports its measurements even when it fails qualification. */
bool znq_run_city_scale(const struct znq_city_cfg *cfg,
                        struct znq_city_workspace *ws, struct znq_city_report *out);

#endif
