/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCROWDSIM_H
#define ZCROWDSIM_H

#include <stddef.h>

typedef struct { double x, y; } zcrowdsim_vec;
typedef struct {
    zcrowdsim_vec position, velocity, preferred;
    double radius, max_speed;
} zcrowdsim_agent;
typedef struct { zcrowdsim_vec a, b; } zcrowdsim_wall;
typedef struct { zcrowdsim_vec normal; double offset; } zcrowdsim_plane;
typedef struct {
    double dt, horizon, neighbor_radius;
} zcrowdsim_config;
typedef struct {
    zcrowdsim_vec *next;
    size_t next_capacity;
    zcrowdsim_plane *planes;
    size_t plane_capacity;
} zcrowdsim_workspace;
typedef struct {
    double min_distance, min_clearance;
    size_t stalled, fallbacks, completed;
} zcrowdsim_stats;

bool zcrowdsim_run(zcrowdsim_agent *agents, size_t count,
                   const zcrowdsim_wall *walls, size_t wall_count,
                   zcrowdsim_config config, size_t steps,
                   zcrowdsim_workspace workspace, zcrowdsim_stats *stats);

#endif
