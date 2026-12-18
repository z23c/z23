/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZAIPATH_H
#define ZAIPATH_H

#include <stdbool.h>
#include <stdint.h>

/* Row-major cells, zero for walls. Dimensions 1..128, up to 4096 cells. */
struct zap_grid {
    uint32_t width, height;
    const uint8_t *cost_cells;
    bool allow_diagonal;
};

struct zap_coord {
    uint16_t x, y;
};

struct zap_result {
    bool found;
    uint32_t path_len;
    uint32_t total_cost;
    uint32_t nodes_expanded;
};

/* Inclusive path. Entry costs are 10 or 14 times the destination weight. */
bool zap_astar(const struct zap_grid *grid, struct zap_coord start,
               struct zap_coord goal, struct zap_coord *out_path,
               uint32_t path_cap, struct zap_result *out_res);

/* Cost to the nearest goal, UINT32_MAX for walls and unreachable cells. */
bool zap_dijkstra_field(const struct zap_grid *grid, const struct zap_coord *goals,
                        uint32_t goal_count, uint32_t *out_cost_field);

/* Geometric visibility between cell centers. Supports in-place smoothing. */
bool zap_smooth_path(const struct zap_grid *grid, const struct zap_coord *in_path,
                     uint32_t in_len, struct zap_coord *out_path,
                     uint32_t out_cap, uint32_t *out_len);

#endif
