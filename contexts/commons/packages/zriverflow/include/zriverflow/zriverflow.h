/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRIVERFLOW_H
#define ZRIVERFLOW_H

#include "zcontract/zcontract.h"

#define ZRF_NONE SIZE_MAX

typedef struct {
    const double *height_m;
    size_t height_count, width, height;
    double cell_size_m, rainfall_m_per_s;
    int64_t channel_threshold; /* Minimum number of contributing cells, inclusive. */
} zrf_grid;

typedef struct {
    double filled_m;
    size_t downstream, accumulation, node;
    uint8_t strahler;
} zrf_cell;

enum zrf_node_flags {
    ZRF_SPRING = 1u,
    ZRF_CONFLUENCE = 2u,
    ZRF_WATERFALL = 4u,
    ZRF_OUTLET = 8u
};

typedef struct {
    size_t cell, downstream, incoming; /* Downstream node index or ZRF_NONE. */
    double discharge_m3_s, local_m3_s;
    double bed_m, surface_m, width_m;
    uint8_t strahler, flags;
} zrf_node;

typedef struct {
    size_t upstream, downstream;
    double length_m, discharge_m3_s;
    double width_m, depth_m, speed_m_s, slope, foam_factor;
} zrf_reach;

typedef struct {
    zrf_cell *cells;
    zrf_node *nodes;
    zrf_reach *reaches;
    size_t cell_capacity, node_capacity, reach_capacity;
    size_t *heap, *order;
    size_t scratch_capacity; /* Each scratch array has this capacity. */
} zrf_storage;

typedef struct {
    zrf_grid grid;
    const zrf_cell *cells;
    const zrf_node *nodes;
    const zrf_reach *reaches;
    size_t node_count, reach_count;
} zrf_network;

typedef struct {
    bool in_channel;
    double water_surface_y, bed_y, water_depth, vx, vz, slope, foam_factor;
} zrf_flow;

/* Each array requires width * height entries. Buffers and descriptors are
 * disjoint. Errors leave all buffers and the output unchanged. */
enum zcontract_err zrf_build(zrf_grid grid, zrf_storage storage, zrf_network *out);

/* Use an unmodified network from a successful build. Keep its cells, nodes,
 * reaches and original heights alive and immutable. Scratch can be reused.
 * The carved output is disjoint from the network and its backing arrays. */
enum zcontract_err zrf_carve_terrain(const zrf_network *network, double *carved,
                                   size_t capacity);

/* Sample in metres at a row-major grid with its first cell centered at (0,0).
 * Dry samples have zero-valued flow fields. On error, *out is unchanged. */
enum zcontract_err zrf_sample_flow(const zrf_network *network, double x, double z,
                                 zrf_flow *out);

#endif
