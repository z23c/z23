/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSCATTER_H
#define ZSCATTER_H

#include "zcontract/zcontract.h"

enum { ZSC_MAX_LAYERS = 8, ZSC_MAX_CELLS = 16384 };

typedef struct {
    double height_y, slope_deg, moisture, water_depth;
    uint32_t biome_id, exclusion_mask;
    /* Optional upward normal. Leave zero to use world up. */
    struct zcontract_vec3d normal;
} zsc_surface;

typedef bool (*zsc_surface_fn)(double x, double z, zsc_surface *sample, void *ctx);

typedef struct {
    uint32_t species_id;
    /* The exclusion radius may be at most twice the minimum spacing. */
    double min_spacing_m, exclusion_radius_m;
    double min_altitude, max_altitude;
    double min_slope_deg, max_slope_deg;
    double min_moisture, max_moisture;
    /* Bit n admits biome n. Zero admits any biome. */
    uint64_t biome_mask;
    double scale_min, scale_max;
    double normal_blend;
    bool aquatic;
} zsc_layer;

typedef struct {
    int32_t tile_x, tile_z;
    double tile_size_m;
    uint64_t world_seed;
    const zsc_layer *layers;
    size_t layer_count;
    zsc_surface_fn surface;
    void *surface_ctx;
} zsc_tile;

typedef struct {
    struct zcontract_vec3d pos_xyz, up;
    double yaw_rad, scale;
    uint64_t instance_id;
    uint32_t species_id;
} zsc_instance;

typedef struct {
    size_t written, total;
} zsc_counts;

/* Supply disjoint output and scratch arrays of capacity entries and a separate
 * counts object. Both array pointers are required even for a count-only call.
 * Layers have distinct species IDs and are ordered by decreasing priority.
 * The callback may repeat queries and must cover the tile and its halo. Its results
 * must depend only on world coordinates and fixed context. For seamless tiles,
 * use the same tile size, seed, layers and surface throughout the world.
 *
 * On OK or CAPACITY, writes the deterministic prefix and reports its length
 * and the uncapped total. All other returns preserve output and counts.
 * Capacity bounds output storage. Counting evaluates the tile and its halo,
 * with at most ZSC_MAX_CELLS candidate cells across all layers. Larger
 * queries return OUT_OF_RANGE.
 * Scratch contents are unspecified after the call. */
enum zcontract_err zsc_scatter_tile(const zsc_tile *tile, zsc_instance *out,
                                   size_t capacity, zsc_instance *scratch,
                                   zsc_counts *counts);

#endif
