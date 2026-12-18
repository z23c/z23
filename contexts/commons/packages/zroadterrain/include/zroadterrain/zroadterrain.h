/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROADTERRAIN_H
#define ZROADTERRAIN_H

#include "zcontract/zcontract.h"

typedef struct {
    const double *height;
    size_t count, width, height_count;
    double cell_size_m;
} zrt_grid;

typedef struct {
    double max_grade, max_cut_m, max_fill_m;
    double road_half_w, bank_rad, blend_w;
} zrt_options;

typedef enum { ZRT_GRADE, ZRT_BRIDGE, ZRT_TUNNEL } zrt_tag;
typedef enum {
    ZRT_NATURAL, ZRT_SHOULDER, ZRT_ROADBED, ZRT_BRIDGE_SHADOW, ZRT_TUNNEL_OVERBURDEN
} zrt_surface;

typedef struct {
    double cut_m3, fill_m3;
} zrt_earthwork;

typedef struct {
    double run_m, start_m, end_m, grade;
    double entry_half_m, exit_half_m, before_grade, after_grade;
    zrt_tag tag;
    zrt_earthwork earthwork;
} zrt_segment;

/* X and Z are horizontal metres. Y is checked for finiteness and the grid
 * supplies elevations. A 2D alignment uses Y = 0. One result per point pair.
 * An error leaves all outputs untouched. Output and input storage are disjoint. */
enum zcontract_err zrt_solve_profile(zrt_grid grid, const struct zcontract_vec3d *points,
                                     size_t count, zrt_options options,
                                     zrt_segment *segments, size_t capacity,
                                     zrt_earthwork *total);

/* Evaluate a solved segment at fraction 0 through 1 of its horizontal run. */
double zrt_segment_elevation(const zrt_segment *segment, double fraction);

/* Use the same grid, points, options and segments as in the solve. Destination
 * heights and mask each need width * height_count entries. An error leaves both
 * outputs untouched. Output and input storage are disjoint. */
enum zcontract_err zrt_conform_terrain(zrt_grid grid, const struct zcontract_vec3d *points,
                                       size_t count, zrt_options options,
                                       const zrt_segment *segments, size_t segment_count,
                                       double *destination, size_t destination_count,
                                       uint8_t *surface_mask, size_t mask_count);

#endif
