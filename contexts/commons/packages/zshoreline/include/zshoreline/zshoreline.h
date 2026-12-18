/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSHORELINE_H
#define ZSHORELINE_H

#include <zcontract/zcontract.h>

typedef struct { double x, z; } zsh_xz;

typedef struct {
    const double *heights_m;
    size_t width, height, count;
    double cell_size_m, sea_level_m;
    zsh_xz origin_m;
} zsh_terrain;

typedef struct {
    double signed_dist_m;
    double nx, nz; /* Unit horizontal normal toward land, or zero if undefined. */
} zsh_cell;

typedef struct {
    zsh_terrain terrain;
    const size_t *contour_index;
} zsh_coast;

typedef struct {
    double height_m, period_s;
    zsh_xz offshore; /* Points toward the incoming swell's source. */
} zsh_wave;

typedef struct {
    double bed_y_m, depth_m;
    zsh_cell coast;
    double phase_speed_m_s, wave_height_m; /* Height after depth-limited breaking. */
    bool breaking;
    double runup_m; /* Instantaneous vertical reach above mean sea level. */
    double wet_sand_factor, foam_coverage;
    zsh_xz swash_velocity_xz;
    double transmittance_rgb[3], color_rgb[3]; /* Linear RGB. */
} zsh_sample;

/* Row-major nodes, at least three per axis. Provide width*height elements in
 * each of the three arrays. All input and output storage must be disjoint.
 * Keep the terrain and contour index alive and immutable while querying.
 * A tile without a contour uses its diagonal length as the distance magnitude.
 * Errors leave the descriptor, cells and index unchanged. */
enum zcontract_err zsh_build_coast(const zsh_terrain *terrain,
                                  zsh_cell *cells, size_t cell_count,
                                  size_t *contour_index, size_t index_count,
                                  zsh_coast *out);

/* Coordinates are within the closed terrain rectangle. Pass only a coast
 * returned by a successful build. Errors leave the sample unchanged. */
enum zcontract_err zsh_eval_point(const zsh_coast *coast, double x, double z,
                                 double time_s, const zsh_wave *wave,
                                 zsh_sample *out);

#endif
