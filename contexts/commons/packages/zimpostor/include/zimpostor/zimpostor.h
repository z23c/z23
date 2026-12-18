/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIMPOSTOR_H
#define ZIMPOSTOR_H

#include <zcollision/zcollision.h>
#include <zcontract/zcontract.h>
#include <zinstancing/zinstancing.h>
#include <zmaterial/zmaterial.h>

#define ZIMP_MAX_GRID 32
#define ZIMP_MAX_TILE_SIDE 128

typedef enum { HEMI_OCTAHEDRON, FULL_OCTAHEDRON } zimp_mapping;
typedef struct { double u, v; } zimp_oct;
typedef struct { zimp_mapping mapping; unsigned grid; } zimp_grid;
typedef struct { unsigned frame[3]; double weight[3]; } zimp_views;

/* Coordinates are in [-1,1]. The full map identifies mirrored boundary
 * coordinates. The hemisphere accepts y >= 0 including the horizon.
 * All API errors leave caller storage intact. */
enum zcontract_err zimp_dir_to_oct(zimp_mapping mapping, struct zcontract_vec3d dir,
                                   zimp_oct *out);
enum zcontract_err zimp_oct_to_dir(zimp_mapping mapping, zimp_oct oct,
                                   struct zcontract_vec3d *out);
enum zcontract_err zimp_select_views(zimp_grid grid, struct zcontract_vec3d dir,
                                     zimp_views *out);

typedef enum { ZIMP_BUILDING, ZIMP_CONIFER } zimp_shape;
typedef struct {
    zimp_shape shape;
    struct zcol_sphere bounds;
    struct zcol_vec3 half_extents; /* centered on bounds.center, in metres */
    zmat_pbr surface; /* linear base color and opacity */
    zmat_pbr trunk; /* linear base color and opacity, for conifers */
} zimp_proxy;

typedef struct { zimp_grid views; unsigned tile_side; } zimp_atlas_layout;
typedef struct {
    uint8_t albedo[3], alpha, normal_oct[2];
    uint16_t depth;
} zimp_texel;

/* Allocate grid² * tile_side² texels. Frames and texels within frames are
 * row-major, with increasing rows along the capture up vector. Normal axes
 * are world-aligned at bake time. Depth runs from the rear (0) to the front
 * (65535) of the bound. Storage ranges must be disjoint. */
enum zcontract_err zimp_bake_atlas(zimp_atlas_layout layout, const zimp_proxy *proxy,
                                   zimp_texel *texels, size_t capacity);

typedef struct {
    struct zcontract_vec3d view, light; /* directions toward camera and light */
    struct zcontract_vec3d point; /* billboard offset from center, each component in [-2,2] radii */
} zimp_sample;
typedef struct {
    double radiance[3]; /* premultiplied linear RGB, unit sunlight */
    double alpha;
    double depth; /* premultiplied signed offset toward camera, in radii */
} zimp_shaded;

/* Use the bake axes for view, light and point. For rotated instances, bring
 * all three into object space. Transparent samples return zero depth.
 * The atlas is read-only and must correspond to layout. */
enum zcontract_err zimp_sample_shade(zimp_atlas_layout layout, const zimp_texel *texels,
                                     size_t capacity, const zimp_sample *sample,
                                     zimp_shaded *out);

typedef struct {
    struct zcontract_vec3d right, up, forward; /* forward points toward camera */
    double diameter_pixels, impostor_weight;
    zins_draw_indirect draw;
} zimp_billboard;

/* Camera and focal-length conventions match the instancing view (+Z).
 * Fade distances are radial center distances in metres. Quad geometry
 * supplies the index location of a two-triangle billboard. */
enum zcontract_err zimp_make_billboard(zins_sphere bounds, const zins_view *camera,
                                       double fade_near, double fade_far,
                                       zins_geometry quad, uint32_t instance,
                                       zimp_billboard *out);

#endif
