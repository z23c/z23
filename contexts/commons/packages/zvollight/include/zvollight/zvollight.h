/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVOLLIGHT_H
#define ZVOLLIGHT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zvl_vec3;
typedef struct { float rgb[3], a; } zvl_rgba;

typedef struct {
    uint32_t nx, ny, nz;
    zvl_vec3 origin, right, up, forward;
    float tan_half_x, tan_half_y, near_z, far_z;
} zvl_grid;

typedef struct {
    float density, albedo[3];
} zvl_medium;

typedef struct {
    zvl_medium medium;
    float base_height, falloff;
} zvl_height_fog;

typedef struct {
    zvl_vec3 center;
    float radius;
    zvl_medium medium;
} zvl_fog_volume;

typedef enum { ZVL_DIRECTIONAL, ZVL_POINT, ZVL_SPOT } zvl_light_type;

typedef struct {
    zvl_light_type type;
    float rgb[3];
    zvl_vec3 position, direction; /* Direction of light travel, unit length. */
    float range, inner_cos, outer_cos;
} zvl_light;

/* to_light is unit length. Directional lights pass INFINITY for distance. */
typedef float (*zvl_visibility_fn)(void *user, size_t light_index,
                                   zvl_vec3 world, zvl_vec3 to_light,
                                   double distance);

typedef struct {
    zvl_height_fog height_fog;
    const zvl_fog_volume *volumes;
    size_t volume_count;
    const zvl_light *lights;
    size_t light_count;
    float anisotropy;
    zvl_visibility_fn visibility;
    void *visibility_user;
} zvl_scene;

typedef struct {
    const zvl_rgba *cells;
    size_t capacity;
    zvl_grid grid;
} zvl_history;

typedef struct {
    zvl_rgba *raw, *filtered, *integrated;
    size_t raw_capacity, filtered_capacity, integrated_capacity;
} zvl_frame_buffers;

/* Sizes in elements. X varies fastest, then Y, then Z. */
bool zvl_grid_sizes(const zvl_grid *grid, size_t *cells, size_t *integrated);

/* Continuous coordinates measured from cell edges, with centers at i + 0.5.
 * x and y increase along right and up. z increases along forward. */
bool zvl_froxel_to_world(const zvl_grid *grid, zvl_vec3 froxel, zvl_vec3 *world);
bool zvl_world_to_froxel(const zvl_grid *grid, zvl_vec3 world, zvl_vec3 *froxel);

/* cos_theta = dot(camera-to-sample, sample-to-light). */
bool zvl_phase_hg(double cos_theta, double g, double *phase);

/* Slice RGB is the source per world unit and its A is extinction.
 * Accumulator RGB is integrated radiance and its A is transmittance. */
bool zvl_integrate_segment(zvl_rgba *accum, zvl_rgba slice, double distance);

/* alpha is the weight of the current frame, in [0, 1]. NULL history resets it.
 * Save filtered and grid for the next frame. All active array ranges must be
 * disjoint from each other and from descriptors and scene inputs. On failure,
 * discard frame outputs. Integrated samples start at near_z at index zero
 * and end at far_z at index nz. */
bool zvl_step_frame(const zvl_grid *grid, const zvl_scene *scene, uint32_t frame,
                    const zvl_history *history, float alpha,
                    zvl_frame_buffers buffers);

/* u/v are normalized viewport coordinates (v increases up); view_z is positive
 * camera-forward depth for in-frustum points. Finite inputs clamp to the grid. */
bool zvl_sample_volume(const zvl_grid *grid, const zvl_rgba *integrated,
                       size_t capacity, double u, double v, double view_z,
                       zvl_rgba *sample);

#endif
