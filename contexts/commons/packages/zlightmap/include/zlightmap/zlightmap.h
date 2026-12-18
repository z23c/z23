/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIGHTMAP_H
#define ZLIGHTMAP_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef struct {
    double x, y, z;
} zlm_vec;
typedef struct {
    zlm_vec pos, normal;
    double u, v;
} zlm_vertex;
typedef struct {
    zlm_vertex vertex[3];
    zlm_vec albedo, emission;
} zlm_triangle;
typedef struct {
    const zlm_triangle *triangles;
    size_t count;
} zlm_scene;
/* Half-open atlas coordinates. All buffers are dense, row-major, tile-local. */
typedef struct {
    uint32_t width, height, x0, y0, x1, y1;
} zlm_tile;
typedef struct {
    zlm_vec pos, geometric, normal, albedo;
    size_t primitive;
    uint32_t coverage;
} zlm_texel;
typedef struct {
    uint64_t rgb[3];
    uint32_t sample_count;
} zlm_sum;
typedef struct {
    zlm_tile tile;
    zlm_sum *data;
    size_t capacity;
} zlm_buffer;
typedef struct {
    uint64_t world_seed;
    uint32_t first, end, bounces;
} zlm_job;
typedef struct {
    zlm_vec rgb;
    uint32_t valid;
} zlm_pixel;

bool zlm_rasterize(zlm_scene scene, zlm_tile tile, zlm_texel *out, size_t capacity);
/* Overwrites output. Zero bounces includes direct illumination. */
bool zlm_bake(zlm_scene scene, zlm_job job, zlm_buffer out);
/* Add a contained tile into a zero-initialized or previously merged buffer. */
bool zlm_merge(zlm_buffer dst, zlm_buffer src);
bool zlm_resolve(zlm_buffer src, zlm_pixel *out, size_t capacity);
bool zlm_dilate_gutters(zlm_tile tile, zlm_pixel *pixels, size_t capacity, uint32_t gutter_px);
uint64_t zlm_digest(zlm_buffer src);

/* Y up, metres. Two-sided visibility and short-range clearance, front first.
   Front access counts direct upper sky rays. Front bounce is diffuse RGB returned by
   secondary paths under a unit white sky, excluding direct sky. */
typedef struct {
    double visibility[2], clearance[2], access;
    zlm_vec bounce;
} zlm_transfer;
typedef struct {
    uint32_t samples, seed, hops;
    double range, epsilon;
} zlm_probe;
bool zlm_hemisphere(zlm_scene scene, zlm_vec point, zlm_vec normal,
                    zlm_probe probe, zlm_transfer *out);

typedef struct {
    double x, z, width, depth, ground;
    uint32_t size, samples;
} zlm_plate;
typedef struct {
    double pencil, halo, mx, mz;
} zlm_contact;
/* Separate caller buffers, both capacities in pixels. RGBA8, X fastest. */
bool zlm_contact_bake(zlm_scene scene, zlm_plate plate, zlm_contact *scratch,
                      size_t capacity, uint8_t *rgba, size_t pixels);
#endif
