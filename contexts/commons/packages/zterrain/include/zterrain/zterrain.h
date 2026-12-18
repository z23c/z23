// SPDX-License-Identifier: Apache-2.0
#ifndef ZTERRAIN_H
#define ZTERRAIN_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    double x, y, z;
} ztr_vec;
typedef struct {
    double *height;
    size_t count, n;
    double cell;
} ztr_grid;
typedef struct {
    double low, high;
} ztr_bounds;
typedef struct {
    ztr_grid grid;
    ztr_bounds *nodes;
    size_t count;
} ztr_tree;
typedef struct {
    size_t x, z, span;
    ztr_bounds bounds;
} ztr_patch;
typedef struct {
    ztr_vec normal;
    double offset;
} ztr_plane;
typedef struct {
    ztr_vec eye;
    double range, detail;
    const ztr_plane *planes;
    size_t plane_count;
} ztr_camera;
typedef enum { ZTR_CLIFF, ZTR_GRASS, ZTR_SAND, ZTR_SNOW } ztr_biome;
typedef struct {
    double height, slope;
    ztr_vec normal;
    ztr_biome biome;
} ztr_surface;
typedef struct {
    double t;
    ztr_vec point;
} ztr_hit;

// Row-major (2^k + 1)^2 samples, 3 through 4097 per side. Coordinates in metres.
bool ztr_valid(ztr_grid g);
bool ztr_finite(ztr_grid g);
bool ztr_generate(ztr_grid g, uint32_t seed, unsigned octaves, double relief);
bool ztr_erode(ztr_grid g, uint32_t seed, size_t droplets);
uint64_t ztr_digest(ztr_grid g);
bool ztr_height(ztr_grid g, double x, double z, double *height);
bool ztr_sample(ztr_grid g, double x, double z, ztr_surface *surface);

// Rebuild after any height mutation. Keep both buffers alive and immutable during queries.
size_t ztr_node_count(size_t n);
bool ztr_build(ztr_tree *tree, ztr_grid g, ztr_bounds *nodes, size_t capacity);
bool ztr_select(const ztr_tree *tree, ztr_camera camera, ztr_patch *out, size_t capacity,
                size_t *written);
// Each patch has 2x2 cells. Evaluate the factor independently at each shared vertex.
double ztr_morph_factor(ztr_grid g, ztr_camera camera, size_t span, size_t x, size_t z);
bool ztr_cdlod_morph_vertex(ztr_grid g, size_t x, size_t z, size_t step, double m, ztr_vec *vertex);
// First contact on origin + t * direction for 0 <= t <= limit.
bool ztr_raycast(const ztr_tree *tree, ztr_vec origin, ztr_vec direction, double limit,
                 ztr_hit *hit);
#endif
