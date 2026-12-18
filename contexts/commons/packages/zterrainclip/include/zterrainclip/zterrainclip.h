/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTERRAINCLIP_H
#define ZTERRAINCLIP_H

#include <zcontract/zcontract.h>

#define ZTERRAINCLIP_MAX_LEVELS 12u
#define ZTERRAINCLIP_MAX_BLOCKS (6u * ZTERRAINCLIP_MAX_LEVELS)
#define ZTERRAINCLIP_MAX_GRID 4095u

typedef double (*zterrainclip_height_fn)(double x, double z, void *ctx);

struct zterrainclip_config {
    unsigned grid_size, level_count;
    double base_spacing;
};

struct zterrainclip_sample {
    double height;
    struct zcontract_vec3d normal;
};

struct zterrainclip_level {
    int64_t origin_x, origin_z;
    double spacing, min_height, max_height;
};

/* Initialize through zterrainclip_init. Treat fields as read-only thereafter. */
struct zterrainclip {
    struct zterrainclip_config config;
    struct zterrainclip_level levels[ZTERRAINCLIP_MAX_LEVELS];
    struct zcontract_vec3d camera;
    struct zterrainclip_sample *resident;
    zterrainclip_height_fn height;
    void *context;
};

struct zterrainclip_updates {
    size_t samples_updated;
    unsigned full_rebuilds, ring_shifts;
};

struct zterrainclip_surface {
    double height, alpha;
    struct zcontract_vec3d normal;
    unsigned level;
};

struct zterrainclip_plane {
    double x, y, z, offset;
};

struct zterrainclip_frustum {
    struct zterrainclip_plane planes[6];
    unsigned count;
};

struct zterrainclip_block {
    unsigned level, x0, z0, x1, z1;
};

struct zterrainclip_visibility {
    size_t total_blocks, visible_blocks;
};

struct zterrainclip_vertex {
    struct zcontract_vec3f position, normal;
    float alpha;
};

/* Resident and scratch capacities count samples. Scratch is needed during
 * init/update only and may change if the callback supplies an invalid height.
 * Input and output ranges accessed by the operation must be disjoint. */
enum zcontract_err zterrainclip_storage(struct zterrainclip_config config, size_t *samples);
enum zcontract_err zterrainclip_init(
    struct zterrainclip *clip, struct zterrainclip_config config,
    struct zcontract_vec3d camera, zterrainclip_height_fn height, void *context,
    struct zterrainclip_sample *resident, size_t resident_count,
    struct zterrainclip_sample *scratch, size_t scratch_count,
    struct zterrainclip_updates *updates);
enum zcontract_err zterrainclip_update(
    struct zterrainclip *clip, struct zcontract_vec3d camera,
    struct zterrainclip_sample *scratch, size_t scratch_count,
    struct zterrainclip_updates *updates);

/* Grid sample coordinates are local to the level origin, in [0, N-1]. */
enum zcontract_err zterrainclip_grid_sample(const struct zterrainclip *clip, unsigned level,
                                           unsigned x, unsigned z,
                                           struct zterrainclip_surface *out);

/* Vertical intersection with the finest available rendered triangles. */
enum zcontract_err zterrainclip_sample_height(const struct zterrainclip *clip, double x, double z,
                                              struct zterrainclip_surface *out);

/* Plane normals point inward. Planes and output positions use camera-relative
 * X/Z and world Y. A null frustum disables culling. Block ends are inclusive
 * vertex coordinates. Allocate (x1-x0+1)*(z1-z0+1) vertices and at most
 * 6*(x1-x0)*(z1-z0) indices for extraction. */
enum zcontract_err zterrainclip_blocks(
    const struct zterrainclip *clip, const struct zterrainclip_frustum *frustum,
    struct zterrainclip_block *blocks, size_t capacity, struct zterrainclip_visibility *out);
enum zcontract_err zterrainclip_extract(
    const struct zterrainclip *clip, struct zterrainclip_block block,
    struct zterrainclip_vertex *vertices, size_t vertex_capacity,
    uint32_t *indices, size_t index_capacity, size_t *index_count);

#endif
