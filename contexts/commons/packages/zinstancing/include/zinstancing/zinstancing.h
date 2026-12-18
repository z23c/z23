// SPDX-License-Identifier: Apache-2.0
#ifndef ZINSTANCING_H
#define ZINSTANCING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { float x, y, z, radius; } zins_sphere;
typedef struct { float x, y, z, d; } zins_plane;
typedef struct {
    uint32_t index_count, first_index;
    int32_t vertex_offset;
} zins_geometry;
typedef struct {
    uint32_t index_count, instance_count, first_index;
    int32_t vertex_offset;
    uint32_t first_instance;
} zins_draw_indirect;

typedef struct {
    uint32_t count, clusters, meshes, materials;
    const float *x, *y, *z, *radius;
    const uint32_t *mesh_id, *material_id;
    const zins_sphere *cluster_sphere;
    const uint32_t *start; // clusters + 1 offsets, ending at count
    const zins_geometry *geometry; // meshes x 4 LODs
} zins_world;

typedef struct {
    float x, y, z; // camera origin, looks along +Z
    zins_plane plane[6]; // inward, camera relative
    float near_z, focal_pixels, lod_pixels[3]; // descending thresholds
    uint32_t side; // square power-of-two viewport
    const float *hiz; // packed levels starting with full resolution
    size_t samples;
} zins_view;

typedef struct {
    uint32_t capacity, buckets;
    uint32_t *ids;
    struct zins_item { uint32_t id, key; } *items; // capacity scratch entries
    uint32_t *cursor, *draw_key; // buckets each
    zins_draw_indirect *draw; // buckets
    uint32_t visible, draws, clusters_skipped, tested;
    uint64_t authored_triangles, submitted_triangles;
} zins_output;

typedef enum {
    SIM_FULL_60HZ, SIM_REDUCED_15HZ, SIM_PROXY_2HZ, SIM_SLEEP
} zins_tier;

typedef struct {
    float x, y, z, distance[3], margin;
    uint32_t capacity;
    zins_tier *tier; // initialized by caller, updated in place
    uint32_t *ids; // contiguous ranges by tier
    uint32_t start[5];
} zins_sim;

bool zins_build_hiz(float *levels, size_t samples, uint32_t side);
bool zins_cull(const zins_world *world, const zins_view *view, zins_output *out);
bool zins_partition(const zins_world *world, zins_sim *sim);
// SHA3-256 over a successful frame's indexed draw stream and instance IDs.
bool zins_digest(const zins_output *out, uint8_t digest[32]);


// Static IDs [0,fixed) are permuted through order. Mutable IDs [fixed,count)
// are always read directly. Rebuild pages after changing static bounds.
typedef struct {
    zins_sphere sphere;
    float near_distance, far_distance;
    uint32_t mask, family; // family identifies a compatible mesh/material pair
} zins_bound;

typedef struct {
    zins_sphere centers;
    float near_distance, far_distance;
    uint32_t mask;
    float max_radius;
} zins_hull;

typedef struct {
    const zins_bound *bounds;
    const uint32_t *order;
    const zins_hull *pages;
    const zins_geometry *geometry; // four indexed ranges per family
    uint32_t count, fixed, group, families;
} zins_stream;

typedef struct {
    zins_plane plane[6]; // inward unit world planes, zero disables
    float x, y, z, bias;
    float lod[3], far_distance; // ascending distance thresholds
    uint32_t mask;
} zins_pass;

bool zins_bound_valid(zins_bound b);
bool zins_classify(const zins_stream *stream, const zins_pass *pass, zins_output *out);
#endif
