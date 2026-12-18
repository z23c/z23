/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVKMESH_H
#define ZVKMESH_H

#include <zcontract/zcontract.h>

#define ZVKMS_MAX_VERTS 64u
#define ZVKMS_MAX_PRIMS 124u
#define ZVKMS_TASK_LANES 32u
#define ZVKMS_HIZ_LEVELS 32u
#define ZVKMS_TWO_SIDED 1u
#define ZVKMS_MAX_MESHLETS 0xffffffu

struct zvkm_meshlet {
    uint32_t vertex_count, primitive_count, flags;
    float vertices[ZVKMS_MAX_VERTS][3];
    uint8_t indices[ZVKMS_MAX_PRIMS][3];
    float center[3], radius;
    float cone_axis[3], cone_cutoff, cone_apex[3];
    float vertex_min[3], vertex_max[3];
    uint16_t unorm_vertices[ZVKMS_MAX_VERTS][3];
    /* Three local six-bit indices in bits 0..17, first index least significant. */
    uint32_t packed_indices[ZVKMS_MAX_PRIMS];
};

struct zvkm_camera {
    /* Row-major, world to clip, depth in [0,w], viewport Y increases down. */
    float view_proj[16];
    float position[3];
    uint32_t width, height;
};

struct zvkm_hiz_level {
    size_t offset;
    uint32_t width, height;
};

struct zvkm_hiz_pyramid {
    const float *storage;
    size_t texel_count;
    uint32_t level_count;
    struct zvkm_hiz_level levels[ZVKMS_HIZ_LEVELS];
};

struct zvkm_task_payload {
    uint32_t count;
    uint32_t meshlet_ids[ZVKMS_TASK_LANES];
};

struct zvkm_indirect_cmd {
    uint32_t group_count_x, group_count_y, group_count_z;
};
static_assert(sizeof(struct zvkm_indirect_cmd) == 12);
static_assert(offsetof(struct zvkm_indirect_cmd, group_count_y) == 4);
static_assert(offsetof(struct zvkm_indirect_cmd, group_count_z) == 8);

struct zvkm_cull_stats {
    uint32_t tested, frustum_culled, cone_culled, hiz_culled, emitted;
};

/* Meshlets and their bounds form an immutable snapshot after construction.
 * All APIs leave outputs untouched on errors. Input and output spans must
 * be disjoint. Capacities count typed elements. */
enum zcontract_err zvkm_compute_meshlet_bounds(
    const float (*vertices)[3], uint32_t vertex_count,
    const uint8_t (*indices)[3], uint32_t primitive_count, uint32_t flags,
    struct zvkm_meshlet *out);

/* Supply one payload slot per indirect X group. A null pyramid skips Hi-Z.
 * A pyramid must contain opaque depth from the same matrix and viewport. */
enum zcontract_err zvkm_task_dispatch(
    const struct zvkm_meshlet *meshlets, uint32_t meshlet_count,
    const struct zvkm_camera *camera, const struct zvkm_hiz_pyramid *hiz,
    struct zvkm_task_payload *payloads, size_t payload_capacity,
    struct zvkm_indirect_cmd *cmd, struct zvkm_cull_stats *stats);

/* Clear to ID 0 and depth 1, or composite onto an existing matching frame.
 * A null payload array with zero groups draws all meshlets in input order. */
enum zcontract_err zvkm_mesh_shade_visbuf(
    const struct zvkm_meshlet *meshlets, uint32_t meshlet_count,
    const struct zvkm_task_payload *payloads, uint32_t group_count,
    const float mvp[16], uint32_t width, uint32_t height,
    uint32_t *visbuf, float *depthbuf, size_t pixel_capacity);

/* Returns 0 for zero dimensions or unrepresentable storage requirements. */
size_t zvkm_hiz_storage_size(uint32_t width, uint32_t height);
enum zcontract_err zvkm_hiz_build(const float *depthbuf, uint32_t width,
    uint32_t height, float *storage, size_t storage_capacity,
    struct zvkm_hiz_pyramid *out);

/* FNV-1a-64 over LE dimensions, then LE visibility ID and rounded UNORM24
 * depth (in four bytes) for each pixel in row-major order. */
enum zcontract_err zvkm_visbuf_digest(const uint32_t *visbuf,
    const float *depthbuf, uint32_t width, uint32_t height, uint64_t *out);

#endif
