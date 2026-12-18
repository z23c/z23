/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVKRAY_H
#define ZVKRAY_H

#include <zcontract/zcontract.h>

struct zvkr_aabb { double lo[3], hi[3]; };

/* Preorder. For a branch, the left child follows the node and right names
 * the right child. Escape names the first node outside this subtree. */
struct zvkr_bvh_node {
    struct zvkr_aabb bounds;
    uint32_t right, escape, start, count;
};

struct zvkr_blas {
    const float *xyz;
    const uint32_t *indices;
    struct zvkr_bvh_node *nodes;
    const uint32_t *prim_order;
    uint32_t vertex_count, tri_count, node_count, leaf_count, max_depth;
    double sah_cost;
    size_t build_bytes, compacted_bytes;
};

/* Scratch holds tri_count words. All full input and output ranges must
 * be disjoint. On error every output, including scratch, is unchanged. */
enum zcontract_err zvkr_blas_build(struct zvkr_blas *out,
    const float *xyz, uint32_t vertex_count, const uint32_t *indices, uint32_t tri_count,
    struct zvkr_bvh_node *nodes, uint32_t node_capacity, uint32_t *prim_order,
    uint32_t order_capacity, uint32_t *scratch, uint32_t scratch_capacity);

/* Modify the original vertex array before refit. Keep indices and topology
 * fixed. Rebuild any dependent TLAS before tracing. */
enum zcontract_err zvkr_blas_refit(struct zvkr_blas *blas);
size_t zvkr_blas_compact_bytes(const struct zvkr_blas *blas);

enum zvkr_instance_flag {
    ZVKR_CULL_DISABLE = 1, ZVKR_FLIP_FACING = 2,
    ZVKR_FORCE_OPAQUE = 4, ZVKR_FORCE_NON_OPAQUE = 8
};

struct zvkr_instance {
    uint32_t blas_index;
    float xform[12];
    uint32_t custom_index, sbt_record_offset;
    uint8_t mask, flags;
};

struct zvkr_instance_cache {
    struct zvkr_aabb bounds;
    long double inverse[12], world_anchor[3];
};

struct zvkr_tlas {
    const struct zvkr_instance *instances;
    const struct zvkr_instance_cache *cache;
    const struct zvkr_blas *blases;
    const struct zvkr_bvh_node *nodes;
    const uint32_t *instance_order;
    uint32_t instance_count, blas_count, active_count, node_count, leaf_count, max_depth;
    double sah_cost;
};

/* Nodes hold twice instance_count entries. Cache, order and scratch each
 * hold instance_count entries. Mask zero excludes an instance from the tree. */
enum zcontract_err zvkr_tlas_build(struct zvkr_tlas *out,
    const struct zvkr_blas *blases, uint32_t blas_count,
    const struct zvkr_instance *instances, uint32_t instance_count,
    struct zvkr_instance_cache *cache, uint32_t cache_capacity,
    struct zvkr_bvh_node *nodes, uint32_t node_capacity, uint32_t *instance_order,
    uint32_t order_capacity, uint32_t *scratch, uint32_t scratch_capacity);

enum zvkr_ray_flag { ZVKR_CULL_FRONT = 1, ZVKR_CULL_BACK = 2 };
struct zvkr_ray {
    double origin[3], dir[3], t_min, t_max;
    uint8_t cull_mask, flags;
};
struct zvkr_hit {
    double t, u, v;
    uint32_t instance_index, primitive_index;
    bool hit;
};

/* Use descriptors, topology and order arrays from successful builds without
 * caller edits. The input direction defines t. Endpoints are inclusive. Ties select
 * the lowest instance index and then the lowest original primitive index.
 * Successful misses zero the result. Errors leave it unchanged. */
enum zcontract_err zvkr_trace_closest(const struct zvkr_tlas *tlas,
    const struct zvkr_ray *ray, struct zvkr_hit *out);
enum zcontract_err zvkr_trace_any_hit(const struct zvkr_tlas *tlas,
    const struct zvkr_ray *ray, bool *out);

struct zvkr_sbt_props {
    uint64_t handle_size, handle_alignment, base_alignment, max_stride;
};
enum zvkr_sbt_kind { ZVKR_RAYGEN, ZVKR_MISS, ZVKR_HITGROUP, ZVKR_CALLABLE, ZVKR_SBT_COUNT };
struct zvkr_sbt_records { uint64_t count, inline_bytes; };
struct zvkr_sbt_region { uint64_t offset, stride, size; };
struct zvkr_sbt_layout {
    struct zvkr_sbt_region regions[ZVKR_SBT_COUNT];
    uint64_t total_size;
};

/* One ray generation record is required. Empty optional regions are zero. */
enum zcontract_err zvkr_sbt_plan(const struct zvkr_sbt_props *props,
    const struct zvkr_sbt_records records[ZVKR_SBT_COUNT], struct zvkr_sbt_layout *out);
/* FNV-1a-64 of each region's offset, stride and size, then total_size;
 * each field is encoded as 8 little-endian bytes. NULL returns zero. */
uint64_t zvkr_scene_digest(const struct zvkr_sbt_layout *layout);

#endif
