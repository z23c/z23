/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDQUERY_H
#define ZWORLDQUERY_H

#include "zcell/zcell.h"
#include "zcollision/zcollision.h"
#include "zcontract/zcontract.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZWQ_QUERY_CELL_LIMIT UINT64_C(1048576)
#define ZWQ_RAY_CELL_LIMIT UINT64_C(65536)

struct zwq_filter {
    uint64_t required_mask;
    uint64_t excluded_mask;
    uint32_t layer_mask;
};

struct zwq_hit {
    zcontract_handle handle;
    double distance2;
    uint32_t tag;
};

struct zwq_ray_hit {
    zcontract_handle handle;
    float t;
    struct zcol_vec3 hit_point;
    struct zcol_vec3 hit_normal;
    uint32_t tag;
};

struct zwq_plane {
    struct zcol_vec3 normal;
    float offset;
};

/* Inside is dot(normal, point) + offset >= 0 for every plane. The origin is
 * used only to order hits by squared distance to their closest bounds point. */
struct zwq_frustum {
    struct zwq_plane planes[6];
    struct zcol_vec3 origin;
};

struct zwq_entity {
    zcontract_handle handle;
    struct zcol_aabb bounds;
    uint64_t component_mask;
    uint64_t visit_mark;
    zcell_coord cell_min, cell_max;
    uint32_t layer_mask, tag;
    uint32_t first_link, link_count;
    uint32_t handle_next, handle_prev, open_next;
    uint32_t component_next[64], component_prev[64];
    bool active;
};

struct zwq_cell_link {
    zcell_coord cell;
    uint32_t entity;
    uint32_t bucket_next, bucket_prev;
    uint32_t entity_next, open_next;
};

struct zwq_bucket {
    uint32_t head;
};

struct zwq_config {
    double cell_size;
    struct zwq_entity *entities;
    struct zwq_cell_link *links;
    struct zwq_bucket *buckets;
    struct zwq_bucket *handle_buckets;
    size_t entity_capacity, link_capacity;
    size_t bucket_count, handle_bucket_count;
};

typedef struct zwq_index {
    struct zwq_entity *entities;
    struct zwq_cell_link *links;
    struct zwq_bucket *buckets, *handle_buckets;
    uint32_t entity_capacity, link_capacity;
    uint32_t bucket_count, handle_bucket_count;
    uint32_t entity_count, link_count;
    uint32_t open_entity, open_link;
    uint32_t component_head[64], component_count[64];
    double cell_size;
    uint64_t visit_epoch;
    uint32_t magic;
} zwq_index;

struct zwq_entity_info {
    zcontract_handle handle;
    struct zcol_aabb bounds;
    uint64_t component_mask;
    uint32_t layer_mask, tag;
};

/* All arrays must be disjoint from each other, the config and the index.
 * Duplicate handles return ZCONTRACT_DENIED. Unknown handles are stale. */
enum zcontract_err zwq_init(zwq_index *index, const struct zwq_config *config);
uint32_t zwq_entity_count(const zwq_index *index);
bool zwq_contains(const zwq_index *index, zcontract_handle handle);
enum zcontract_err zwq_describe(const zwq_index *index, zcontract_handle handle,
                                struct zwq_entity_info *out);

enum zcontract_err zwq_register(zwq_index *index, zcontract_handle handle,
                                struct zcol_aabb world_bounds,
                                uint64_t component_mask, uint32_t layer_mask,
                                uint32_t tag);
enum zcontract_err zwq_update(zwq_index *index, zcontract_handle handle,
                              struct zcol_aabb world_bounds,
                              uint64_t component_mask, uint32_t layer_mask,
                              uint32_t tag);
enum zcontract_err zwq_remove(zwq_index *index, zcontract_handle handle);

enum zcontract_err zwq_cell_coord(const zwq_index *index,
                                  struct zcol_vec3 point, zcell_coord *out);

/* A nonzero layer_mask accepts an entity when at least one layer bit is shared.
 * Results are the best capacity matches, ordered by (distance2, handle).
 * Component results have distance2 zero and therefore use handle order. */
enum zcontract_err zwq_query_components(zwq_index *index,
                                        struct zwq_filter filter,
                                        struct zwq_hit *out, size_t capacity,
                                        size_t *out_count);
enum zcontract_err zwq_query_aabb(zwq_index *index, struct zcol_aabb box,
                                  struct zwq_filter filter, struct zwq_hit *out,
                                  size_t capacity, size_t *out_count);
enum zcontract_err zwq_query_sphere(zwq_index *index, struct zcol_sphere sphere,
                                    struct zwq_filter filter, struct zwq_hit *out,
                                    size_t capacity, size_t *out_count);
enum zcontract_err zwq_query_nearest(zwq_index *index, struct zcol_vec3 center,
                                     float radius, struct zwq_filter filter,
                                     struct zwq_hit *out, size_t k,
                                     size_t *out_count);
enum zcontract_err zwq_query_cell(zwq_index *index, zcell_coord cell,
                                  struct zwq_filter filter, struct zwq_hit *out,
                                  size_t capacity, size_t *out_count);
/* The six planes must bound a positive volume. Conservative culling uses
 * closed overlap with the vertex AABB and each inward plane half-space. */
enum zcontract_err zwq_query_frustum(zwq_index *index,
                                     struct zwq_frustum frustum,
                                     struct zwq_filter filter,
                                     struct zwq_hit *out, size_t capacity,
                                     size_t *out_count);

/* delta is the complete cast displacement and t is in [0, 1]. The optional
 * all-hits list uses (t, handle) order. Pass hits=NULL, capacity=0 and
 * hit_count=NULL to omit it. At least one output form is required. */
enum zcontract_err zwq_raycast(zwq_index *index, struct zcol_vec3 origin,
                               struct zcol_vec3 delta, struct zwq_filter filter,
                               struct zwq_ray_hit *closest,
                               struct zwq_ray_hit *hits, size_t hit_capacity,
                               size_t *hit_count);

#endif
