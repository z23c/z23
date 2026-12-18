/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZBVH_H
#define ZBVH_H

#include <stdint.h>

struct zbvh_vec3 { float x, y, z; };
struct zbvh_aabb { struct zbvh_vec3 min, max; };
struct zbvh_ray { struct zbvh_vec3 origin, dir; float t_min, t_max; };
struct zbvh_tri { struct zbvh_vec3 v0, v1, v2; uint32_t user_id; };
struct zbvh_hit {
    bool hit;
    float t, u, v;
    uint32_t prim_index, user_id;
};

struct zbvh_node {
    float min[3];
    uint32_t left_or_first;
    float max[3];
    uint32_t count; /* Zero for adjacent children, otherwise a leaf span. */
};
static_assert(sizeof(struct zbvh_node) == 32);

struct zbvh_tree {
    struct zbvh_node *nodes;
    uint32_t *prim_indices;
    uint32_t node_count, prim_count;
};

/* Separate writable arrays of at least 2 * count nodes and count indices. */
bool zbvh_build(struct zbvh_tree *tree, struct zbvh_node *nodes, uint32_t node_cap,
                uint32_t *prim_indices, uint32_t prim_cap,
                const struct zbvh_aabb *bounds, uint32_t count);
bool zbvh_build_tris(struct zbvh_tree *tree, struct zbvh_node *nodes, uint32_t node_cap,
                     uint32_t *prim_indices, uint32_t prim_cap,
                     const struct zbvh_tri *tris, uint32_t count);
/* Unit traversal and primitive costs, normalized by root area. */
double zbvh_sah_cost(const struct zbvh_tree *tree);
bool zbvh_refit(struct zbvh_tree *tree, const struct zbvh_aabb *updated_bounds,
                uint32_t count);

/* Closed intervals. A miss clears out. Equal distances favor the lower index. */
bool zbvh_intersect_tris(const struct zbvh_tree *tree, const struct zbvh_tri *tris,
                         uint32_t tri_count, struct zbvh_ray ray, struct zbvh_hit *out);
bool zbvh_any_hit_tris(const struct zbvh_tree *tree, const struct zbvh_tri *tris,
                       uint32_t tri_count, struct zbvh_ray ray);
/* Returns batch validity. Individual invalid rays produce misses. */
bool zbvh_intersect_tris_batch(const struct zbvh_tree *tree, const struct zbvh_tri *tris,
                               uint32_t tri_count, const struct zbvh_ray *rays,
                               struct zbvh_hit *hits, uint32_t ray_count);
/* Returns the total, including matches beyond out_cap. */
uint32_t zbvh_query_aabb(const struct zbvh_tree *tree, const struct zbvh_aabb *bounds,
                         uint32_t count, struct zbvh_aabb query,
                         uint32_t *out_indices, uint32_t out_cap);

/* Dynamic incremental AABB tree. */

struct zbvh_dyn_node {
    struct zbvh_node fat, tight;
    int32_t parent, child[2], height;
    uint32_t id;
};
struct zbvh_dyn_tree {
    struct zbvh_dyn_node *nodes;
    int32_t capacity, root, free_head;
    float margin;
};
struct zbvh_pair { uint32_t a, b; };
struct zbvh_plane { struct zbvh_vec3 normal; float offset; };
/* Inside if normal dot point + offset >= 0 for every plane. */
struct zbvh_frustum { struct zbvh_plane planes[6]; };
struct zbvh_sphere { struct zbvh_vec3 center; float radius; };

/* Reserve 2*N-1 nodes. Handles survive moves but can be recycled after removal.
   Insert returns -1 on failure. Use distinct IDs for distinct bodies. */
bool zbvh_dyn_init(struct zbvh_dyn_tree *, struct zbvh_dyn_node *, int32_t capacity, float margin);
int32_t zbvh_dyn_insert(struct zbvh_dyn_tree *, struct zbvh_aabb, uint32_t id);
bool zbvh_dyn_remove(struct zbvh_dyn_tree *, int32_t handle);
bool zbvh_dyn_move(struct zbvh_dyn_tree *, int32_t handle, struct zbvh_aabb);
/* Closed tight bounds. Return total matches even when output is truncated. */
uint64_t zbvh_dyn_query_pairs(const struct zbvh_dyn_tree *, struct zbvh_pair *, uint64_t cap);
bool zbvh_dyn_raycast(const struct zbvh_dyn_tree *, struct zbvh_ray, struct zbvh_hit *);
uint32_t zbvh_dyn_query_frustum(const struct zbvh_dyn_tree *, const struct zbvh_frustum *,
                                uint32_t *ids, uint32_t cap);
uint32_t zbvh_dyn_query_sphere(const struct zbvh_dyn_tree *, struct zbvh_sphere,
                               uint32_t *ids, uint32_t cap);
/* One row of cap IDs and one untruncated total per query. */
bool zbvh_dyn_query_frustum_batch(const struct zbvh_dyn_tree *, const struct zbvh_frustum *,
                                   uint32_t count, uint32_t *ids, uint32_t cap, uint32_t *totals);
bool zbvh_dyn_query_sphere_batch(const struct zbvh_dyn_tree *, const struct zbvh_sphere *,
                                  uint32_t count, uint32_t *ids, uint32_t cap, uint32_t *totals);

/* 4-wide SoA BVH4. */

struct zbvh_node4 {
    alignas(64) float min_x[4];
    float max_x[4], min_y[4], max_y[4], min_z[4], max_z[4];
    int32_t child[4]; /* Positive node index, negative -(first+1), zero unused. */
    uint32_t count[4];
};
static_assert(sizeof(struct zbvh_node4) == 128);
struct zbvh_wide4 {
    struct zbvh_node4 *nodes;
    const uint32_t *prim_indices;
    uint32_t node_count, prim_count;
};
/* Reserve prim_count aligned nodes. Retain the permutation, reconvert after refit. */
bool zbvh_wide4_build(struct zbvh_wide4 *, struct zbvh_node4 *, uint32_t capacity,
                      const struct zbvh_tree *);
/* Optional visits counts node records read for slab tests, excluding primitives. */
bool zbvh_wide4_raycast(const struct zbvh_wide4 *, const struct zbvh_aabb *, uint32_t count,
                        struct zbvh_ray, struct zbvh_hit *, uint32_t *visits);
bool zbvh_raycast(const struct zbvh_tree *, const struct zbvh_aabb *, uint32_t count,
                  struct zbvh_ray, struct zbvh_hit *, uint32_t *visits);
#endif
