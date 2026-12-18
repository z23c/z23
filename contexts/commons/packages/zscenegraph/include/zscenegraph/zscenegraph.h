/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSCENEGRAPH_H
#define ZSCENEGRAPH_H

#include <stdbool.h>
#include <stdint.h>

typedef struct zsg_handle {
    uint32_t index;
    uint32_t generation;
} zsg_handle;

#define ZSG_HANDLE_NULL ((zsg_handle){UINT32_MAX, 0u})

typedef struct zsg_vec3 {
    double v[3];
} zsg_vec3;

typedef struct zsg_quat {
    double v[4];
} zsg_quat;

typedef struct zsg_trs {
    zsg_vec3 translation;
    zsg_quat rotation;
    zsg_vec3 scale;
} zsg_trs;

typedef struct zsg_mat4 {
    double m[16];
} zsg_mat4;

typedef struct zsg_gpu_mat4 {
    float m[16];
} zsg_gpu_mat4;

typedef struct zsg_aabb {
    double min[3];
    double max[3];
    bool valid;
} zsg_aabb;

typedef struct zsg_node {
    zsg_trs local;
    zsg_mat4 world;
    zsg_aabb local_bounds;
    zsg_aabb world_bounds;
    uint32_t generation;
    uint32_t parent;
    uint32_t first_child;
    uint32_t last_child;
    uint32_t prev_sibling;
    uint32_t next_sibling;
    bool alive;
    bool dirty;
    bool subtree_dirty;
    bool bounds_dirty;
    bool subtree_bounds_dirty;
    bool visit;
} zsg_node;

typedef struct zsg_scene {
    zsg_node *nodes;
    uint32_t *traversal;
    uint32_t capacity;
    uint32_t traversal_capacity;
    uint32_t live_count;
    uint32_t root_first;
    uint32_t root_last;
    uint32_t free_head;
    uint64_t matrix_updates;
    uint64_t bounds_updates;
    uint32_t magic;
} zsg_scene;

typedef enum zsg_reparent_mode {
    ZSG_REPARENT_PRESERVE_LOCAL = 0,
    ZSG_REPARENT_PRESERVE_WORLD = 1
} zsg_reparent_mode;

typedef struct zsg_stats {
    uint64_t matrix_updates;
    uint64_t bounds_updates;
} zsg_stats;

zsg_trs zsg_trs_identity(void);
zsg_aabb zsg_aabb_empty(void);

bool zsg_init(zsg_scene *scene, zsg_node *nodes, uint32_t capacity,
              uint32_t *traversal, uint32_t traversal_capacity);
uint32_t zsg_node_count(const zsg_scene *scene);
bool zsg_node_exists(const zsg_scene *scene, zsg_handle node);
bool zsg_node_parent(const zsg_scene *scene, zsg_handle node, zsg_handle *out);

bool zsg_node_create(zsg_scene *scene, zsg_handle parent, zsg_handle *out);
bool zsg_node_destroy(zsg_scene *scene, zsg_handle node);
bool zsg_node_reparent(zsg_scene *scene, zsg_handle node, zsg_handle new_parent,
                       zsg_reparent_mode mode);

bool zsg_set_local(zsg_scene *scene, zsg_handle node, const zsg_trs *local);
bool zsg_get_local(const zsg_scene *scene, zsg_handle node, zsg_trs *out);
bool zsg_get_world(const zsg_scene *scene, zsg_handle node, zsg_mat4 *out);

bool zsg_set_local_bounds(zsg_scene *scene, zsg_handle node,
                          const zsg_aabb *bounds);
bool zsg_get_world_bounds(const zsg_scene *scene, zsg_handle node,
                          zsg_aabb *out);

bool zsg_update_transforms(zsg_scene *scene);
bool zsg_update_bounds(zsg_scene *scene);

/* Row-major world matrices become column-major single-precision matrices.
 * Only translation is rebased; camera orientation is the identity. */
bool zsg_camera_matrix(const zsg_scene *scene, zsg_handle node,
                       const double camera_origin[3], zsg_gpu_mat4 *out);

bool zsg_digest(const zsg_scene *scene, uint64_t *out);
bool zsg_get_stats(const zsg_scene *scene, zsg_stats *out);

#endif
