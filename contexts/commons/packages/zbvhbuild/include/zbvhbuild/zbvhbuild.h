/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZBVHBUILD_H
#define ZBVHBUILD_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x[3]; } zb_vec;
typedef struct { zb_vec a, b, c; } zb_tri;
typedef struct { zb_vec lo, hi; } zb_box;
typedef struct { zb_vec origin, dir; double t_min, t_max; } zb_ray;
typedef struct {
    zb_box box;
    uint32_t first, count; /* Zero count identifies an adjacent child pair. */
} zb_node;
typedef struct {
    const zb_tri *tris;
    zb_node *nodes;
    uint32_t *ids;
    uint32_t size, used;
    double cost;
} zb_tree;
typedef struct {
    bool hit;
    uint32_t prim_id, tested;
    double t, u, v;
    zb_vec normal;
} zb_hit;
typedef struct {
    bool found;
    uint32_t prim_id;
    double distance2;
    zb_vec point;
} zb_nearest;

/* Keep all arrays unchanged while querying. Empty trees yield misses.
 * Component magnitudes are bounded by 1e50. At least one direction
 * component must have magnitude at least 1e-100. */
/* Supply disjoint storage for n indices and 2n - 1 nodes. */
bool zb_build(zb_tree *tree, const zb_tri *tris, size_t n,
              zb_node *nodes, size_t node_cap, uint32_t *ids, size_t id_cap);
/* The interval includes t_min and excludes t_max. Normal is unscaled. */
zb_hit zb_triangle(const zb_tri *tri, zb_ray ray);
zb_hit zb_closest(const zb_tree *tree, zb_ray ray);
bool zb_any(const zb_tree *tree, zb_ray ray);
zb_nearest zb_point(const zb_tree *tree, zb_vec point);
uint64_t zb_digest(const zb_tree *tree, const zb_ray *rays, size_t n);
#endif
