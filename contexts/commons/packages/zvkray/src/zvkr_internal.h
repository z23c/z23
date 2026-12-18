/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVKR_INTERNAL_H
#define ZVKR_INTERNAL_H

#include <float.h>
#include <math.h>
#include <zvkray/zvkray.h>

struct zvkr_range {
    const void *ptr;
    size_t count, width, alignment;
};
#define ZVKR_RANGE(p, n, type) { (p), (n), sizeof(type), alignof(type) }

enum zcontract_err zvkr_ranges(const struct zvkr_range *ranges, size_t count);
bool zvkr_disjoint(const struct zvkr_range *a, const struct zvkr_range *b);
enum zcontract_err zvkr_blas_ranges(const struct zvkr_blas *blas, struct zvkr_range ranges[4]);

struct zvkr_tree {
    struct zvkr_bvh_node *nodes;
    uint32_t *order, *scratch;
    const void *data;
    struct zvkr_aabb (*bounds)(const void *data, uint32_t id);
    uint32_t node_count, leaf_count, max_depth;
};

struct zvkr_aabb zvkr_empty_box(void);
void zvkr_include(struct zvkr_aabb *box, const struct zvkr_aabb *other);
void zvkr_tree_build(struct zvkr_tree *tree, uint32_t count);
double zvkr_tree_cost(const struct zvkr_bvh_node *nodes, uint32_t count);

#endif
