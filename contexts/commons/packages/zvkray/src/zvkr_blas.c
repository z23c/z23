/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkr_internal.h"

static struct zvkr_aabb triangle_bounds(const void *data, uint32_t id)
{
    const struct zvkr_blas *blas = data;
    struct zvkr_aabb box = zvkr_empty_box();
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t vertex = blas->indices[(size_t)id * 3 + i];
        const float *v = blas->xyz + (size_t)vertex * 3;
        struct zvkr_aabb point = {{v[0], v[1], v[2]}, {v[0], v[1], v[2]}};
        zvkr_include(&box, &point);
    }
    return box;
}

static enum zcontract_err geometry(const struct zvkr_blas *blas)
{
    for (size_t i = 0; i < (size_t)blas->vertex_count * 3; ++i)
        if (!isfinite(blas->xyz[i]))
            return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < (size_t)blas->tri_count * 3; ++i)
        if (blas->indices[i] >= blas->vertex_count)
            return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zvkr_blas_ranges(const struct zvkr_blas *blas, struct zvkr_range ranges[4])
{
    if (!blas->vertex_count || !blas->tri_count || !blas->node_count ||
        blas->tri_count > UINT32_MAX / 2 || blas->node_count >= 2 * blas->tri_count)
        return ZCONTRACT_INVALID_ARG;
    ranges[0] = (struct zvkr_range)ZVKR_RANGE(blas->xyz, blas->vertex_count, float[3]);
    ranges[1] = (struct zvkr_range)ZVKR_RANGE(blas->indices, blas->tri_count, uint32_t[3]);
    ranges[2] = (struct zvkr_range)ZVKR_RANGE(blas->nodes, blas->node_count, struct zvkr_bvh_node);
    ranges[3] = (struct zvkr_range)ZVKR_RANGE(blas->prim_order, blas->tri_count, uint32_t);
    return zvkr_ranges(ranges, 4);
}

static bool storage_size(uint32_t nodes, uint32_t order, uint32_t scratch, size_t *out)
{
    size_t bytes = (size_t)nodes * sizeof(struct zvkr_bvh_node);
    if ((size_t)order > (SIZE_MAX - bytes) / sizeof(uint32_t))
        return false;
    bytes += (size_t)order * sizeof(uint32_t);
    if ((size_t)scratch > (SIZE_MAX - bytes) / sizeof(uint32_t))
        return false;
    *out = bytes + (size_t)scratch * sizeof(uint32_t);
    return true;
}

enum zcontract_err zvkr_blas_build(struct zvkr_blas *out,
    const float *xyz, uint32_t vertex_count, const uint32_t *indices, uint32_t tri_count,
    struct zvkr_bvh_node *nodes, uint32_t node_capacity, uint32_t *prim_order,
    uint32_t order_capacity, uint32_t *scratch, uint32_t scratch_capacity)
{
    if (!vertex_count || !tri_count)
        return ZCONTRACT_INVALID_ARG;
    if (tri_count > UINT32_MAX / 2 || node_capacity < 2 * tri_count ||
        order_capacity < tri_count || scratch_capacity < tri_count)
        return ZCONTRACT_CAPACITY;

    const struct zvkr_range ranges[] = {
        ZVKR_RANGE(out, 1, struct zvkr_blas), ZVKR_RANGE(xyz, vertex_count, float[3]),
        ZVKR_RANGE(indices, tri_count, uint32_t[3]),
        ZVKR_RANGE(nodes, node_capacity, struct zvkr_bvh_node),
        ZVKR_RANGE(prim_order, order_capacity, uint32_t),
        ZVKR_RANGE(scratch, scratch_capacity, uint32_t)
    };
    enum zcontract_err err = zvkr_ranges(ranges, sizeof ranges / sizeof ranges[0]);
    if (err)
        return err;
    struct zvkr_blas blas = {.xyz = xyz, .indices = indices, .nodes = nodes,
        .prim_order = prim_order, .vertex_count = vertex_count, .tri_count = tri_count};
    if (!storage_size(node_capacity, order_capacity, scratch_capacity, &blas.build_bytes))
        return ZCONTRACT_OVERFLOW;
    err = geometry(&blas);
    if (err)
        return err;

    for (uint32_t i = 0; i < tri_count; ++i)
        prim_order[i] = i;
    struct zvkr_tree tree = {.nodes = nodes, .order = prim_order, .scratch = scratch,
        .data = &blas, .bounds = triangle_bounds};
    zvkr_tree_build(&tree, tri_count);
    blas.node_count = tree.node_count;
    blas.leaf_count = tree.leaf_count;
    blas.max_depth = tree.max_depth;
    blas.sah_cost = zvkr_tree_cost(nodes, tree.node_count);
    (void)storage_size(tree.node_count, tri_count, 0, &blas.compacted_bytes);
    *out = blas;
    return ZCONTRACT_OK;
}

static struct zvkr_aabb refit_leaf(const struct zvkr_blas *blas, const struct zvkr_bvh_node *node)
{
    struct zvkr_aabb box = zvkr_empty_box();
    for (uint32_t j = 0; j < node->count; ++j) {
        struct zvkr_aabb triangle = triangle_bounds(blas, blas->prim_order[node->start + j]);
        zvkr_include(&box, &triangle);
    }
    return box;
}

enum zcontract_err zvkr_blas_refit(struct zvkr_blas *blas)
{
    const struct zvkr_range header = ZVKR_RANGE(blas, 1, struct zvkr_blas);
    if (zvkr_ranges(&header, 1))
        return ZCONTRACT_INVALID_ARG;
    struct zvkr_range ranges[4];
    enum zcontract_err err = zvkr_blas_ranges(blas, ranges);
    if (err)
        return err;
    for (unsigned i = 0; i < 4; ++i)
        if (!zvkr_disjoint(&header, &ranges[i]))
            return ZCONTRACT_INVALID_ARG;
    err = geometry(blas);
    if (err)
        return err;

    for (uint32_t i = blas->node_count; i-- > 0;) {
        struct zvkr_bvh_node *node = &blas->nodes[i];
        if (node->count) {
            node->bounds = refit_leaf(blas, node);
        } else {
            node->bounds = blas->nodes[i + 1].bounds;
            zvkr_include(&node->bounds, &blas->nodes[node->right].bounds);
        }
    }
    blas->sah_cost = zvkr_tree_cost(blas->nodes, blas->node_count);
    return ZCONTRACT_OK;
}

size_t zvkr_blas_compact_bytes(const struct zvkr_blas *blas)
{
    return blas ? blas->compacted_bytes : 0;
}
