/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkr_internal.h"

#include <string.h>

enum { BIN_COUNT = 12, LEAF_LIMIT = 4, SAH_DEPTH_LIMIT = 32 };

struct bin {
    struct zvkr_aabb bounds;
    uint32_t count;
};
struct split {
    double cost;
    unsigned axis, bin;
};

static double area(const struct zvkr_aabb *box)
{
    double x = box->hi[0] - box->lo[0], y = box->hi[1] - box->lo[1];
    double z = box->hi[2] - box->lo[2];
    return 2.0 * (x * y + x * z + y * z);
}

static double center(const struct zvkr_aabb *box, unsigned axis)
{
    return (box->lo[axis] + box->hi[axis]) * 0.5;
}

static unsigned bin_index(double value, double lo, double hi)
{
    unsigned index = (unsigned)((value - lo) / (hi - lo) * BIN_COUNT);
    return index < BIN_COUNT ? index : BIN_COUNT - 1;
}

static void range_bounds(const struct zvkr_tree *tree, uint32_t start, uint32_t count,
    struct zvkr_aabb *bounds, struct zvkr_aabb *centroids)
{
    *bounds = zvkr_empty_box();
    *centroids = zvkr_empty_box();
    for (uint32_t i = start; i < start + count; ++i) {
        struct zvkr_aabb box = tree->bounds(tree->data, tree->order[i]);
        struct zvkr_aabb point;
        for (unsigned a = 0; a < 3; ++a)
            point.lo[a] = point.hi[a] = center(&box, a);
        zvkr_include(bounds, &box);
        zvkr_include(centroids, &point);
    }
}

static void make_bins(const struct zvkr_tree *tree, uint32_t start, uint32_t count,
    const struct zvkr_aabb *centroids, unsigned axis, struct bin bins[BIN_COUNT])
{
    for (unsigned i = 0; i < BIN_COUNT; ++i)
        bins[i] = (struct bin){.bounds = zvkr_empty_box()};
    for (uint32_t i = start; i < start + count; ++i) {
        struct zvkr_aabb box = tree->bounds(tree->data, tree->order[i]);
        unsigned index = bin_index(center(&box, axis), centroids->lo[axis], centroids->hi[axis]);
        zvkr_include(&bins[index].bounds, &box);
        ++bins[index].count;
    }
}

static void score_bins(const struct bin bins[BIN_COUNT], unsigned axis, struct split *best)
{
    double right_cost[BIN_COUNT];
    struct zvkr_aabb right = zvkr_empty_box(), left = zvkr_empty_box();
    uint32_t right_count = 0, left_count = 0;
    for (unsigned i = BIN_COUNT; i-- > 0;) {
        right_count += bins[i].count;
        zvkr_include(&right, &bins[i].bounds);
        right_cost[i] = right_count ? right_count * area(&right) : -1.0;
    }
    for (unsigned i = 0; i < BIN_COUNT - 1; ++i) {
        left_count += bins[i].count;
        zvkr_include(&left, &bins[i].bounds);
        if (left_count && right_cost[i + 1] >= 0.0) {
            double cost = left_count * area(&left) + right_cost[i + 1];
            if (cost < best->cost)
                *best = (struct split){cost, axis, i};
        }
    }
}

static struct split best_split(const struct zvkr_tree *tree, uint32_t start, uint32_t count,
    const struct zvkr_aabb *centroids)
{
    struct split best = {.cost = DBL_MAX};
    for (unsigned axis = 0; axis < 3; ++axis) {
        if (centroids->hi[axis] > centroids->lo[axis]) {
            struct bin bins[BIN_COUNT];
            make_bins(tree, start, count, centroids, axis, bins);
            score_bins(bins, axis, &best);
        }
    }
    return best;
}

static uint32_t partition(struct zvkr_tree *tree, uint32_t start, uint32_t count,
    const struct zvkr_aabb *centroids, struct split split)
{
    uint32_t left = 0, right = count;
    for (uint32_t i = start; i < start + count; ++i) {
        uint32_t id = tree->order[i];
        struct zvkr_aabb box = tree->bounds(tree->data, id);
        unsigned bin = bin_index(center(&box, split.axis),
            centroids->lo[split.axis], centroids->hi[split.axis]);
        if (bin <= split.bin)
            tree->scratch[left++] = id;
        else
            tree->scratch[--right] = id;
    }
    memcpy(tree->order + start, tree->scratch, left * sizeof(uint32_t));
    for (uint32_t i = left; i < count; ++i)
        tree->order[start + i] = tree->scratch[count - 1 - (i - left)];
    return left;
}

static void build_node(struct zvkr_tree *tree, uint32_t start, uint32_t count, uint32_t depth)
{
    struct zvkr_bvh_node *node = &tree->nodes[tree->node_count++];
    struct zvkr_aabb bounds, centroids;
    range_bounds(tree, start, count, &bounds, &centroids);
    *node = (struct zvkr_bvh_node){.bounds = bounds};
    if (depth > tree->max_depth)
        tree->max_depth = depth;

    struct split split = {.cost = DBL_MAX};
    if (count > 1 && depth < SAH_DEPTH_LIMIT)
        split = best_split(tree, start, count, &centroids);
    double parent_area = area(&bounds);
    bool use_sah = split.cost < DBL_MAX;
    if (count <= LEAF_LIMIT && (!use_sah || split.cost + parent_area >= count * parent_area)) {
        node->start = start;
        node->count = count;
        ++tree->leaf_count;
    } else {
        uint32_t left = use_sah ? partition(tree, start, count, &centroids, split) : count / 2;
        build_node(tree, start, left, depth + 1);
        node->right = tree->node_count;
        build_node(tree, start + left, count - left, depth + 1);
    }
    node->escape = tree->node_count;
}

void zvkr_tree_build(struct zvkr_tree *tree, uint32_t count)
{
    if (count)
        build_node(tree, 0, count, 0);
}

double zvkr_tree_cost(const struct zvkr_bvh_node *nodes, uint32_t count)
{
    if (!count)
        return 0.0;
    double root_area = area(&nodes[0].bounds), cost = 0.0;
    for (uint32_t i = 0; i < count; ++i) {
        double weight = root_area > 0.0 ? area(&nodes[i].bounds) / root_area : 1.0;
        cost += weight * (nodes[i].count ? nodes[i].count : 1);
    }
    return cost;
}
