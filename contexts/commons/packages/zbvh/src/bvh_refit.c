/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zbvh_refit(struct zbvh_tree *tree, const struct zbvh_aabb *bounds, uint32_t count)
{
    if (!matches(tree, count) || (count && !bounds)) return false;
    for (uint32_t i = 0; i < count; ++i)
        if (!valid_box(bounds[i])) return false;
    for (uint32_t i = tree->node_count; i > 0; --i) {
        struct zbvh_node *n = tree->nodes + (i - 1);
        uint32_t first = n->left_or_first;
        if (n->count) {
            *n = leaf((struct geometry){bounds, NULL}, tree->prim_indices, first, n->count);
        } else {
            *n = tree->nodes[first];
            extend(n, tree->nodes[first + 1]);
            n->left_or_first = first;
            n->count = 0;
        }
    }
    return true;
}

double zbvh_sah_cost(const struct zbvh_tree *tree)
{
    if (!tree || !matches(tree, tree->prim_count) || !tree->node_count) return 0;
    double root = area(tree->nodes[0]);
    if (!root) return tree->prim_count;
    double sum = 0;
    for (uint32_t i = 0; i < tree->node_count; ++i) {
        struct zbvh_node n = tree->nodes[i];
        sum += area(n) * (n.count ? n.count : 1);
    }
    return sum / root;
}
