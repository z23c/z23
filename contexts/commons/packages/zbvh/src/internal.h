/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBVH_INTERNAL_H
#define ZBVH_INTERNAL_H
#include <zbvh/zbvh.h>

#include <math.h>
#include <stddef.h>
#include <string.h>

enum { bins = 16, levels = 64 };

struct geometry {
    const struct zbvh_aabb *boxes;
    const struct zbvh_tri *tris;
};

static inline bool finite_vec(struct zbvh_vec3 p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

static inline bool valid_box(struct zbvh_aabb b)
{
    return finite_vec(b.min) && finite_vec(b.max) &&
           b.min.x <= b.max.x && b.min.y <= b.max.y && b.min.z <= b.max.z;
}

static inline bool valid_tri(struct zbvh_tri t)
{
    return finite_vec(t.v0) && finite_vec(t.v1) && finite_vec(t.v2);
}

static inline struct zbvh_node box_node(struct zbvh_aabb b)
{
    return (struct zbvh_node){ .min = {b.min.x, b.min.y, b.min.z},
                               .max = {b.max.x, b.max.y, b.max.z}, .count = 1 };
}

static inline void extend(struct zbvh_node *a, struct zbvh_node b)
{
    for (unsigned k = 0; k < 3; ++k) {
        a->min[k] = b.min[k] < a->min[k] ? b.min[k] : a->min[k];
        a->max[k] = b.max[k] > a->max[k] ? b.max[k] : a->max[k];
    }
}

static inline struct zbvh_node primitive(struct geometry g, uint32_t i)
{
    if (g.boxes) return box_node(g.boxes[i]);
    struct zbvh_tri t = g.tris[i];
    struct zbvh_node n = box_node((struct zbvh_aabb){t.v0, t.v0});
    extend(&n, box_node((struct zbvh_aabb){t.v1, t.v1}));
    extend(&n, box_node((struct zbvh_aabb){t.v2, t.v2}));
    return n;
}

static inline double area(struct zbvh_node n)
{
    double x = (double)n.max[0] - n.min[0];
    double y = (double)n.max[1] - n.min[1];
    double z = (double)n.max[2] - n.min[2];
    return x*y + y*z + z*x;
}

static inline struct zbvh_node leaf(struct geometry g, const uint32_t *ids,
                             uint32_t first, uint32_t count)
{
    struct zbvh_node n = primitive(g, ids[first]);
    for (uint32_t i = 1; i < count; ++i)
        extend(&n, primitive(g, ids[first + i]));
    n.left_or_first = first;
    n.count = count;
    return n;
}

static inline bool matches(const struct zbvh_tree *tree, uint32_t count)
{
    if (!tree || tree->prim_count != count) return false;
    if (!count) return tree->node_count == 0;
    return tree->nodes && tree->prim_indices && tree->node_count > 0 &&
           tree->node_count < 2ULL * count;
}

struct trace {
    struct zbvh_ray ray;
    double limit;
    struct zbvh_hit *hit;
};

static inline bool valid_ray(struct zbvh_ray r)
{
    return finite_vec(r.origin) && finite_vec(r.dir) &&
           (r.dir.x != 0 || r.dir.y != 0 || r.dir.z != 0) &&
           isfinite(r.t_min) && isfinite(r.t_max) && r.t_min <= r.t_max;
}

static inline double entry(const struct zbvh_node *n, const struct trace *q)
{
    struct zbvh_ray r = q->ray;
    double origin[] = {r.origin.x, r.origin.y, r.origin.z};
    double dir[] = {r.dir.x, r.dir.y, r.dir.z};
    double lo = r.t_min, hi = q->limit;
    for (unsigned k = 0; k < 3; ++k) {
        if (dir[k] == 0) {
            if (origin[k] < n->min[k] || origin[k] > n->max[k]) return INFINITY;
            continue;
        }
        double a = (n->min[k] - origin[k]) / dir[k];
        double b = (n->max[k] - origin[k]) / dir[k];
        if (a > b) {
            double tmp = a;
            a = b;
            b = tmp;
        }
        if (a > lo) lo = a;
        if (b < hi) hi = b;
        if (lo > hi) return INFINITY;
    }
    return lo;
}

static inline bool overlaps(struct zbvh_node a, struct zbvh_node b)
{
    return a.max[0] >= b.min[0] && a.min[0] <= b.max[0] &&
           a.max[1] >= b.min[1] && a.min[1] <= b.max[1] &&
           a.max[2] >= b.min[2] && a.min[2] <= b.max[2];
}

#endif
