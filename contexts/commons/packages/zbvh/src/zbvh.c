/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

static void accumulate(struct zbvh_node *a, struct zbvh_node b)
{
    if (!b.count) return;
    if (!a->count) {
        *a = b;
        return;
    }
    extend(a, b);
    a->count += b.count;
}

struct split {
    double cost, low, scale;
    unsigned axis, cut;
};

static double center(struct zbvh_node n, unsigned axis)
{
    return ((double)n.min[axis] + n.max[axis]) * 0.5;
}

static unsigned bucket(struct zbvh_node n, struct split s)
{
    unsigned i = (unsigned)((center(n, s.axis) - s.low) * s.scale);
    return i < bins ? i : bins - 1;
}

/* Prefix and suffix sums evaluate every boundary in linear bin time. */
static void evaluate(const struct zbvh_node *bin, struct split s, struct split *best)
{
    struct zbvh_node right[bins] = {};
    struct zbvh_node left = {};
    right[bins - 1] = bin[bins - 1];
    for (int i = bins - 2; i > 0; --i) {
        right[i] = right[i + 1];
        accumulate(&right[i], bin[i]);
    }
    for (unsigned i = 1; i < bins; ++i) {
        accumulate(&left, bin[i - 1]);
        if (!left.count || !right[i].count) continue;
        s.cost = area(left) * left.count + area(right[i]) * right[i].count;
        s.cut = i;
        if (s.cost < best->cost) *best = s;
    }
}

static struct split choose(struct geometry g, const uint32_t *ids, struct zbvh_node n)
{
    struct split best = { .cost = area(n) * (n.count - 1) };
    for (unsigned k = 0; k < 3; ++k) {
        double lo = center(primitive(g, ids[0]), k), hi = lo;
        for (uint32_t j = 1; j < n.count; ++j) {
            double c = center(primitive(g, ids[j]), k);
            if (c < lo) lo = c;
            if (c > hi) hi = c;
        }
        if (lo == hi) continue;
        struct split s = { .axis = k, .low = lo, .scale = bins / (hi - lo) };
        struct zbvh_node bin[bins] = {};
        for (uint32_t j = 0; j < n.count; ++j) {
            struct zbvh_node p = primitive(g, ids[j]);
            accumulate(&bin[bucket(p, s)], p);
        }
        evaluate(bin, s, &best);
    }
    return best;
}

static bool subdivide(struct zbvh_tree *tree, struct geometry g, struct zbvh_node *n)
{
    uint32_t first = n->left_or_first;
    uint32_t *ids = tree->prim_indices + first;
    struct split s = choose(g, ids, *n);
    if (!s.cut) return false;
    uint32_t mid = 0;
    for (uint32_t i = 0; i < n->count; ++i) {
        if (bucket(primitive(g, ids[i]), s) >= s.cut) continue;
        uint32_t tmp = ids[mid];
        ids[mid++] = ids[i];
        ids[i] = tmp;
    }
    uint32_t left = tree->node_count;
    tree->nodes[left] = leaf(g, tree->prim_indices, first, mid);
    tree->nodes[left + 1] = leaf(g, tree->prim_indices, first + mid, n->count - mid);
    tree->node_count += 2;
    n->left_or_first = left;
    n->count = 0;
    return true;
}

struct job { uint32_t index, depth; };

static void construct(struct zbvh_tree *tree, struct geometry g)
{
    tree->nodes[0] = leaf(g, tree->prim_indices, 0, tree->prim_count);
    struct job stack[levels] = {};
    unsigned top = 1;
    while (top) {
        struct job job = stack[--top];
        struct zbvh_node *n = &tree->nodes[job.index];
        /* One pending sibling per ancestor plus the active node. */
        if (n->count <= 4 || job.depth + 1 == levels) continue;
        if (!subdivide(tree, g, n)) continue;
        stack[top++] = (struct job){n->left_or_first + 1, job.depth + 1};
        stack[top++] = (struct job){n->left_or_first, job.depth + 1};
    }
}

static bool build(struct zbvh_tree *tree, struct zbvh_node *nodes, uint32_t node_cap,
                  uint32_t *ids, uint32_t prim_cap, struct geometry g, uint32_t count)
{
    if (!tree) return false;
    *tree = (struct zbvh_tree){};
    if (!count) return true;
    if (!nodes || !ids || (!g.boxes && !g.tris)) return false;
    if (count > node_cap / 2 || count > prim_cap) return false;
    for (uint32_t i = 0; i < count; ++i) {
        if (!(g.boxes ? valid_box(g.boxes[i]) : valid_tri(g.tris[i]))) return false;
        ids[i] = i;
    }
    *tree = (struct zbvh_tree){nodes, ids, 1, count};
    construct(tree, g);
    return true;
}

bool zbvh_build(struct zbvh_tree *tree, struct zbvh_node *nodes, uint32_t node_cap,
                uint32_t *ids, uint32_t prim_cap, const struct zbvh_aabb *bounds,
                uint32_t count)
{
    return build(tree, nodes, node_cap, ids, prim_cap, (struct geometry){bounds, NULL}, count);
}

bool zbvh_build_tris(struct zbvh_tree *tree, struct zbvh_node *nodes, uint32_t node_cap,
                     uint32_t *ids, uint32_t prim_cap, const struct zbvh_tri *tris,
                     uint32_t count)
{
    return build(tree, nodes, node_cap, ids, prim_cap, (struct geometry){NULL, tris}, count);
}

struct vector { double x, y, z; };

static struct vector difference(struct zbvh_vec3 a, struct zbvh_vec3 b)
{
    return (struct vector){(double)a.x - b.x, (double)a.y - b.y, (double)a.z - b.z};
}

static struct vector cross(struct vector a, struct vector b)
{
    return (struct vector){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static double dot(struct vector a, struct vector b)
{
    /* Recover the low part of the first sum when z nearly cancels it. */
    double x = a.x*b.x, y = a.y*b.y;
    double sum = x + y;
    double high_y = sum - x;
    double error = (x - (sum - high_y)) + (y - high_y);
    return (sum + a.z*b.z) + error;
}

static bool triangle(struct trace *q, struct zbvh_tri tri, uint32_t id)
{
    if (!valid_tri(tri)) return false;
    struct vector d = {q->ray.dir.x, q->ray.dir.y, q->ray.dir.z};
    struct vector a = difference(tri.v1, tri.v0);
    struct vector b = difference(tri.v2, tri.v0);
    struct vector p = cross(d, b);
    double det = dot(a, p);
    if (det == 0) return false;
    struct vector s = difference(q->ray.origin, tri.v0);
    double u = dot(s, p) / det;
    if (u < 0 || u > 1) return false;
    struct vector r = cross(s, a);
    double v = dot(d, r) / det;
    if (v < 0 || u + v > 1) return false;
    double t = dot(b, r) / det;
    if (t < q->ray.t_min || t > q->limit) return false;
    struct zbvh_hit *h = q->hit;
    if (t == q->limit && h->hit && id >= h->prim_index) return false;
    q->limit = t;
    h->hit = true;
    h->t = (float)t;
    h->u = (float)u;
    h->v = (float)v;
    h->prim_index = id;
    h->user_id = tri.user_id;
    return true;
}

struct visit { uint32_t index; double near_t; };

static unsigned children(const struct zbvh_node *nodes, uint32_t left,
                         const struct trace *q, struct visit *stack, unsigned top)
{
    struct visit a = {left, entry(nodes + left, q)};
    struct visit b = {left + 1, entry(nodes + left + 1, q)};
    if (a.near_t > b.near_t) {
        struct visit tmp = a;
        a = b;
        b = tmp;
    }
    if (b.near_t <= q->limit) stack[top++] = b;
    if (a.near_t <= q->limit) stack[top++] = a;
    return top;
}

static bool traverse(const struct zbvh_tree *tree, const struct zbvh_tri *tris,
                     struct zbvh_ray ray, struct zbvh_hit *out, bool any)
{
    if (!tree->prim_count || !valid_ray(ray)) return false;
    struct trace q = {ray, ray.t_max, out};
    struct visit stack[levels];
    stack[0] = (struct visit){0, entry(tree->nodes, &q)};
    unsigned top = 1;
    while (top) {
        struct visit v = stack[--top];
        if (v.near_t > q.limit) continue;
        const struct zbvh_node *n = &tree->nodes[v.index];
        if (!n->count) {
            top = children(tree->nodes, n->left_or_first, &q, stack, top);
            continue;
        }
        for (uint32_t j = 0; j < n->count; ++j) {
            uint32_t id = tree->prim_indices[n->left_or_first + j];
            if (triangle(&q, tris[id], id) && any) return true;
        }
    }
    return out->hit;
}

bool zbvh_intersect_tris(const struct zbvh_tree *tree, const struct zbvh_tri *tris,
                         uint32_t count, struct zbvh_ray ray, struct zbvh_hit *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    return matches(tree, count) && tris && traverse(tree, tris, ray, out, false);
}

bool zbvh_any_hit_tris(const struct zbvh_tree *tree, const struct zbvh_tri *tris,
                       uint32_t count, struct zbvh_ray ray)
{
    struct zbvh_hit hit = {};
    return matches(tree, count) && tris && traverse(tree, tris, ray, &hit, true);
}

bool zbvh_intersect_tris_batch(const struct zbvh_tree *tree, const struct zbvh_tri *tris,
                               uint32_t count, const struct zbvh_ray *rays,
                               struct zbvh_hit *hits, uint32_t ray_count)
{
    if (!matches(tree, count) || (count && !tris)) return false;
    if (ray_count && (!rays || !hits)) return false;
    for (uint32_t i = 0; i < ray_count; ++i) {
        memset(&hits[i], 0, sizeof hits[i]);
        traverse(tree, tris, rays[i], &hits[i], false);
    }
    return true;
}

uint32_t zbvh_query_aabb(const struct zbvh_tree *tree, const struct zbvh_aabb *bounds,
                         uint32_t count, struct zbvh_aabb query, uint32_t *out, uint32_t cap)
{
    if (!matches(tree, count) || !count || !bounds || !valid_box(query)) return 0;
    if (cap && !out) return 0;
    struct zbvh_node box = box_node(query);
    uint32_t stack[levels] = {0}, total = 0;
    unsigned top = 1;
    while (top) {
        const struct zbvh_node *n = tree->nodes + stack[--top];
        if (!overlaps(*n, box)) continue;
        if (!n->count) {
            stack[top++] = n->left_or_first;
            stack[top++] = n->left_or_first + 1;
            continue;
        }
        for (uint32_t j = 0; j < n->count; ++j) {
            uint32_t id = tree->prim_indices[n->left_or_first + j];
            if (!valid_box(bounds[id]) || !overlaps(box_node(bounds[id]), box)) continue;
            if (total < cap) out[total] = id;
            ++total;
        }
    }
    return total;
}
