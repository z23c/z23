/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
#include <float.h>

enum { BINS = 16, LEAF = 4 };
typedef struct { zb_box box; uint32_t n; } group;
typedef struct { int axis, cut; double lo, width, cost; } split;
typedef struct { uintptr_t start; size_t len; } span;

static bool separate(span ranges[4])
{
    for (int i = 0; i < 4; ++i) {
        span a = ranges[i];
        if (!a.start || a.len > UINTPTR_MAX - a.start) return false;
        for (int j = 0; j < i; ++j) {
            span b = ranges[j];
            if (a.start < b.start + b.len && b.start < a.start + a.len)
                return false;
        }
    }
    return true;
}

static void extend(zb_box *box, zb_vec p)
{
    for (int i = 0; i < 3; ++i) {
        if (p.x[i] < box->lo.x[i]) box->lo.x[i] = p.x[i];
        if (p.x[i] > box->hi.x[i]) box->hi.x[i] = p.x[i];
    }
}

static void merge(group *g, group h)
{
    if (!h.n) return;
    if (!g->n) *g = h;
    else {
        extend(&g->box, h.box.lo);
        extend(&g->box, h.box.hi);
        g->n += h.n;
    }
}

static group bounds(const zb_tri *t)
{
    group g = {{t->a, t->a}, 1};
    extend(&g.box, t->b);
    extend(&g.box, t->c);
    return g;
}

static zb_vec center(const zb_tri *t)
{
    zb_vec c;
    for (int i = 0; i < 3; ++i)
        c.x[i] = (t->a.x[i] + t->b.x[i] + t->c.x[i]) / 3;
    return c;
}

static double area(zb_box b)
{
    zb_vec d = sub(b.hi, b.lo);
    return 2 * (d.x[0]*d.x[1] + d.x[1]*d.x[2] + d.x[2]*d.x[0]);
}

static int bucket(const zb_tri *t, split s)
{
    double f = (center(t).x[s.axis] - s.lo) / s.width;
    return f >= 1 ? BINS - 1 : (int)(BINS * f);
}

static void consider(group bins[BINS], double parent, split s, split *best)
{
    group suffix[BINS], left = {0};
    suffix[BINS-1] = bins[BINS-1];
    for (int i = BINS-2; i > 0; --i) {
        suffix[i] = suffix[i+1];
        merge(&suffix[i], bins[i]);
    }
    for (int i = 1; i < BINS; ++i) {
        merge(&left, bins[i-1]);
        group right = suffix[i];
        if (!left.n || !right.n) continue;
        s.cost = 1 + area(left.box)/parent * left.n + area(right.box)/parent * right.n;
        s.cut = i;
        if (s.cost < best->cost) *best = s;
    }
}

static split choose(const zb_tree *t, zb_node node, zb_box centers)
{
    split best = {.cost = DBL_MAX};
    double parent = area(node.box);
    if (!parent) return best;
    for (int a = 0; a < 3; ++a) {
        double lo = centers.lo.x[a], width = centers.hi.x[a] - lo;
        if (!width) continue;
        split s = {.axis = a, .lo = lo, .width = width};
        group bins[BINS] = {0};
        for (uint32_t i = 0; i < node.count; ++i) {
            const zb_tri *tri = &t->tris[t->ids[node.first+i]];
            merge(&bins[bucket(tri, s)], bounds(tri));
        }
        consider(bins, parent, s, &best);
    }
    return best;
}

static uint32_t partition(zb_tree *t, zb_node node, split s)
{
    if (!s.cut) return node.count / 2;
    uint32_t *ids = t->ids + node.first, mid = 0;
    for (uint32_t i = 0; i < node.count; ++i) {
        uint32_t id = ids[i];
        if (bucket(&t->tris[id], s) < s.cut) {
            ids[i] = ids[mid];
            ids[mid++] = id;
        }
    }
    return mid && mid < node.count ? mid : node.count / 2;
}

static double build_node(zb_tree *t, zb_node *node, uint32_t first, uint32_t n, int depth)
{
    group g = {0};
    zb_vec c = center(&t->tris[t->ids[first]]);
    zb_box centers = {c,c};
    for (uint32_t i = first; i < first+n; ++i) {
        const zb_tri *tri = &t->tris[t->ids[i]];
        merge(&g, bounds(tri));
        extend(&centers, center(tri));
    }
    *node = (zb_node){g.box, first, n};
    if (n == 1) return 1;
    /* Reserve the final levels for balanced splits. */
    split s = depth < 32 ? choose(t, *node, centers) : (split){0};
    if (n <= LEAF && (!s.cut || s.cost >= n)) return n;
    uint32_t mid = partition(t, *node, s);
    node->first = t->used;
    node->count = 0;
    t->used += 2;
    zb_node *pair = t->nodes + node->first;
    double l = build_node(t, pair, first, mid, depth+1);
    double r = build_node(t, pair+1, first+mid, n-mid, depth+1);
    double a = area(node->box);
    if (!a) return 1 + l + r;
    return 1 + area(pair[0].box)/a * l + area(pair[1].box)/a * r;
}

bool zb_build(zb_tree *tree, const zb_tri *tris, size_t n,
              zb_node *nodes, size_t node_cap, uint32_t *ids, size_t id_cap)
{
    if (!tree) return false;
    if (!n) {
        *tree = (zb_tree){0};
        return true;
    }
    if (n > UINT32_MAX/2 || n > SIZE_MAX/(2*sizeof *nodes)) return false;
    if (id_cap < n || node_cap < 2*n-1) return false;
    span ranges[] = {
        {(uintptr_t)tree, sizeof *tree}, {(uintptr_t)tris, n*sizeof *tris},
        {(uintptr_t)nodes, (2*n-1)*sizeof *nodes}, {(uintptr_t)ids, n*sizeof *ids}
    };
    if (!separate(ranges)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!valid_tri(tris[i])) return false;
    for (uint32_t i = 0; i < n; ++i) ids[i] = i;
    *tree = (zb_tree){tris, nodes, ids, (uint32_t)n, 1, 0};
    tree->cost = build_node(tree, nodes, 0, (uint32_t)n, 0);
    return true;
}
