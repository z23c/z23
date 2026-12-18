/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { BINS = 12, LEAF = 4, MAX_DEPTH = 32, STACK = 1 + 3 * MAX_DEPTH };

typedef struct { float lo[3], hi[3]; } bounds;
typedef struct { uint32_t first, count; } span;
typedef struct { bounds box; uint32_t count; } bin;
typedef struct { float cost, lo, extent; unsigned axis, cut; } split;
typedef struct {
    const zrtgi_triangle *triangles;
    zrtgi_bvh_node *nodes;
    uint32_t *indices;
    uint32_t used, capacity;
    unsigned arity;
} builder;

static bounds empty_box(void)
{
    return (bounds){{FLT_MAX, FLT_MAX, FLT_MAX}, {-FLT_MAX, -FLT_MAX, -FLT_MAX}};
}

static bounds join(bounds a, bounds b)
{
    for (unsigned i = 0; i < 3; ++i) {
        a.lo[i] = fminf(a.lo[i], b.lo[i]);
        a.hi[i] = fmaxf(a.hi[i], b.hi[i]);
    }
    return a;
}

static bounds triangle_box(const zrtgi_triangle *t)
{
    bounds b;
    for (unsigned i = 0; i < 3; ++i) {
        b.lo[i] = fminf(t->a.v[i], fminf(t->b.v[i], t->c.v[i]));
        b.hi[i] = fmaxf(t->a.v[i], fmaxf(t->b.v[i], t->c.v[i]));
    }
    return b;
}

static float center(bounds b, unsigned axis)
{
    return 0.5f * (b.lo[axis] + b.hi[axis]);
}

static float area(bounds b)
{
    float x = b.hi[0] - b.lo[0], y = b.hi[1] - b.lo[1], z = b.hi[2] - b.lo[2];
    return x*y + x*z + y*z; /* Common factor of two cancels in SAH. */
}

static unsigned bin_index(bounds b, split s)
{
    float p = (center(b, s.axis) - s.lo) / s.extent;
    return (unsigned)fminf(BINS - 1, fmaxf(0, p * BINS));
}

static void score_bins(const bin bins[BINS], split candidate, split *best)
{
    bounds left = empty_box(), right = empty_box();
    float cost_right[BINS];
    uint32_t n_left = 0, n_right = 0;
    for (unsigned i = BINS - 1; i > 0; --i) {
        n_right += bins[i].count;
        right = join(right, bins[i].box);
        cost_right[i] = n_right ? area(right) * n_right : INFINITY;
    }
    for (unsigned i = 0; i + 1 < BINS; ++i) {
        n_left += bins[i].count;
        left = join(left, bins[i].box);
        if (!n_left) continue;
        float cost = area(left) * n_left + cost_right[i + 1];
        if (cost < best->cost) {
            candidate.cut = i;
            candidate.cost = cost;
            *best = candidate;
        }
    }
}

static void score_axis(const builder *b, span s, split candidate, split *best)
{
    if (!(candidate.extent > 0)) return;
    bin bins[BINS] = {0};
    for (unsigned i = 0; i < BINS; ++i) bins[i].box = empty_box();
    for (uint32_t i = 0; i < s.count; ++i) {
        bounds box = triangle_box(&b->triangles[b->indices[s.first + i]]);
        unsigned k = bin_index(box, candidate);
        bins[k].box = join(bins[k].box, box);
        ++bins[k].count;
    }
    score_bins(bins, candidate, best);
}

static bounds span_box(const builder *b, span s, bounds *centroids)
{
    bounds box = empty_box();
    *centroids = empty_box();
    for (uint32_t i = 0; i < s.count; ++i) {
        bounds t = triangle_box(&b->triangles[b->indices[s.first + i]]);
        box = join(box, t);
        bounds c;
        for (unsigned axis = 0; axis < 3; ++axis)
            c.lo[axis] = c.hi[axis] = center(t, axis);
        *centroids = join(*centroids, c);
    }
    return box;
}

static uint32_t partition(builder *b, span s, split best)
{
    uint32_t left = 0, right = s.count;
    while (left < right) {
        uint32_t *p = &b->indices[s.first + left];
        bounds box = triangle_box(&b->triangles[*p]);
        if (bin_index(box, best) <= best.cut) {
            ++left;
        } else {
            uint32_t *q = &b->indices[s.first + --right];
            uint32_t tmp = *p;
            *p = *q;
            *q = tmp;
        }
    }
    return left;
}

static unsigned split_span(builder *b, span s, span *children)
{
    if (s.count <= LEAF) return 0;
    bounds centers;
    bounds box = span_box(b, s, &centers);
    split best = {.cost = INFINITY};
    for (unsigned axis = 0; axis < 3; ++axis) {
        split candidate = {.lo = centers.lo[axis],
                           .extent = centers.hi[axis] - centers.lo[axis], .axis = axis};
        score_axis(b, s, candidate, &best);
    }
    /* Model one node visit. Degenerate or overlapping spans may remain leaves. */
    if (!(best.cost + area(box) < area(box) * s.count)) return 0;
    uint32_t middle = partition(b, s, best);
    children[0] = (span){s.first, middle};
    children[1] = (span){s.first + middle, s.count - middle};
    return 2;
}

static unsigned group_children(builder *b, span s, span children[4], unsigned depth)
{
    if (depth == MAX_DEPTH || s.count <= LEAF) return 0;
    span halves[2];
    if (!split_span(b, s, halves)) return 0;
    unsigned used = 0;
    for (unsigned i = 0; i < 2; ++i) {
        unsigned n = b->arity == 4 ? split_span(b, halves[i], children + used) : 0;
        if (!n) children[used++] = halves[i];
        else used += n;
    }
    return used;
}

static bool build_node(builder *b, span s, unsigned depth)
{
    if (b->used == b->capacity) return false;
    zrtgi_bvh_node *node = &b->nodes[b->used++];
    *node = (zrtgi_bvh_node){0};
    bounds centers;
    bounds box = span_box(b, s, &centers);
    for (unsigned i = 0; i < 3; ++i) {
        node->lo[i] = box.lo[i];
        node->hi[i] = box.hi[i];
    }
    span children[4];
    node->arity = group_children(b, s, children, depth);
    if (!node->arity) {
        node->first = s.first;
        node->count = s.count;
    }
    for (unsigned i = 0; i < node->arity; ++i) {
        node->child[i] = b->used;
        if (!build_node(b, children[i], depth + 1)) return false;
    }
    return true;
}

static bool triangle_valid(const zrtgi_triangle *t)
{
    return zr_vector(t->a) && zr_vector(t->b) && zr_vector(t->c);
}

static bool init_indices(const zrtgi_triangle *triangles, uint32_t count, uint32_t *indices)
{
    for (uint32_t i = 0; i < count; ++i) {
        if (!triangle_valid(&triangles[i]) || !zr_color(triangles[i].albedo, 1)) return false;
        indices[i] = i;
    }
    return true;
}

bool zrtgi_bvh_build(zrtgi_bvh *out, const zrtgi_triangle *triangles,
                     uint32_t count, unsigned arity, zrtgi_bvh_node *nodes,
                     uint32_t node_capacity, uint32_t *indices, uint32_t index_capacity)
{
    if (!out) return false;
    *out = (zrtgi_bvh){0};
    if (!triangles || !nodes || !indices || !count || !node_capacity ||
        index_capacity < count || (arity != 2 && arity != 4)) return false;
    if (sizeof(*triangles) > SIZE_MAX / count ||
        sizeof(*nodes) > SIZE_MAX / node_capacity) return false;
    if (!init_indices(triangles, count, indices)) return false;
    builder b = {triangles, nodes, indices, 0, node_capacity, arity};
    if (!build_node(&b, (span){0, count}, 0)) return false;
    *out = (zrtgi_bvh){triangles, nodes, indices, count, b.used};
    return true;
}

static bool ray_valid(const zrtgi_ray *ray)
{
    return ray && zr_vector(ray->origin) && zr_vector(ray->direction) &&
           zr_dot(ray->direction, ray->direction) > 0 &&
           ray->t_min >= 0 && isfinite(ray->t_max) && ray->t_min <= ray->t_max;
}

typedef struct { double v[3]; } dvec;

static dvec difference(zrtgi_vec3 a, zrtgi_vec3 b)
{
    return (dvec){{(double)a.v[0] - b.v[0], (double)a.v[1] - b.v[1],
                   (double)a.v[2] - b.v[2]}};
}

static dvec cross64(dvec a, dvec b)
{
    return (dvec){{a.v[1]*b.v[2]-a.v[2]*b.v[1], a.v[2]*b.v[0]-a.v[0]*b.v[2],
                   a.v[0]*b.v[1]-a.v[1]*b.v[0]}};
}

static double dot64(dvec a, dvec b)
{
    return a.v[0]*b.v[0] + a.v[1]*b.v[1] + a.v[2]*b.v[2];
}

static bool intersect(const zrtgi_triangle *t, const zrtgi_ray *ray, zrtgi_hit *hit)
{
    dvec a = difference(t->b, t->a), b = difference(t->c, t->a);
    dvec d = difference(ray->direction, zr_vec(0, 0, 0));
    dvec p = cross64(d, b);
    double det = dot64(a, p);
    if (det == 0) return false;
    dvec offset = difference(ray->origin, t->a);
    double u = dot64(offset, p) / det;
    if (u < 0 || u > 1) return false;
    dvec q = cross64(offset, a);
    double v = dot64(d, q) / det;
    if (v < 0 || u + v > 1) return false;
    double distance = dot64(b, q) / det;
    if (distance < ray->t_min || distance > ray->t_max) return false;
    *hit = (zrtgi_hit){(float)distance, (float)u, (float)v, 0};
    return true;
}

zrtgi_trace_result zrtgi_intersect(const zrtgi_triangle *triangle,
                                  const zrtgi_ray *ray, zrtgi_hit *hit)
{
    if (!triangle || !hit || !ray_valid(ray) || !triangle_valid(triangle))
        return ZRTGI_INVALID;
    return intersect(triangle, ray, hit) ? ZRTGI_HIT : ZRTGI_MISS;
}

static double box_entry(const zrtgi_bvh_node *node, const zrtgi_ray *ray, float far)
{
    double near = ray->t_min, end = far;
    for (unsigned axis = 0; axis < 3; ++axis) {
        double origin = ray->origin.v[axis], d = ray->direction.v[axis];
        if (d == 0) {
            if (origin < node->lo[axis] || origin > node->hi[axis]) return INFINITY;
        } else {
            double a = (node->lo[axis] - origin) / d;
            double b = (node->hi[axis] - origin) / d;
            near = fmax(near, fmin(a, b));
            end = fmin(end, fmax(a, b));
            if (near > end) return INFINITY;
        }
    }
    return near;
}

static zrtgi_trace_result scan(const zrtgi_bvh *b, const zrtgi_bvh_node *node,
                              const zrtgi_ray *ray, bool any, zrtgi_hit *best)
{
    if (!node->count || node->first >= b->triangle_count ||
        node->count > b->triangle_count - node->first) return ZRTGI_INVALID;
    for (uint32_t i = 0; i < node->count; ++i) {
        uint32_t id = b->indices[node->first + i];
        if (id >= b->triangle_count) return ZRTGI_INVALID;
        zrtgi_hit hit;
        if (!intersect(&b->triangles[id], ray, &hit)) continue;
        if (any) return ZRTGI_HIT;
        if (hit.t > best->t || (hit.t == best->t && id >= best->triangle)) continue;
        hit.triangle = id;
        *best = hit;
    }
    return ZRTGI_MISS;
}

typedef struct { double entry; uint32_t index; } visit;

static bool push_children(const zrtgi_bvh *b, uint32_t parent, const zrtgi_ray *ray,
                          float far, visit stack[STACK], unsigned *used)
{
    const zrtgi_bvh_node *node = &b->nodes[parent];
    if (node->arity > 4 || node->arity > STACK - *used) return false;
    unsigned start = *used;
    for (unsigned i = 0; i < node->arity; ++i) {
        uint32_t index = node->child[i];
        if (index <= parent || index >= b->node_count) return false;
        double entry = box_entry(&b->nodes[index], ray, far);
        if (!isfinite(entry)) continue;
        unsigned j = (*used)++;
        while (j > start && stack[j - 1].entry < entry) {
            stack[j] = stack[j - 1];
            --j;
        }
        stack[j] = (visit){entry, index};
    }
    return true;
}

static zrtgi_trace_result traverse(const zrtgi_bvh *b, const zrtgi_ray *ray,
                                   bool any, zrtgi_hit *hit)
{
    visit stack[STACK] = {{box_entry(b->nodes, ray, ray->t_max), 0}};
    unsigned used = 1;
    zrtgi_hit best = {.t = ray->t_max, .triangle = UINT32_MAX};
    while (used) {
        visit v = stack[--used];
        /* Keep ties after float rounding so traversal order cannot change the ID. */
        float far = fminf(ray->t_max, nextafterf(best.t, INFINITY));
        if (v.entry > far) continue;
        const zrtgi_bvh_node *node = &b->nodes[v.index];
        if (node->arity) {
            if (!push_children(b, v.index, ray, far, stack, &used)) return ZRTGI_INVALID;
        } else {
            zrtgi_trace_result result = scan(b, node, ray, any, &best);
            if (result != ZRTGI_MISS) return result;
        }
    }
    if (best.triangle == UINT32_MAX) return ZRTGI_MISS;
    *hit = best;
    return ZRTGI_HIT;
}

zrtgi_trace_result zr_closest(const zrtgi_bvh *bvh, const zrtgi_ray *ray, zrtgi_hit *hit)
{
    return traverse(bvh, ray, false, hit);
}

zrtgi_trace_result zr_any(const zrtgi_bvh *bvh, const zrtgi_ray *ray)
{
    return traverse(bvh, ray, true, NULL);
}

zrtgi_trace_result zrtgi_closest(const zrtgi_bvh *bvh, const zrtgi_ray *ray, zrtgi_hit *hit)
{
    if (!zr_tree(bvh) || !ray_valid(ray) || !hit) return ZRTGI_INVALID;
    return zr_closest(bvh, ray, hit);
}

zrtgi_trace_result zrtgi_any(const zrtgi_bvh *bvh, const zrtgi_ray *ray)
{
    if (!zr_tree(bvh) || !ray_valid(ray)) return ZRTGI_INVALID;
    return zr_any(bvh, ray);
}
