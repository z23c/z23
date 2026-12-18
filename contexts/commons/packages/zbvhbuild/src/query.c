/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
#include <float.h>
#include <string.h>

typedef struct {
    zb_ray ray;
    int x, y, z;
    double sx, sy, sz;
} frame;
typedef struct { uint32_t index; double near; } entry;

static bool prepare(frame *f, zb_ray r)
{
    if (!valid_vec(r.origin) || !valid_vec(r.dir)) return false;
    if (!(r.t_min >= 0 && r.t_min < r.t_max)) return false;
    int z = 0;
    for (int i = 1; i < 3; ++i)
        if (fabs(r.dir.x[i]) > fabs(r.dir.x[z])) z = i;
    double d = r.dir.x[z];
    if (fabs(d) < 1e-100) return false;
    int x = (z+1)%3, y = (z+2)%3;
    if (d < 0) { int tmp = x; x = y; y = tmp; }
    *f = (frame){r, x, y, z, r.dir.x[x]/d, r.dir.x[y]/d, 1/d};
    return true;
}

static zb_vec shear(const frame *f, zb_vec p)
{
    zb_vec d = sub(p, f->ray.origin);
    double z = d.x[f->z];
    return (zb_vec){{d.x[f->x] - f->sx*z, d.x[f->y] - f->sy*z, f->sz*z}};
}

static double edge(zb_vec a, zb_vec b)
{
    /* Round both products before subtraction so reversing an edge negates it. */
    volatile double p = a.x[0]*b.x[1], q = a.x[1]*b.x[0];
    return p - q;
}

static zb_hit intersect(const frame *f, const zb_tri *tri)
{
    zb_vec a = shear(f, tri->a), b = shear(f, tri->b), c = shear(f, tri->c);
    double w = edge(c,b), u = edge(a,c), v = edge(b,a);
    if ((w < 0 || u < 0 || v < 0) && (w > 0 || u > 0 || v > 0))
        return (zb_hit){0};
    double det = w + u + v;
    if (!det) return (zb_hit){0};
    double t = (w/det)*a.x[2] + (u/det)*b.x[2] + (v/det)*c.x[2];
    if (a.x[2] == b.x[2] && b.x[2] == c.x[2]) t = a.x[2];
    if (!(t >= f->ray.t_min && t < f->ray.t_max)) return (zb_hit){0};
    zb_vec normal = cross(sub(tri->b, tri->a), sub(tri->c, tri->a));
    if (!normal.x[0] && !normal.x[1] && !normal.x[2]) return (zb_hit){0};
    return (zb_hit){true, 0, 0, t, u/det, v/det, normal};
}

zb_hit zb_triangle(const zb_tri *tri, zb_ray ray)
{
    frame f;
    if (!tri || !valid_tri(*tri) || !prepare(&f, ray)) return (zb_hit){0};
    return intersect(&f, tri);
}

static double slab(zb_box b, const zb_ray *r)
{
    double lo = r->t_min, hi = r->t_max;
    for (int i = 0; i < 3; ++i) {
        double o = r->origin.x[i], d = r->dir.x[i];
        if (!d) {
            if (o < b.lo.x[i] || o > b.hi.x[i]) return INFINITY;
            continue;
        }
        double a = (b.lo.x[i]-o)/d, z = (b.hi.x[i]-o)/d;
        if (d < 0) { double tmp = a; a = z; z = tmp; }
        if (a > lo) lo = a;
        if (z < hi) hi = z;
    }
    /* Outward rounding keeps equal-distance candidates for the ID tie break. */
    double near = lo - 16*DBL_EPSILON*lo - DBL_MIN;
    return near <= hi ? near : INFINITY;
}

static bool scan(const zb_tree *t, const zb_node *node, const frame *f,
                 zb_hit *best, bool any)
{
    for (uint32_t i = 0; i < node->count; ++i) {
        uint32_t id = t->ids[node->first+i];
        zb_hit h = intersect(f, &t->tris[id]);
        ++best->tested;
        if (!h.hit) continue;
        if (!best->hit || h.t < best->t || (h.t == best->t && id < best->prim_id)) {
            h.prim_id = id;
            h.tested = best->tested;
            *best = h;
            if (any) return true;
        }
    }
    return false;
}

static zb_hit trace(const zb_tree *t, zb_ray r, bool any)
{
    frame f;
    zb_hit best = {0};
    if (!ready(t) || !prepare(&f, r)) return best;
    entry stack[ZB_STACK] = {{0, slab(t->nodes[0].box, &r)}};
    int top = 1;
    while (top) {
        entry e = stack[--top];
        double limit = best.hit ? best.t : r.t_max;
        if (e.near >= limit) continue;
        const zb_node *node = t->nodes + e.index;
        if (node->count) {
            if (scan(t, node, &f, &best, any)) return best;
            continue;
        }
        uint32_t i = node->first;
        entry a = {i, slab(t->nodes[i].box, &r)};
        entry b = {i+1, slab(t->nodes[i+1].box, &r)};
        if (a.near > b.near) { entry tmp = a; a = b; b = tmp; }
        if (b.near < limit) stack[top++] = b;
        if (a.near < limit) stack[top++] = a;
    }
    return best;
}

zb_hit zb_closest(const zb_tree *tree, zb_ray ray)
{
    return trace(tree, ray, false);
}

bool zb_any(const zb_tree *tree, zb_ray ray)
{
    return trace(tree, ray, true).hit;
}

static uint64_t mix(uint64_t h, uint64_t word)
{
    for (int i = 0; i < 8; ++i) {
        h = (h ^ (word & 255)) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}

static uint64_t bits(double d)
{
    uint64_t word;
    static_assert(sizeof word == sizeof d);
    memcpy(&word, &d, sizeof word);
    return d == 0 ? 0 : word;
}

uint64_t zb_digest(const zb_tree *tree, const zb_ray *rays, size_t n)
{
    if (!tree || (!rays && n) || n > SIZE_MAX/sizeof *rays) return 0;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i) {
        zb_hit hit = zb_closest(tree, rays[i]);
        h = mix(h, hit.hit ? hit.prim_id : UINT32_MAX);
        if (!hit.hit) continue;
        h = mix(mix(mix(h, bits(hit.t)), bits(hit.u)), bits(hit.v));
        for (int j = 0; j < 3; ++j) h = mix(h, bits(hit.normal.x[j]));
    }
    return h;
}
