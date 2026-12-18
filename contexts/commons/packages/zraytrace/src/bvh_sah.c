/* SPDX-License-Identifier: Apache-2.0 */
#include "vector.h"
static bool valid_triangle(const zrt_triangle *t)
{
    if (!t || !bounded(t->a) || !bounded(t->b) || !bounded(t->c)) return false;
    if (!color(t->rgb) || !(t->f0 >= 0 && t->f0 <= 1)) return false;
    zrt_vec e, f, n;
    add_scaled(e, t->b, t->a, -1);
    add_scaled(f, t->c, t->a, -1);
    cross(n, e, f);
    return unit(n, n);
}

static double centroid_sum(const zrt_triangle *t, int k)
{
    return t->a[k] + t->b[k] + t->c[k];
}

typedef struct {
    int axis, cut;
    double start, scale, cost;
} split;

static int bin(double x, double start, double scale)
{
    return (int)fmin(7, (x-start)*scale);
}

static void expand(zrt_node *n, const zrt_vec lo, const zrt_vec hi)
{
    for (int k = 0; k < 3; ++k) {
        n->lo[k] = n->count ? fmin(n->lo[k], lo[k]) : lo[k];
        n->hi[k] = n->count ? fmax(n->hi[k], hi[k]) : hi[k];
    }
}

static void include_triangle(zrt_node *n, const zrt_triangle *t)
{
    expand(n, t->a, t->a);
    ++n->count;
    expand(n, t->b, t->b);
    expand(n, t->c, t->c);
}

/* Common parent area and constant traversal cost cancel between cuts. */
static double cost(const zrt_node *bins, int begin, int end)
{
    zrt_node box = {0};
    for (int i = begin; i < end; ++i) {
        if (!bins[i].count) continue;
        expand(&box, bins[i].lo, bins[i].hi);
        box.count += bins[i].count;
    }
    if (!box.count) return (double)INFINITY;
    zrt_vec d;
    add_scaled(d, box.hi, box.lo, -1);
    return box.count*(d[0]*d[1] + d[1]*d[2] + d[2]*d[0]);
}

static void evaluate(const zrt_bvh *b, const zrt_node *n, int k, split *best)
{
    double lo = 4*far_m, hi = -lo;
    for (size_t i = n->first; i < n->first+n->count; ++i) {
        double c = centroid_sum(b->triangles+b->order[i], k);
        lo = fmin(lo, c);
        hi = fmax(hi, c);
    }
    if (hi-lo < 1e-30) return;
    double scale = 8/(hi-lo);
    zrt_node bins[8] = {0};
    for (size_t i = n->first; i < n->first+n->count; ++i) {
        const zrt_triangle *t = b->triangles+b->order[i];
        include_triangle(&bins[bin(centroid_sum(t,k), lo, scale)], t);
    }
    for (int i = 1; i < 8; ++i) {
        double c = cost(bins,0,i) + cost(bins,i,8);
        if (c < best->cost) *best = (split){k,i,lo,scale,c};
    }
}

static size_t partition(zrt_bvh *b, const zrt_node *n, unsigned depth)
{
    /* Reserve the final ten levels for balanced splits, even for 4096 items. */
    if (depth >= 32) return n->count/2;
    split s = {.cost=(double)INFINITY};
    for (int k = 0; k < 3; ++k) evaluate(b,n,k,&s);
    if (!s.cut) return n->count/2;
    size_t j = n->first;
    for (size_t i = j; i < n->first+n->count; ++i) {
        size_t id = b->order[i];
        double x = centroid_sum(b->triangles+id, s.axis);
        if (bin(x,s.start,s.scale) >= s.cut) continue;
        b->order[i] = b->order[j];
        b->order[j++] = id;
    }
    return j-n->first;
}

enum { stack_size = 43 };
static void bounds(zrt_bvh *b, zrt_node *n)
{
    for (int k = 0; k < 3; ++k) {
        double lo = far_m, hi = -far_m;
        for (size_t i = n->first; i < n->first + n->count; ++i) {
            const zrt_triangle *t = &b->triangles[b->order[i]];
            lo = fmin(lo, fmin(t->a[k], fmin(t->b[k], t->c[k])));
            hi = fmax(hi, fmax(t->a[k], fmax(t->b[k], t->c[k])));
        }
        /* Expand slabs conservatively for grazing hits. */
        double pad = 1e-12 * (1 + fmax(fabs(lo), fabs(hi)));
        n->lo[k] = lo - pad;
        n->hi[k] = hi + pad;
    }
}

bool zrt_bvh_build(zrt_bvh *b, const zrt_triangle *t, size_t count)
{
    if (!b) return false;
    memset(b, 0, sizeof *b);
    if (!t || !count || count > ZRT_MAX_TRIANGLES) return false;
    for (size_t i = 0; i < count; ++i)
        if (!valid_triangle(t+i)) return false;
    b->triangles = t;
    b->count = count;
    b->nodes[0].count = count;
    b->used = 1;
    for (size_t i = 0; i < count; ++i) b->order[i] = i;
    size_t level_end = 1;
    unsigned depth = 0;
    for (size_t i = 0; i < b->used; ++i) {
        if (i == level_end) {
            ++depth;
            level_end = b->used;
        }
        zrt_node *n = &b->nodes[i];
        bounds(b, n);
        if (n->count <= 4) continue;
        size_t half = partition(b, n, depth);
        n->child = b->used;
        b->nodes[b->used++] = (zrt_node){.first=n->first, .count=half};
        b->nodes[b->used++] = (zrt_node){.first=n->first+half, .count=n->count-half};
    }
    b->backend = ZRT_BACKEND_CPU_REF;
    return true;
}

static bool triangle_hit(const zrt_triangle *t, const zrt_ray *r, size_t idx, zrt_hit *h)
{
    zrt_vec e, f, p, q, s;
    add_scaled(e, t->b, t->a, -1);
    add_scaled(f, t->c, t->a, -1);
    cross(p, r->dir, f);
    double det = dot(e, p);
    if (fabs(det) < 1e-15) return false;
    add_scaled(s, r->origin, t->a, -1);
    double u = dot(s, p)/det;
    if (u < 0 || u > 1) return false;
    cross(q, s, e);
    double v = dot(r->dir, q)/det;
    if (v < 0 || u+v > 1) return false;
    double d = dot(f, q)/det;
    if (d < r->t_min || d > r->t_max) return false;
    *h = (zrt_hit){.t=d, .u=u, .v=v, .tri_idx=idx};
    add_scaled(h->pos, r->origin, r->dir, d);
    cross(h->normal, e, f);
    unit(h->normal, h->normal);
    if (det < 0)
        for (int k = 0; k < 3; ++k) h->normal[k] = -h->normal[k];
    return true;
}

bool zrt_intersect(const zrt_triangle *t, const zrt_ray *r, zrt_hit *h)
{
    if (!h) return false;
    memset(h, 0, sizeof *h);
    return valid_triangle(t) && valid_ray(r) && triangle_hit(t, r, 0, h);
}

static bool overlaps(const zrt_node *n, const zrt_ray *r, double end)
{
    double start = r->t_min;
    for (int k = 0; k < 3; ++k) {
        double a = n->lo[k]-r->origin[k], b = n->hi[k]-r->origin[k];
        double d = r->dir[k];
        if (fabs(d) < 1e-100) {
            if (a > 1e-88 || b < -1e-88) return false;
            continue;
        }
        start = fmax(start, (d > 0 ? a : b)/d);
        end = fmin(end, (d > 0 ? b : a)/d);
        if (start > end) return false;
    }
    return true;
}

static bool trace(const zrt_bvh *b, const zrt_ray *r, zrt_hit *best, size_t *tests)
{
    size_t stack[stack_size] = {0}, top = 1;
    double end = r->t_max;
    bool found = false;
    while (top) {
        const zrt_node *n = &b->nodes[stack[--top]];
        if (!overlaps(n, r, end)) continue;
        if (n->child) {
            stack[top++] = n->child + 1;
            stack[top++] = n->child;
            continue;
        }
        for (size_t i = n->first; i < n->first+n->count; ++i) {
            size_t idx = b->order[i];
            zrt_hit h;
            if (tests) ++*tests;
            if (!triangle_hit(b->triangles+idx, r, idx, &h)) continue;
            if (!best) return true;
            if (h.t > end || (found && h.t == end && idx >= best->tri_idx)) continue;
            *best = h;
            end = h.t;
            found = true;
        }
    }
    return found;
}

bool zrt_bvh_intersect(const zrt_bvh *b, const zrt_ray *r, zrt_hit *h, size_t *tests)
{
    if (tests) *tests = 0;
    if (!h) return false;
    memset(h, 0, sizeof *h);
    return ready(b) && valid_ray(r) && trace(b, r, h, tests);
}

bool zrt_trace_any_hit(const zrt_bvh *b, const zrt_ray *r)
{
    return ready(b) && valid_ray(r) && trace(b, r, NULL, NULL);
}

bool zrt_trace_closest(const zrt_bvh *b, const zrt_ray *r, zrt_hit *h)
{
    return zrt_bvh_intersect(b, r, h, NULL);
}

bool zrt_bvh_occluded(const zrt_bvh *b, const zrt_ray *r)
{
    return zrt_trace_any_hit(b, r);
}
