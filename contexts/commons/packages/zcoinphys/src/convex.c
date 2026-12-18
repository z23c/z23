/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Expand a tetrahedron inside B - A. Negative face distances put the
   origin outside the current hull. A separating support plane ends the
   search immediately. Retain both witnesses for contact interpolation. */
typedef struct {
    Vec p, a;
} Vertex;
typedef struct {
    int i, j, k;
    Vec n;
    double d;
} Face;
typedef struct {
    const Body *a, *b;
    const Fixture *box;
    Vertex v[80];
    Face f[160];
    int count;
} Hull;

Vec coin_support(const Body *a, Vec d)
{
    Vec radial = cross(a->axis, cross(d, a->axis));
    Vec p = offset(a->center, a->axis, dot(d, a->axis) < 0 ? -H : H);
    double r = length(radial);
    return r > 1e-14 ? offset(p, radial, R / r) : p;
}

static Vertex support(const Hull *h, Vec n)
{
    Vec a = coin_support(h->a, mul(n, -1)), b;
    if (h->b)
        b = coin_support(h->b, n);
    else {
        Vec e = h->box->extent;
        b = add(h->box->center, (Vec){copysign(e.x, n.x), copysign(e.y, n.y), copysign(e.z, n.z)});
    }
    return (Vertex){sub(b, a), a};
}

static void facet(Hull *h, int i, int j, int k, Vec interior)
{
    Vec p = h->v[i].p;
    Vec n = cross(sub(h->v[j].p, p), sub(h->v[k].p, p));
    if (length(n) < 1e-22) return;
    n = unit(n);
    if (dot(n, sub(interior, p)) > 0) {
        n = mul(n, -1);
        int t = i;
        i = j;
        j = t;
    }
    if (h->count < 160) h->f[h->count++] = (Face){i, j, k, n, dot(n, p)};
}

typedef struct {
    int a, b;
} Edge;

static int border(Edge *e, int size, int i, int j)
{
    for (int k = 0; k < size; k++) {
        if (e[k].a == j && e[k].b == i) {
            e[k] = e[size - 1];
            return size - 1;
        }
    }
    e[size] = (Edge){i, j};
    return size + 1;
}

static void expand(Hull *h, int k, Vec interior)
{
    Edge edges[480];
    int size = 0;
    for (int i = h->count - 1; i >= 0; i--) {
        Face f = h->f[i];
        if (dot(f.n, h->v[k].p) <= f.d + 1e-14) continue;
        size = border(edges, size, f.i, f.j);
        size = border(edges, size, f.j, f.k);
        size = border(edges, size, f.k, f.i);
        h->f[i] = h->f[--h->count];
    }
    for (int i = 0; i < size; i++)
        facet(h, edges[i].a, edges[i].b, k, interior);
}

/* Coplanar triangles may share a support plane. Choose the one containing
   the perpendicular projection before interpolating the coin witness. */
static Vec witness(const Hull *h, Face nearest)
{
    double best = INFINITY;
    Vec answer = h->v[nearest.i].a;
    for (int i = 0; i < h->count; i++) {
        Face f = h->f[i];
        if (dot(f.n, nearest.n) < .999999) continue;
        Vertex a = h->v[f.i], b = h->v[f.j], c = h->v[f.k];
        Vec u = sub(b.p, a.p), v = sub(c.p, a.p), r = sub(mul(nearest.n, nearest.d), a.p);
        double area = dot(cross(u, v), f.n);
        double s = dot(cross(r, v), f.n) / area, t = dot(cross(u, r), f.n) / area;
        s = fmin(1, fmax(0, s));
        t = fmin(1 - s, fmax(0, t));
        double error = length(sub(r, add(mul(u, s), mul(v, t))));
        if (error < best) {
            best = error;
            answer = add(a.a, add(mul(sub(b.a, a.a), s), mul(sub(c.a, a.a), t)));
        }
    }
    return answer;
}

static Vec seed(Hull *h, Vec n)
{
    h->v[0] = support(h, n);
    h->v[1] = support(h, mul(n, -1));
    Vec line = sub(h->v[1].p, h->v[0].p);
    h->v[2] = support(h, orthogonal(unit(line)));
    h->v[3] = support(h, unit(cross(line, sub(h->v[2].p, h->v[0].p))));
    Vec center = mul(add(add(h->v[0].p, h->v[1].p), add(h->v[2].p, h->v[3].p)), .25);
    for (int k = 0; k < 4; k++)
        facet(h, k, (k + 1) % 4, (k + 2) % 4, center);
    return center;
}

/* When a supporting segment meets a cap, intersect its projection
   with the cap circle. Two endpoints retain the edge pivot. */
static void chord(Vec center, Vec p, Vec dir, double extent, double depth, Patch *m)
{
    Vec d = reject(sub(p, center), m->normal);
    double t = -dot(dir, d);
    double square = R * R - dot(d, d) + t * t;
    if (square <= 0) return;
    double lo = fmax(-extent, t - sqrt(square)), hi = fmin(extent, t + sqrt(square));
    if (hi - lo < 1e-8) return;
    m->count = 0;
    contact(m, offset(p, dir, lo), depth);
    contact(m, offset(p, dir, hi), depth);
}

static void cap_edge(const Hull *h, Patch *m, double depth)
{
    Vec n = m->normal;
    if (h->b) {
        const Body *a = h->a, *b = h->b;
        if (fabs(dot(a->axis, n)) < 1e-7) {
            a = h->b;
            b = h->a;
            n = mul(n, -1);
        }
        if (length(cross(a->axis, n)) > 1e-7 || fabs(dot(b->axis, n)) > 1e-7) return;
        chord(a->center, offset(b->center, n, R), b->axis, H, depth, m);
        return;
    }
    if (length(cross(h->a->axis, n)) > 1e-7) return;
    Vec e = h->box->extent;
    Vec v = {copysign(e.x, n.x), copysign(e.y, n.y), copysign(e.z, n.z)};
    if (fabs(n.x) < 1e-8 && fabs(n.y * n.z) > 1e-10) {
        v.x = 0;
        chord(h->a->center, add(h->box->center, v), (Vec){1, 0, 0}, e.x, depth, m);
    } else if (fabs(n.y) < 1e-8 && fabs(n.x * n.z) > 1e-10) {
        v.y = 0;
        chord(h->a->center, add(h->box->center, v), (Vec){0, 1, 0}, e.y, depth, m);
    } else if (fabs(n.z) < 1e-8 && fabs(n.x * n.y) > 1e-10) {
        v.z = 0;
        chord(h->a->center, add(h->box->center, v), up, e.z, depth, m);
    }
}
bool coin_skew(const Body *a, const Body *b, const Fixture *box, Patch *m)
{
    Hull h;
    h.a = a;
    h.b = b;
    h.box = box;
    h.count = 0;
    Vec interior = seed(&h, a->axis);
    for (int i = 4; i < 80 && h.count; i++) {
        Face f = h.f[0];
        for (int j = 1; j < h.count; j++)
            if (h.f[j].d < f.d) f = h.f[j];
        h.v[i] = support(&h, f.n);
        double depth = dot(h.v[i].p, f.n);
        if (depth < -SKIN) return true;
        if (depth - f.d < 1e-10) {
            m->normal = f.n;
            contact(m, offset(witness(&h, f), f.n, depth * .5), depth);
            cap_edge(&h, m, depth);
            return true;
        }
        expand(&h, i, interior);
    }
    return false;
}
