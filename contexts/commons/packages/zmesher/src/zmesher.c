/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmesher/zmesher.h"
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <string.h>

typedef long double real;
typedef zmsh_point P;
typedef zmsh_tri T;
typedef struct {
    real x, y;
} V;
static bool coord(double x) { return isfinite(x) && fabs(x) <= 1e30; }
static bool valid(P p) { return coord(p.x) && coord(p.y); }
static V diff(P a, P b) { return (V){(real)a.x - b.x, (real)a.y - b.y}; }
static real cross(V a, V b) { return a.x * b.y - a.y * b.x; }
static real dot(V a, V b) { return a.x * b.x + a.y * b.y; }
static real sq(V a) { return dot(a, a); }
static real orient(P a, P b, P c) { return cross(diff(b, a), diff(c, a)); }
static real area2(const P *p, T t) { return orient(p[t.v[0]], p[t.v[1]], p[t.v[2]]); }
static real angle(P a, P b, P c) {
    V u = diff(b, a), v = diff(c, a);
    return atan2l(fabsl(cross(u, v)), dot(u, v));
}
bool zmsh_tri_quality(P a, P b, P c, zmsh_tri_metrics *out) {
    if (!out)
        return false;
    *out = (zmsh_tri_metrics){0};
    if (!valid(a) || !valid(b) || !valid(c))
        return false;
    real s = orient(a, b, c);
    if (fabsl(s) < 1e-50L)
        return false;
    real x = angle(a, b, c), y = angle(b, c, a), z = angle(c, a, b);
    real u = sqrtl(sq(diff(a, b))), v = sqrtl(sq(diff(b, c))), w = sqrtl(sq(diff(c, a)));
    *out = (zmsh_tri_metrics){s / 2, fminl(x, fminl(y, z)), fmaxl(x, fmaxl(y, z)),
                              u * v * w * (u + v + w) / (4 * s * s)};
    return true;
}

typedef struct {
    const P *p;
    size_t n;
    P outer[3];
} domain;
static P point(const domain *d, size_t i) { return i < d->n ? d->p[i] : d->outer[i - d->n]; }
static bool init(domain *d) {
    P lo = d->p[0], hi = lo;
    for (size_t i = 0; i < d->n; i++) {
        P a = d->p[i];
        if (!valid(a))
            return false;
        for (size_t j = 0; j < i; j++)
            if (a.x == d->p[j].x && a.y == d->p[j].y)
                return false;
        lo.x = fmin(lo.x, a.x);
        lo.y = fmin(lo.y, a.y);
        hi.x = fmax(hi.x, a.x);
        hi.y = fmax(hi.y, a.y);
    }
    double r = 4096 * fmax(hi.x - lo.x, hi.y - lo.y);
    d->outer[0] = (P){lo.x - r, lo.y - r};
    d->outer[1] = (P){lo.x + 2 * r, lo.y - r};
    d->outer[2] = (P){lo.x - r, lo.y + 2 * r};
    return orient(d->outer[0], d->outer[1], d->outer[2]) > 0;
}
static bool inside(const domain *d, T t, P q) {
    V a = diff(point(d, t.v[0]), q), b = diff(point(d, t.v[1]), q), c = diff(point(d, t.v[2]), q);
    real x = sq(a) * cross(b, c), y = sq(b) * cross(c, a), z = sq(c) * cross(a, b);
    return x + y + z > 16 * LDBL_EPSILON * (fabsl(x) + fabsl(y) + fabsl(z));
}
// The face and edge fields form independent arrays. Cancel reversed edges
// as faces leave the triangulation, retaining only the cavity boundary.
static bool toggle(zmsh_work *w, size_t limit, size_t *k, size_t a, size_t b) {
    for (size_t i = 0; i < *k; i++) {
        if (w[i].from == b && w[i].to == a) {
            --*k;
            w[i].from = w[*k].from;
            w[i].to = w[*k].to;
            return true;
        }
    }
    if (*k == limit)
        return false;
    w[*k].from = a;
    w[*k].to = b;
    (*k)++;
    return true;
}
static size_t insert(const domain *d, zmsh_work *w, size_t limit, size_t m, size_t i) {
    size_t keep = 0, k = 0;
    for (size_t j = 0; j < m; j++) {
        T t = w[j].face;
        if (!inside(d, t, d->p[i])) {
            w[keep++].face = t;
            continue;
        }
        for (int e = 0; e < 3; e++)
            if (!toggle(w, limit, &k, t.v[e], t.v[(e + 1) % 3]))
                return 0;
    }
    if (!k || k > limit - keep)
        return 0;
    for (size_t j = 0; j < k; j++) {
        size_t a = w[j].from, b = w[j].to;
        if (orient(point(d, a), point(d, b), d->p[i]) <= 0)
            return 0;
        w[keep++].face = (T){{a, b, i}};
    }
    return keep;
}
static bool has(T t, size_t a) { return t.v[0] == a || t.v[1] == a || t.v[2] == a; }
static size_t incidence(const T *t, size_t m, size_t a, size_t b) {
    size_t k = 0;
    for (size_t i = 0; i < m; i++)
        if (has(t[i], a) && has(t[i], b))
            k++;
    return k;
}
static bool complete(const domain *d, const T *t, size_t m) {
    for (size_t i = 0; i < m; i++) {
        for (size_t j = 0; j < d->n; j++)
            if (!has(t[i], j) && inside(d, t[i], d->p[j]))
                return false;
        for (int e = 0; e < 3; e++) {
            size_t a = t[i].v[e], b = t[i].v[(e + 1) % 3];
            if (incidence(t, m, a, b) == 2)
                continue;
            for (size_t j = 0; j < d->n; j++)
                if (orient(d->p[a], d->p[b], d->p[j]) < 0)
                    return false;
        }
    }
    return m > 0;
}
static size_t triangulate(domain *d, T *out, size_t cap, zmsh_work *w) {
    if (!init(d))
        return 0;
    size_t n = d->n, m = 1;
    w[0].face = (T){{n, n + 1, n + 2}};
    for (size_t i = 0; i < n; i++) {
        m = insert(d, w, 2 * n + 1, m, i);
        if (!m)
            return 0;
    }
    size_t k = 0;
    for (size_t i = 0; i < m; i++) {
        T t = w[i].face;
        if (t.v[0] >= n || t.v[1] >= n || t.v[2] >= n)
            continue;
        if (k == cap)
            return 0;
        out[k++] = t;
    }
    return complete(d, out, k) ? k : 0;
}
size_t zmsh_delaunay_2d(const P *p, size_t n, T *out, size_t cap, zmsh_work *w, size_t slots) {
    if (!out || cap > SIZE_MAX / sizeof *out)
        return 0;
    memset(out, 0, cap * sizeof *out);
    if (!p || !w || n < 3 || n > SIZE_MAX / sizeof *w / 2 - 1 || slots < 2 * n + 1)
        return 0;
    domain d = {.p = p, .n = n};
    size_t m = triangulate(&d, out, cap, w);
    memset(w, 0, (2 * n + 1) * sizeof *w);
    if (!m)
        memset(out, 0, cap * sizeof *out);
    return m;
}

static bool mesh_ok(zmsh_mesh m) {
    if (m.count > SIZE_MAX / sizeof *m.faces || m.n > SIZE_MAX / sizeof *m.points)
        return false;
    if (!m.points || !m.faces || !m.count || m.n < 3)
        return false;
    for (size_t i = 0; i < m.n; i++)
        if (!valid(m.points[i]))
            return false;
    for (size_t i = 0; i < m.count; i++) {
        T t = m.faces[i];
        for (int j = 0; j < 3; j++)
            if (t.v[j] >= m.n)
                return false;
        if (area2(m.points, t) <= 0)
            return false;
    }
    return true;
}
// In an oriented interior fan, each neighbor occurs exactly once as successor.
static void smooth_one(zmsh_mesh m, P *p, size_t a) {
    V sum = {0};
    size_t degree = 0;
    for (size_t i = 0; i < m.count; i++) {
        T t = m.faces[i];
        if (!has(t, a))
            continue;
        int e = t.v[0] == a ? 0 : (t.v[1] == a ? 1 : 2);
        size_t b = t.v[(e + 1) % 3];
        if (incidence(m.faces, m.count, a, b) != 2)
            return;
        sum.x += p[b].x;
        sum.y += p[b].y;
        degree++;
    }
    if (!degree)
        return;
    P old = p[a];
    p[a] = (P){sum.x / degree, sum.y / degree};
    for (size_t i = 0; i < m.count; i++) {
        if (area2(p, m.faces[i]) <= 0) {
            p[a] = old;
            return;
        }
    }
}
bool zmsh_laplacian_smooth(zmsh_mesh m, P *out, size_t cap) {
    if (!out || cap > SIZE_MAX / sizeof *out)
        return false;
    memset(out, 0, cap * sizeof *out);
    if (cap < m.n || !mesh_ok(m))
        return false;
    memcpy(out, m.points, m.n * sizeof *out);
    for (size_t i = 0; i < m.n; i++)
        smooth_one(m, out, i);
    return true;
}
static int longest(const P *p, T t) {
    int best = 0;
    real len = 0;
    for (int e = 0; e < 3; e++) {
        real s = sq(diff(p[t.v[e]], p[t.v[(e + 1) % 3]]));
        if (s > len) {
            len = s;
            best = e;
        }
    }
    return best;
}
static bool bisect(P *p, size_t n, T *t, size_t *count, size_t cap, size_t a, size_t b) {
    p[n] = (P){(p[a].x + p[b].x) / 2, (p[a].y + p[b].y) / 2};
    size_t end = *count;
    for (size_t j = 0; j < end; j++) {
        if (!has(t[j], a) || !has(t[j], b))
            continue;
        if (*count == cap)
            return false;
        T other = t[j];
        for (int k = 0; k < 3; k++) {
            if (t[j].v[k] == a)
                t[j].v[k] = n;
            if (other.v[k] == b)
                other.v[k] = n;
        }
        if (area2(p, t[j]) <= 0 || area2(p, other) <= 0)
            return false;
        t[(*count)++] = other;
    }
    return true;
}
static bool refine(real limit, P *p, size_t pc, size_t *n, T *t, size_t tc, size_t *count) {
    for (;;) {
        size_t i = *count;
        real largest = limit;
        for (size_t j = 0; j < *count; ++j) {
            real area = area2(p, t[j]) / 2;
            if (area > largest) {
                largest = area;
                i = j;
            }
        }
        if (i == *count)
            return true;
        int e = longest(p, t[i]);
        if (*n == pc || !bisect(p, *n, t, count, tc, t[i].v[e], t[i].v[(e + 1) % 3]))
            return false;
        (*n)++;
    }
}
static void clear_mesh(P *p, size_t pc, size_t *n, T *t, size_t tc, size_t *count) {
    if (n)
        *n = 0;
    if (count)
        *count = 0;
    if (p && pc <= SIZE_MAX / sizeof *p)
        memset(p, 0, pc * sizeof *p);
    if (t && tc <= SIZE_MAX / sizeof *t)
        memset(t, 0, tc * sizeof *t);
}
bool zmsh_refine_max_area(zmsh_mesh m, double limit, P *p, size_t pc, size_t *n, T *t, size_t tc,
                          size_t *count) {
    clear_mesh(p, pc, n, t, tc, count);
    if (!n || !count || !p || !t || pc > SIZE_MAX / sizeof *p || tc > SIZE_MAX / sizeof *t)
        return false;
    if (!isfinite(limit) || limit <= 0 || pc < m.n || tc < m.count || !mesh_ok(m))
        return false;
    memcpy(p, m.points, m.n * sizeof *p);
    memcpy(t, m.faces, m.count * sizeof *t);
    *n = m.n;
    *count = m.count;
    if (refine(limit, p, pc, n, t, tc, count))
        return true;
    clear_mesh(p, pc, n, t, tc, count);
    return false;
}

typedef zmsh_point3 Q;
typedef struct {
    real x, y, z;
} W;
static bool valid3(Q p) { return coord(p.x) && coord(p.y) && coord(p.z); }
static W sub(Q a, Q b) { return (W){(real)a.x - b.x, (real)a.y - b.y, (real)a.z - b.z}; }
static W normal(W a, W b) {
    return (W){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
static real product(W a, W b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static real length(W a) { return sqrtl(product(a, a)); }
static W scale(W a, real k) { return (W){a.x * k, a.y * k, a.z * k}; }
static W add(W a, W b) { return (W){a.x + b.x, a.y + b.y, a.z + b.z}; }
static real min_dihedral(const W f[4]) {
    real angle_min = 4;
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < i; j++) {
            real a = atan2l(length(normal(f[i], f[j])), -product(f[i], f[j]));
            angle_min = fminl(angle_min, a);
        }
    return angle_min;
}
bool zmsh_tet_quality(Q a, Q b, Q c, Q d, zmsh_tet_metrics *out) {
    if (!out)
        return false;
    *out = (zmsh_tet_metrics){0};
    if (!valid3(a) || !valid3(b) || !valid3(c) || !valid3(d))
        return false;
    W u = sub(b, a), v = sub(c, a), w = sub(d, a);
    W f[] = {normal(v, w), normal(w, u), normal(u, v), normal(sub(d, b), sub(c, b))};
    real jac = product(u, f[0]);
    if (jac < 1e-50L)
        return false;
    // Inward normals have magnitude twice face area. Cramer's rule gives
    // twice the Jacobian times the circumcenter displacement from a.
    real surface = length(f[0]) + length(f[1]) + length(f[2]) + length(f[3]);
    W center = add(add(scale(f[0], product(u, u)), scale(f[1], product(v, v))),
                   scale(f[2], product(w, w)));
    real radius = length(center) / (2 * jac);
    if (radius <= 0 || surface <= 0)
        return false;
    *out = (zmsh_tet_metrics){jac / 6, min_dihedral(f), 3 * (jac / surface) / radius};
    return true;
}
size_t zmsh_hex_to_tets(const Q *hex, size_t n, zmsh_tet *out, size_t cap) {
    if (!out || cap > SIZE_MAX / sizeof *out)
        return 0;
    memset(out, 0, cap * sizeof *out);
    if (!hex || n != 8 || cap < 6)
        return 0;
    static const size_t ring[] = {1, 2, 3, 7, 4, 5, 1};
    for (size_t i = 0; i < 6; i++) {
        zmsh_tet_metrics q;
        if (!zmsh_tet_quality(hex[0], hex[ring[i]], hex[ring[i + 1]], hex[6], &q))
            return 0;
    }
    for (size_t i = 0; i < 6; i++)
        out[i] = (zmsh_tet){{0, ring[i], ring[i + 1], 6}};
    return 6;
}
