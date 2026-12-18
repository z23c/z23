/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <stddef.h>

static unsigned tag(const zr_mesh *m, edge e)
{
    for (unsigned i = 0; i < m->sharp; ++i) {
        zr_pair p = m->feature[i];
        if ((p.a == e.a && p.b == e.b) || (p.a == e.b && p.b == e.a))
            return i;
    }
    return m->sharp;
}

static bool aligned(vec old, vec next) { return norm(next) > 1e-60 && dot(old, next) > 0; }

static bool bisect(zr_mesh *m, unsigned i, unsigned a, unsigned b, unsigned c)
{
    unsigned v = m->vertices - 1;
    vec n = normal(m, m->f[i]);
    m->f[i] = (zr_face){{a, v, c}};
    m->f[m->faces++] = (zr_face){{v, b, c}};
    return aligned(n, normal(m, m->f[i])) && aligned(n, normal(m, m->f[m->faces - 1]));
}

static zr_status split(zr_mesh *m, edge e)
{
    unsigned t = tag(m, e), v = m->vertices;
    if (v == ZR_VERTICES || m->faces + 1 + (e.right != ZR_FACES) > ZR_FACES || t == ZR_EDGES)
        return ZR_CAPACITY;
    m->p[m->vertices++] = scale(add(m->p[e.a], m->p[e.b]), 0.5);
    if (t < m->sharp) {
        m->feature[t] = (zr_pair){e.a, v};
        m->feature[m->sharp++] = (zr_pair){v, e.b};
    }
    if (!bisect(m, e.left, e.a, e.b, e.c))
        return ZR_INVALID;
    if (e.right != ZR_FACES && !bisect(m, e.right, e.b, e.a, e.d))
        return ZR_INVALID;
    return ZR_OK;
}

static bool link_ok(const graph *g, edge e, unsigned n)
{
    for (unsigned v = 0; v < n; ++v)
        if (v != e.c && v != e.d && g->id[e.a][v] && g->id[e.b][v])
            return false;
    /* A shared link edge would produce coincident faces on a tetrahedron. */
    unsigned id = g->id[e.c][e.d];
    if (!id)
        return true;
    edge f = g->e[id];
    return !((f.c == e.a && f.d == e.b) || (f.c == e.b && f.d == e.a));
}

static zr_face replace(zr_face f, unsigned a, unsigned b)
{
    for (unsigned k = 0; k < 3; ++k)
        if (f.v[k] == a)
            f.v[k] = b;
    return f;
}

static bool safe_merge(const zr_mesh *m, const graph *g, unsigned a, unsigned b, double high)
{
    if (g->fixed[a])
        return false;
    for (unsigned v = 0; v < m->vertices; ++v)
        if (g->id[a][v] && norm(sub(m->p[v], m->p[b])) > high)
            return false;
    for (unsigned i = 0; i < m->faces; ++i) {
        zr_face f = m->f[i];
        if (!has(f, a) || has(f, b))
            continue;
        if (!aligned(normal(m, f), normal(m, replace(f, a, b))))
            return false;
    }
    return true;
}

static void merge(zr_mesh *m, unsigned a, unsigned b)
{
    unsigned last = --m->vertices, count = 0;
    m->p[a] = m->p[last];
    for (unsigned i = 0; i < m->faces; ++i) {
        zr_face f = m->f[i];
        if (has(f, a) && has(f, b))
            continue;
        m->f[count++] = replace(replace(f, a, b), last, a);
    }
    m->faces = count;
    for (unsigned i = 0; i < m->sharp; ++i) {
        if (m->feature[i].a == last)
            m->feature[i].a = a;
        if (m->feature[i].b == last)
            m->feature[i].b = a;
    }
}

static bool collapse(zr_mesh *m, const graph *g, double target)
{
    double best = 0.8 * target;
    unsigned remove = ZR_VERTICES, keep = 0;
    for (unsigned i = 1; i <= g->count; ++i) {
        edge e = g->e[i];
        if (e.right == ZR_FACES || e.length >= best || !link_ok(g, e, m->vertices))
            continue;
        if (safe_merge(m, g, e.a, e.b, 4 * target / 3)) {
            remove = e.a;
            keep = e.b;
        } else if (safe_merge(m, g, e.b, e.a, 4 * target / 3)) {
            remove = e.b;
            keep = e.a;
        } else
            continue;
        best = e.length;
    }
    if (remove == ZR_VERTICES)
        return false;
    merge(m, remove, keep);
    return true;
}

static int deviation(const graph *g, unsigned v)
{
    return (int)g->degree[v] - (g->boundary[v] ? 4 : 6);
}

static bool convex(const zr_mesh *m, edge e, zr_face a, zr_face b)
{
    vec x = normal(m, m->f[e.left]), y = normal(m, m->f[e.right]);
    vec u = normal(m, a), v = normal(m, b);
    return aligned(x, u) && aligned(x, v) && aligned(y, u) && aligned(y, v);
}

static bool flip(zr_mesh *m, const graph *g)
{
    for (unsigned i = 1; i <= g->count; ++i) {
        edge e = g->e[i];
        if (e.right == ZR_FACES || g->id[e.c][e.d] || tag(m, e) < m->sharp)
            continue;
        /* The old diagonal loses two incidences and the new one gains two. */
        int gain = deviation(g, e.a) + deviation(g, e.b) - deviation(g, e.c) - deviation(g, e.d);
        if (gain <= 2)
            continue;
        zr_face a = {{e.c, e.a, e.d}}, b = {{e.d, e.b, e.c}};
        if (!convex(m, e, a, b))
            continue;
        m->f[e.left] = a;
        m->f[e.right] = b;
        return true;
    }
    return false;
}

static bool relax(zr_mesh *m, const graph *g, unsigned a, double lambda)
{
    vec n = {}, sum = {}, old = m->p[a];
    for (unsigned i = 0; i < m->faces; ++i)
        if (has(m->f[i], a))
            n = add(n, normal(m, m->f[i]));
    if (norm(n) <= 1e-60)
        return false;
    n = scale(n, 1 / norm(n));
    for (unsigned v = 0; v < m->vertices; ++v)
        if (g->id[a][v])
            sum = add(sum, sub(m->p[v], old));
    vec delta = scale(sum, 1.0 / g->degree[a]);
    vec next = add(old, scale(sub(delta, scale(n, dot(delta, n))), lambda));
    if (norm(sub(next, old)) == 0)
        return false;
    for (unsigned i = 0; i < m->faces; ++i) {
        zr_face f = m->f[i];
        if (!has(f, a))
            continue;
        vec before = normal(m, f);
        m->p[a] = next;
        bool ok = aligned(before, normal(m, f));
        m->p[a] = old;
        if (!ok)
            return false;
    }
    m->p[a] = next;
    return true;
}

static zr_status iteration(zr_mesh *m, graph *g, zr_quality *q, double target, double lambda)
{
    for (;;) {
        unsigned longest = 1;
        for (unsigned i = 2; i <= g->count; ++i)
            if (g->e[i].length > g->e[longest].length)
                longest = i;
        if (g->e[longest].length <= 4 * target / 3)
            break;
        zr_status s = split(m, g->e[longest]);
        if (s != ZR_OK)
            return s;
        ++q->splits;
        if (!zr_graph(m, g))
            return ZR_INVALID;
    }
    while (collapse(m, g, target)) {
        ++q->collapses;
        if (!zr_graph(m, g))
            return ZR_INVALID;
    }
    while (flip(m, g)) {
        ++q->flips;
        if (!zr_graph(m, g))
            return ZR_INVALID;
    }
    for (unsigned a = 0; a < m->vertices; ++a)
        if (!g->fixed[a] && relax(m, g, a, lambda))
            ++q->moves;
    return zr_graph(m, g) ? ZR_OK : ZR_INVALID;
}

static bool overlap(const void *x, size_t nx, const void *y, size_t ny)
{
    uintptr_t a = (uintptr_t)x, b = (uintptr_t)y;
    return a <= b ? b - a < nx : a - b < ny;
}

zr_status zremesh(const zr_mesh *input, zr_mesh *output, zr_quality *quality, double target,
                  unsigned rounds, double lambda)
{
    if (!input || !output || !quality || rounds > 128 || !(target > 0 && target <= 1e50) ||
        !(lambda >= 0 && lambda <= 1))
        return ZR_INVALID;
    if (overlap(input, sizeof *input, output, sizeof *output) ||
        overlap(input, sizeof *input, quality, sizeof *quality) ||
        overlap(output, sizeof *output, quality, sizeof *quality))
        return ZR_INVALID;
    graph g;
    if (!zr_graph(input, &g))
        return ZR_INVALID;
    zr_mesh m = *input;
    zr_quality q = {};
    for (unsigned i = 0; i < rounds; ++i) {
        zr_status s = iteration(&m, &g, &q, target, lambda);
        if (s != ZR_OK)
            return s;
    }
    zr_measure(&m, &g, &q);
    *output = m;
    *quality = q;
    return ZR_OK;
}
