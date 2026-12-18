/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool insert(graph *g, const zr_mesh *m, unsigned i, unsigned k)
{
    const unsigned *v = m->f[i].v;
    unsigned a = v[k], b = v[(k + 1) % 3], c = v[(k + 2) % 3];
    unsigned id = g->id[a][b];
    if (id) {
        edge *e = &g->e[id];
        if (e->right != ZR_FACES || e->a != b || e->c == c)
            return false;
        e->right = i;
        e->d = c;
    } else {
        id = ++g->count;
        g->id[a][b] = g->id[b][a] = (uint16_t)id;
        ++g->degree[a];
        ++g->degree[b];
        g->e[id] = (edge){a, b, c, ZR_VERTICES, i, ZR_FACES, norm(sub(m->p[a], m->p[b]))};
    }
    return true;
}

/* Follow the oriented link from its open end, or once around a cycle. */
static bool fan(graph *g, unsigned a, unsigned n)
{
    unsigned start = ZR_VERTICES, ends = 0;
    for (unsigned b = 0; b < n; ++b) {
        if (!g->id[a][b])
            continue;
        edge e = g->e[g->id[a][b]];
        if (start == ZR_VERTICES)
            start = b;
        if (e.right == ZR_FACES) {
            ++ends;
            if (e.a == a)
                start = b;
        }
    }
    if (start == ZR_VERTICES || (ends && ends != 2))
        return false;
    g->fixed[a] = g->boundary[a] = ends != 0;
    unsigned b = start, seen = 0;
    do {
        edge e = g->e[g->id[a][b]];
        b = e.a == a ? e.c : e.d;
        ++seen;
    } while (b != start && b != ZR_VERTICES && seen < g->degree[a]);
    return seen == g->degree[a] && b == (ends ? ZR_VERTICES : start);
}

static bool mark(const zr_mesh *m, graph *g)
{
    bool tagged[ZR_EDGES + 1] = {};
    for (unsigned i = 0; i < m->sharp; ++i) {
        zr_pair p = m->feature[i];
        if (p.a >= m->vertices || p.b >= m->vertices)
            return false;
        unsigned id = g->id[p.a][p.b];
        if (!id || tagged[id])
            return false;
        tagged[id] = true;
        g->fixed[p.a] = g->fixed[p.b] = true;
    }
    return true;
}

static bool bounded(vec p)
{
    return fabs(p.x) <= 1e50 && fabs(p.y) <= 1e50 && fabs(p.z) <= 1e50 && norm(p) <= 1e50;
}

bool zr_graph(const zr_mesh *m, graph *g)
{
    if (!m->faces || m->faces > ZR_FACES || m->vertices > ZR_VERTICES || m->sharp > ZR_EDGES)
        return false;
    memset(g, 0, sizeof *g);
    for (unsigned i = 0; i < m->vertices; ++i)
        if (!bounded(m->p[i]))
            return false;
    for (unsigned i = 0; i < m->faces; ++i) {
        for (unsigned k = 0; k < 3; ++k)
            if (m->f[i].v[k] >= m->vertices)
                return false;
        if (norm(normal(m, m->f[i])) <= 1e-60)
            return false;
        for (unsigned k = 0; k < 3; ++k)
            if (!insert(g, m, i, k))
                return false;
    }
    for (unsigned a = 0; a < m->vertices; ++a)
        if (!fan(g, a, m->vertices))
            return false;
    return mark(m, g);
}

static uint64_t mix(uint64_t h, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        h = (h ^ (word & 255)) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}

static uint64_t number(uint64_t h, double x)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof x);
    memcpy(&bits, &x, sizeof bits);
    return mix(h, bits);
}

void zr_measure(const zr_mesh *m, const graph *g, zr_quality *q)
{
    q->edges = g->count;
    q->euler = (int)m->vertices - (int)g->count + (int)m->faces;
    q->shortest = g->e[1].length;
    q->min_angle_rad = 4;
    for (unsigned i = 1; i <= g->count; ++i) {
        edge e = g->e[i];
        q->boundary += e.right == ZR_FACES;
        q->shortest = fmin(q->shortest, e.length);
        q->longest = fmax(q->longest, e.length);
    }
    uint64_t h = mix(mix(UINT64_C(14695981039346656037), m->vertices), m->faces);
    for (unsigned i = 0; i < m->vertices; ++i) {
        vec p = m->p[i];
        h = number(number(number(h, p.x), p.y), p.z);
    }
    for (unsigned i = 0; i < m->faces; ++i) {
        const unsigned *v = m->f[i].v;
        for (unsigned k = 0; k < 3; ++k) {
            vec a = m->p[v[k]];
            vec u = sub(m->p[v[(k + 1) % 3]], a), w = sub(m->p[v[(k + 2) % 3]], a);
            q->min_angle_rad = fmin(q->min_angle_rad, atan2(norm(cross(u, w)), dot(u, w)));
            h = mix(h, v[k]);
        }
    }
    h = mix(h, m->sharp);
    for (unsigned i = 0; i < m->sharp; ++i)
        h = mix(mix(h, m->feature[i].a), m->feature[i].b);
    q->digest = number(number(number(h, q->shortest), q->longest), q->min_angle_rad);
}
