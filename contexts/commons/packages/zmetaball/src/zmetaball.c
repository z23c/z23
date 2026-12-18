/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static const zm_sample invalid = {NAN, {NAN, NAN, NAN}};

zm_sample zm_metaballs(V p, const void *data)
{
    const zm_cloud *c = data;
    if (!c || !valid(p) || !isfinite(c->level)) return invalid;
    if (!separate(&REGION(c->balls,c->count),1)) return invalid;
    zm_sample s = {.value = c->level};
    for (size_t i = 0; i < c->count; ++i) {
        zm_ball b = c->balls[i];
        if (!(b.radius > 0) || !isfinite(b.radius) || !isfinite(b.weight)) return invalid;
        V d = mul(sub(p,b.center), 1/b.radius);
        if (!valid(d)) return invalid;
        double t = 1-dot(d,d);
        if (t <= 0) continue;
        s.value -= b.weight*t*t*t;
        s.gradient = add(s.gradient,mul(d,6*b.weight*t*t/b.radius));
    }
    if (!valid(s.gradient) || !isfinite(s.value)) return invalid;
    return s;
}

zm_sample zm_csg(zm_sample a, zm_sample b, zm_op op)
{
    if (!valid(a.gradient) || !valid(b.gradient) || !isfinite(a.value) || !isfinite(b.value))
        return invalid;
    if (op == ZM_UNION) return a.value <= b.value ? a : b;
    if (op == ZM_DIFFERENCE) {
        b.value = -b.value;
        b.gradient = mul(b.gradient,-1);
    } else if (op != ZM_INTERSECTION) return invalid;
    return a.value >= b.value ? a : b;
}

static bool record(zm_edge *table, size_t cap, size_t a, size_t b, size_t *edges)
{
    table[a].used = true;
    bool forward = a < b;
    size_t lo = forward ? a : b, hi = forward ? b : a;
    size_t h = (lo*2654435761u + hi*2246822519u) % cap;
    for (size_t i = 0; i < cap; ++i) {
        zm_edge *e = &table[h];
        if (!e->state) {
            e->a = lo;
            e->b = hi;
            e->state = forward ? 1 : 2;
            ++*edges;
            return true;
        }
        if (e->a == lo && e->b == hi) {
            if (e->state != (forward ? 2u : 1u)) return false;
            e->state = 3;
            return true;
        }
        h = (h+1)%cap;
    }
    return false;
}

static bool measure_face(const zm_mesh *m, zm_triangle t, zm_edge *table, size_t cap,
                         zm_stats *s)
{
    if (t.a >= m->nv || t.b >= m->nv || t.c >= m->nv) return false;
    V a = m->vertices[t.a].p, b = m->vertices[t.b].p, c = m->vertices[t.c].p;
    V n = cross(sub(b,a),sub(c,a));
    if (!valid(n) || !(dot(n,n)>0)) return false;
    s->volume += dot(sub(a,m->vertices[0].p),n)/6;
    return record(table,cap,t.a,t.b,&s->edges) &&
           record(table,cap,t.b,t.c,&s->edges) &&
           record(table,cap,t.c,t.a,&s->edges);
}

static bool paired(const zm_edge *table, size_t cap, size_t nv)
{
    for (size_t i = 0; i < cap; ++i) {
        if (table[i].state && table[i].state != 3) return false;
        if (i < nv && !table[i].used) return false;
    }
    return true;
}

bool zm_measure(const zm_mesh *m, zm_edge *table, size_t cap, zm_stats *out)
{
    if (!m || !m->nf || !m->nv || m->nf > m->face_capacity ||
        m->nv > m->vertex_capacity || cap < m->nv) return false;
    region r[] = {REGION(m,1), REGION(m->vertices,m->vertex_capacity),
                  REGION(m->faces,m->face_capacity), REGION(table,cap), REGION(out,1)};
    if (!separate(r,5)) return false;
    zm_stats s = {0};
    for (size_t i = 0; i < cap; ++i) table[i] = (zm_edge){0};
    for (size_t i = 0; i < m->nf; ++i)
        if (!measure_face(m,m->faces[i],table,cap,&s)) return false;
    if (!paired(table,cap,m->nv)) return false;
    if (!isfinite(s.volume)) return false;
    s.euler = (int64_t)m->nv - (int64_t)s.edges + (int64_t)m->nf;
    *out = s;
    return true;
}
