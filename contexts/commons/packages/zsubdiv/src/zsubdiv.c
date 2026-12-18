/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "masks.h"
#include <float.h>
#include <stdint.h>
#include <string.h>

static bool separate(const void *a, size_t x, const void *b, size_t y)
{
    uintptr_t i = (uintptr_t)a, j = (uintptr_t)b;
    return i < j ? j-i >= x : i-j >= y;
}

static bool buffers(const zs_mesh *m, zs_work *w, void *out, size_t bytes)
{
    return m && w && out && separate(m,sizeof *m,w,sizeof *w) &&
           separate(m,sizeof *m,out,bytes) && separate(w,sizeof *w,out,bytes);
}

static bool sizes(const zs_mesh *m, zs_scheme s)
{
    return s >= ZS_CATMARK && s <= ZS_WARREN &&
           m->vertices > 0 && m->vertices <= ZS_POINTS &&
           m->faces > 0 && m->faces <= ZS_POINTS &&
           m->corners > 0 && m->corners <= ZS_CORNERS &&
           !m->offset[0] && m->offset[m->faces] == m->corners;
}

static bool coordinate(double x)
{
    return fabs(x) <= DBL_MAX / 65536;
}

static bool pair_edge(const zs_mesh *m, zs_work *w, int i, zs_stats *t)
{
    int a = m->index[i], b = m->index[w->next[i]];
    unsigned h = ((unsigned)(a+b)*2654435761u ^ (unsigned)(a*b)) % (2*ZS_CORNERS);
    while (w->table[h]) {
        int j = w->table[h]-1;
        int c = m->index[j], d = m->index[w->next[j]];
        if (a == c && b == d) return false;
        if (a == d && b == c) {
            if (w->twin[j] >= 0 || m->sharp[i] != m->sharp[j]) return false;
            w->twin[j] = i;
            w->twin[i] = j;
            w->edge[i] = w->edge[j];
            --t->boundary;
            return true;
        }
        h = (h+1) % (2*ZS_CORNERS);
    }
    w->table[h] = i+1;
    w->edge[i] = t->edges++;
    ++t->boundary;
    return true;
}

static bool polygon(const zs_mesh *m, zs_scheme s, zs_work *w, int f)
{
    int a = m->offset[f], b = m->offset[f+1];
    if (b > m->corners || b < a+3 || (s && b != a+3)) return false;
    zs_vec sum = {0};
    for (int i = a; i < b; ++i) {
        int v = m->index[i];
        if (v < 0 || v >= m->vertices || !(m->sharp[i] >= 0)) return false;
        if (w->count[v] && w->face[w->first[v]] == f) return false;
        ++w->count[v];
        w->first[v] = i;
        w->face[i] = f;
        w->next[i] = i+1 == b ? a : i+1;
        w->prev[i] = i == a ? b-1 : i-1;
        w->twin[i] = -1;
        sum = add(sum,m->point[v]);
    }
    w->center[f] = scale(sum,1.0/(b-a));
    return true;
}

static bool manifold(const zs_mesh *m, zs_work *w)
{
    for (int i = 0; i < m->corners; ++i)
        if (w->twin[i] < 0) w->first[m->index[i]] = i;
    for (int v = 0; v < m->vertices; ++v) {
        if (!w->count[v]) return false;
        int start = w->first[v], i = start, n = 0;
        do {
            ++n;
            i = w->twin[w->prev[i]];
        } while (i >= 0 && i != start);
        if (n != w->count[v] || n+(i < 0) > ZS_RING) return false;
        if (i >= 0 && n < 3) return false;
    }
    return true;
}

bool zs_validate(const zs_mesh *m, zs_scheme s, zs_work *w, zs_stats *out)
{
    if (!buffers(m,w,out,sizeof *out) || !sizes(m,s)) return false;
    memset(w->table,0,sizeof w->table);
    memset(w->count,0,sizeof w->count);
    for (int v = 0; v < m->vertices; ++v) {
        zs_vec p = m->point[v];
        if (!coordinate(p.x) || !coordinate(p.y) || !coordinate(p.z)) return false;
    }
    zs_stats t = {0};
    for (int f = 0; f < m->faces; ++f)
        if (!polygon(m,s,w,f)) return false;
    for (int i = 0; i < m->corners; ++i)
        if (!pair_edge(m,w,i,&t)) return false;
    if (!manifold(m,w)) return false;
    t.euler = m->vertices-t.edges+m->faces;
    *out = t;
    return true;
}

static void gather(const zs_mesh *m, zs_work *w, int v)
{
    zs_star *r = &w->star;
    r->p = m->point[v];
    int i = w->first[v], n = 0;
    do {
        r->neighbor[n] = m->point[m->index[w->next[i]]];
        r->face[n] = w->center[w->face[i]];
        r->sharp[n++] = w->twin[i] < 0 ? INFINITY : m->sharp[i];
        int j = w->prev[i];
        i = w->twin[j];
        if (i < 0) {
            r->neighbor[n] = m->point[m->index[j]];
            r->sharp[n++] = INFINITY;
        }
    } while (i >= 0 && i != w->first[v]);
    r->open = i < 0;
    r->n = n;
}

bool zs_limit(const zs_mesh *m, zs_scheme s, zs_work *w, int v, zs_sample *out)
{
    zs_stats t;
    if (!buffers(m,w,out,sizeof *out) || !zs_validate(m,s,w,&t)) return false;
    if (v < 0 || v >= m->vertices) return false;
    gather(m,w,v);
    return zs_evaluate(&w->star,s,out);
}

static void emit(zs_mesh *d, int v, double sharp)
{
    d->index[d->corners] = v;
    d->sharp[d->corners++] = sharp;
}

static void split(const zs_mesh *m, zs_scheme s, zs_work *w, int i, int base, zs_mesh *d)
{
    int j = w->prev[i], a = m->vertices+w->edge[i], b = m->vertices+w->edge[j];
    emit(d,m->index[i],fmax(0,m->sharp[i]-1));
    emit(d,a,0);
    if (!s) emit(d,base+w->face[i],0);
    emit(d,b,fmax(0,m->sharp[j]-1));
    d->offset[++d->faces] = d->corners;
    int k = w->twin[i];
    if (k > i) return;
    zs_vec p = m->point[m->index[i]], q = m->point[m->index[w->next[i]]];
    if (k < 0) d->point[a] = mix(p,q,.5);
    else {
        zs_vec x = s ? m->point[m->index[j]] : w->center[w->face[i]];
        zs_vec y = s ? m->point[m->index[w->prev[k]]] : w->center[w->face[k]];
        d->point[a] = zs_edge(s,p,q,x,y,m->sharp[i]);
    }
}

bool zs_refine(const zs_mesh *m, zs_scheme s, zs_work *w, zs_mesh *d)
{
    zs_stats t;
    if (!buffers(m,w,d,sizeof *d) || !zs_validate(m,s,w,&t)) return false;
    int base = m->vertices+t.edges, n = base+(s ? 0 : m->faces);
    if (n > ZS_POINTS || 4*m->corners > ZS_CORNERS) return false;
    d->vertices = n;
    d->faces = d->corners = d->offset[0] = 0;
    for (int v = 0; v < m->vertices; ++v) {
        gather(m,w,v);
        d->point[v] = zs_vertex(&w->star,s);
    }
    for (int i = 0; i < m->corners; ++i) split(m,s,w,i,base,d);
    for (int f = 0; f < m->faces; ++f) {
        if (!s) d->point[base+f] = w->center[f];
        else {
            for (int i = m->offset[f]; i < m->offset[f+1]; ++i)
                emit(d,m->vertices+w->edge[i],0);
            d->offset[++d->faces] = d->corners;
        }
    }
    return true;
}
