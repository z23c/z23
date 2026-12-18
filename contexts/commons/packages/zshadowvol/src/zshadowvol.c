/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadowvol/zshadowvol.h"
#include "exact.h"
#include <math.h>

typedef struct { uintptr_t start; size_t n, width; } span;
#define RANGE(p,n) {(uintptr_t)(p), (n), sizeof *(p)}

static bool separate(span *r, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        span *a = &r[i];
        if (!a->start || !a->n || a->n > PTRDIFF_MAX / a->width) return false;
        a->n *= a->width;
        if (a->start > UINTPTR_MAX - a->n) return false;
        for (size_t j = 0; j < i; ++j)
            if (a->start < r[j].start + r[j].n && r[j].start < a->start + a->n)
                return false;
    }
    return true;
}

static bool buffers(zv_mesh m, const zv_volume *v, const zv_counts *q)
{
    span r[] = {RANGE(v,1), RANGE(v->vertices,v->vertex_capacity),
        RANGE(v->faces,v->face_capacity), RANGE(v->edges,v->edge_capacity),
        RANGE(v->adj,v->adj_capacity),
        RANGE(m.vertices,m.nv), RANGE(m.faces,m.nf)};
    if (q) r[5] = (span)RANGE(q,1);
    return separate(r,q ? 6 : 7);
}

static bool valid(zv_vec p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

static bool same(zv_vec a, zv_vec b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static bool extrude(zv_vec p, zv_light l, zv_vec *q)
{
    zv_vec r = l.light;
    if (l.kind == ZV_POINT)
        r = (zv_vec){r.x-p.x,r.y-p.y,r.z-p.z};
    if (!valid(r) || same(r,zero)) return false;
    double m = fabs(r.x);
    if (fabs(r.y) > m) m = fabs(r.y);
    if (fabs(r.z) > m) m = fabs(r.z);
    double x = r.x/m, y = r.y/m, z = r.z/m;
    double norm = 2, square = x*x+y*y+z*z;
    for (int i = 0; i < 7; ++i) norm = (norm + square/norm)*0.5;
    double d = l.distance/norm;
    *q = (zv_vec){p.x-x*d,p.y-y*d,p.z-z*d};
    return valid(*q) && !same(*q,p);
}

static bool indices(zv_tri t, size_t n)
{
    return t.v[0] < n && t.v[1] < n && t.v[2] < n;
}

static bool classify(zv_mesh m, zv_light l, zv_face *adj)
{
    for (size_t i = 0; i < m.nf; ++i) {
        zv_tri t = m.faces[i];
        if (!indices(t,m.nv)) return false;
        zv_vec a = m.vertices[t.v[0]], b = m.vertices[t.v[1]], c = m.vertices[t.v[2]];
        if (!triangle(a,b,c)) return false;
        adj[i].cap = t;
        adj[i].lit = det(b,a,c,a,l.light,l.kind == ZV_POINT ? a : zero) > 0;
    }
    return true;
}

static bool neighbor(zv_mesh m, size_t i, size_t a, size_t b, size_t *other)
{
    *other = m.nf;
    for (size_t j = 0; j < m.nf; ++j) {
        if (j == i) continue;
        for (int k = 0; k < 3; ++k) {
            size_t x = m.faces[j].v[k], y = m.faces[j].v[(k+1)%3];
            if (x == a && y == b) return false;
            if (x == b && y == a) {
                if (*other != m.nf) return false;
                *other = j;
            }
        }
    }
    return *other != m.nf;
}

static size_t link_start(zv_mesh m, const zv_face *adj, size_t a, size_t *start)
{
    size_t degree = 0;
    for (size_t i = 0; i < m.nf; ++i)
        for (int k = 0; k < 3; ++k)
            if (m.faces[i].v[k] == a) {
                if (!degree || !adj[i].lit) *start = i;
                ++degree;
            }
    return degree;
}

/* Following outgoing half edges must visit the entire vertex link. */
static bool fan(zv_mesh m, zv_volume *v, size_t a)
{
    zv_face *adj = v->adj;
    size_t start = 0, degree = link_start(m,adj,a,&start);
    if (degree < 3) return false;
    /* Give separate lit runs distinct indices along their common ray. */
    size_t at = start, id = a;
    bool seen = false, previous = false;
    do {
        if (adj[at].lit && !previous) {
            if (seen) {
                if (v->nv == v->vertex_capacity/2) return false;
                id = v->nv++;
                v->vertices[id] = m.vertices[a];
            }
            seen = true;
        }
        previous = adj[at].lit;
        for (int k = 0; k < 3; ++k)
            if (m.faces[at].v[k] == a) {
                adj[at].cap.v[k] = id;
                at = adj[at].neighbor[k];
                break;
            }
        --degree;
    } while (at != start && degree);
    return !degree && at == start;
}

static bool connect(zv_mesh m, zv_volume *v)
{
    for (size_t i = 0; i < m.nf; ++i)
        for (int k = 0; k < 3; ++k)
            if (!neighbor(m,i,m.faces[i].v[k],m.faces[i].v[(k+1)%3],
                          &v->adj[i].neighbor[k])) return false;
    for (size_t a = 0; a < m.nv; ++a)
        if (!fan(m,v,a)) return false;
    return true;
}

static bool emit(zv_volume *v, size_t a, size_t b, size_t c)
{
    if (v->nf == v->face_capacity) return false;
    zv_vec *p = v->vertices;
    if (!triangle(p[a],p[b],p[c])) return false;
    v->faces[v->nf++] = (zv_tri){{a,b,c}};
    return true;
}

static bool patch(zv_volume *v, size_t i, zv_tri t, size_t n)
{
    size_t a = t.v[0], b = t.v[1], c = t.v[2];
    if (!emit(v,a,b,c) || !emit(v,c+n,b+n,a+n)) return false;
    for (int k = 0; k < 3; ++k) {
        if (v->adj[v->adj[i].neighbor[k]].lit) continue;
        a = t.v[k];
        b = t.v[(k+1)%3];
        if (v->ne == v->edge_capacity) return false;
        v->edges[v->ne++] = (zv_edge){a,b};
        if (!emit(v,b,a,a+n) || !emit(v,b,a+n,b+n)) return false;
    }
    return true;
}

static uint64_t mix(uint64_t h, uint64_t word)
{
    for (int j = 0; j < 8; ++j, word >>= 8)
        h = (h ^ (uint8_t)word) * UINT64_C(1099511628211);
    return h;
}

static uint64_t vector_hash(uint64_t h, zv_vec p)
{
    for (int j = 0; j < 3; ++j, p = rotate(p))
        h = mix(h,p.x == 0 ? 0 : bits(p.x));
    return h;
}

static void digest(zv_volume *v)
{
    const uint64_t basis = UINT64_C(14695981039346656037);
    uint64_t h = mix(basis,v->ne);
    for (size_t i = 0; i < v->ne; ++i) {
        zv_edge e = v->edges[i];
        h = vector_hash(mix(h,e.a),v->vertices[e.a]);
        h = vector_hash(mix(h,e.b),v->vertices[e.b]);
    }
    v->silhouette_digest = h;
    h = mix(mix(basis,v->nv),v->nf);
    for (size_t i = 0; i < v->nv; ++i) h = vector_hash(h,v->vertices[i]);
    for (size_t i = 0; i < v->nf; ++i)
        for (int k = 0; k < 3; ++k) h = mix(h,v->faces[i].v[k]);
    v->volume_digest = h;
}

static bool prepare(zv_mesh m, zv_light l, zv_volume *v)
{
    if (l.kind != ZV_SUN && l.kind != ZV_POINT) return false;
    if (!valid(l.light) || !isfinite(l.distance) || l.distance <= 0) return false;
    if (m.nv > v->vertex_capacity/2 || m.nf > v->adj_capacity) return false;
    for (size_t i = 0; i < m.nv; ++i) {
        zv_vec p = m.vertices[i];
        if (!valid(p)) return false;
        v->vertices[i] = p;
    }
    v->nv = m.nv;
    if (!classify(m,l,v->adj) || !connect(m,v)) return false;
    for (size_t i = 0; i < v->nv; ++i)
        if (!extrude(v->vertices[i],l,&v->vertices[i+v->nv])) return false;
    return true;
}

bool zv_build(zv_mesh m, zv_light l, zv_volume *out)
{
    if (!out || !buffers(m,out,NULL)) return false;
    zv_volume v = *out;
    v.nv = v.nf = v.ne = 0;
    if (!prepare(m,l,&v)) return false;
    for (size_t i = 0; i < m.nf; ++i)
        if (v.adj[i].lit && !patch(&v,i,v.adj[i].cap,v.nv)) return false;
    if (!v.ne) return false;
    v.nv *= 2;
    digest(&v);
    *out = v;
    return true;
}

/* Translate the whole viewing line by (t,t^2,t^3) for positive infinitesimal t. */
static int edge_side(zv_vec a, zv_vec b, zv_vec eye, zv_vec p)
{
    int s = det(a,eye,b,eye,p,eye);
    for (int i = 0; !s && i < 3; ++i)
        s = det(b,a,axis[i],zero,p,eye);
    return s;
}

static int plane(zv_vec a, zv_vec b, zv_vec c, zv_vec p)
{
    int s = det(b,a,c,a,p,a);
    for (int i = 0; !s && i < 3; ++i)
        s = det(b,a,c,a,axis[i],zero);
    return s;
}

static void cross_face(zv_vec a, zv_vec b, zv_vec c, zv_vec eye, zv_vec p,
                       zv_counts *sum, int64_t *seed)
{
    int s = det(b,a,c,a,p,eye);
    if (!s || edge_side(a,b,eye,p) != s || edge_side(b,c,eye,p) != s ||
        edge_side(c,a,eye,p) != s) return;
    if (plane(a,b,c,eye) == s) return;
    *seed += s;
    if (plane(a,b,c,p) == s) sum->pass -= s;
    else sum->fail += s;
}

bool zv_query(const zv_volume *v, zv_vec eye, zv_vec p, zv_counts *out)
{
    if (!v || !out || !buffers((zv_mesh){0},v,out)) return false;
    if (!valid(eye) || !valid(p)) return false;
    if (same(eye,p)) eye.x = p.x == 0 ? 1 : 0;
    if (!v->nf || v->nf > v->face_capacity || v->nv > v->vertex_capacity) return false;
    for (size_t i = 0; i < v->nv; ++i)
        if (!valid(v->vertices[i])) return false;
    zv_counts sum = {0};
    int64_t seed = 0;
    for (size_t i = 0; i < v->nf; ++i) {
        zv_tri t = v->faces[i];
        if (!indices(t,v->nv)) return false;
        cross_face(v->vertices[t.v[0]],v->vertices[t.v[1]],v->vertices[t.v[2]],
                   eye,p,&sum,&seed);
    }
    sum.pass += seed;
    *out = sum;
    return true;
}
