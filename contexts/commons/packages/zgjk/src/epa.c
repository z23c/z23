/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { LIMIT = 256 };
typedef struct { int a,b; } Edge;
typedef struct { int i[3]; Vec normal; double height; } Face;
typedef struct {
    Vertex v[LIMIT];
    Face faces[2*LIMIT];
    Edge rim[3*LIMIT];
    int count, edges;
    Vec inside;
} Mesh;

static Vec missing(const Simplex *s, Pair pair)
{
    if (s->n == 1) return unit(sub(pair.b->center,pair.a->center));
    Vec u = unit(sub(s->p[1].v,s->p[0].v));
    Vec v = fabs(u.x) < 0.7 ? (Vec){1,0,0} : (Vec){0,1,0};
    if (s->n == 3) v = sub(s->p[2].v,s->p[0].v);
    return unit(cross(u,v));
}

/* Retain the original convex combination, including boundary seeds. */
static bool inflate(Pair pair, Simplex *s, Result *r)
{
    while (s->n < 4) {
        Vec n = missing(s,pair);
        Vertex p = zgjk_extreme(pair,n), q = zgjk_extreme(pair,mul(n,-1));
        double hi = dot(n,p.v), lo = -dot(n,q.v);
        if (fmin(hi,lo) <= pair.eps) {
            r->a = s->closest.a;
            r->b = s->closest.b;
            r->normal = hi <= lo ? n : mul(n,-1);
            return false;
        }
        s->p[s->n++] = hi >= lo ? p : q;
    }
    return true;
}

static bool face(Mesh *m, int a, int b, int c)
{
    double ab = norm(sub(m->v[a].v,m->v[b].v));
    double ac = norm(sub(m->v[a].v,m->v[c].v));
    double bc = norm(sub(m->v[b].v,m->v[c].v));
    if (bc < ab && bc < ac) {
        int tmp = a;
        a = b;
        b = c;
        c = tmp;
    }
    Vec p = m->v[a].v;
    Vec n = cross(sub(m->v[b].v,p),sub(m->v[c].v,p));
    if (!norm(n) || m->count >= 2*LIMIT) return false;
    n = unit(n);
    if (dot(n,sub(m->inside,p)) > 0) {
        int tmp = b;
        b = c;
        c = tmp;
        n = mul(n,-1);
    }
    m->faces[m->count++] = (Face){{a,b,c},n,dot(n,p)};
    return true;
}

static bool boundary(Mesh *m, int a, int b)
{
    for (int i=0; i<m->edges; ++i) {
        if (m->rim[i].a == b && m->rim[i].b == a) {
            m->rim[i] = m->rim[--m->edges];
            return true;
        }
    }
    if (m->edges >= 3*LIMIT) return false;
    m->rim[m->edges++] = (Edge){a,b};
    return true;
}

static bool expand(Mesh *m, int index, Vertex q, double eps)
{
    m->v[index] = q;
    m->edges = 0;
    int kept = 0;
    for (int k=0; k<m->count; ++k) {
        Face f = m->faces[k];
        if (dot(f.normal,sub(q.v,m->v[f.i[0]].v)) <= eps) {
            m->faces[kept++] = f;
            continue;
        }
        for (int j=0; j<3; ++j)
            if (!boundary(m,f.i[j],f.i[(j+1)%3])) return false;
    }
    m->count = kept;
    for (int j=0; j<m->edges; ++j)
        if (!face(m,m->rim[j].a,m->rim[j].b,index)) return false;
    return m->edges > 0;
}

static Face nearest(const Mesh *m)
{
    Face f = m->faces[0];
    for (int k=1; k<m->count; ++k)
        if (m->faces[k].height < f.height) f = m->faces[k];
    return f;
}

static zgjk_status contact(const Mesh *m, Face f, Result *r, double eps)
{
    Vec target = mul(f.normal,f.height);
    double best = DBL_MAX;
    for (int k=0; k<m->count; ++k) {
        Face g = m->faces[k];
        Simplex s = {.n=3};
        for (int i=0; i<3; ++i) {
            s.p[i] = m->v[g.i[i]];
            s.p[i].v = sub(s.p[i].v,target);
        }
        zgjk_reduce(&s);
        double gap = norm(s.closest.v);
        if (gap < best) {
            r->a = s.closest.a;
            r->b = s.closest.b;
            best = gap;
        }
    }
    r->normal = f.normal;
    r->depth = fmax(0,f.height);
    return best <= 512*eps ? ZGJK_OK : ZGJK_LIMIT;
}

zgjk_status zgjk_epa(Pair pair, Simplex s, Result *r)
{
    if (!inflate(pair,&s,r)) return ZGJK_OK;
    Mesh mesh = {0};
    for (int i=0; i<4; ++i) {
        mesh.v[i] = s.p[i];
        mesh.inside = add(mesh.inside,mul(s.p[i].v,0.25));
        pair.eps = fmax(pair.eps,64*DBL_EPSILON*norm(s.p[i].v));
    }
    for (int i=0; i<4; ++i)
        if (!face(&mesh,i,(i+1)%4,(i+2)%4)) return ZGJK_LIMIT;
    for (int i=4; i<LIMIT; ++i) {
        Face f = nearest(&mesh);
        Vertex q = zgjk_extreme(pair,f.normal);
        if (dot(q.v,f.normal)-f.height <= pair.eps)
            return contact(&mesh,f,r,pair.eps);
        if (!expand(&mesh,i,q,pair.eps/16)) return ZGJK_LIMIT;
    }
    return ZGJK_LIMIT;
}
