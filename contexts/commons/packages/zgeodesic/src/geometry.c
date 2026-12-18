/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgeodesic/zgeodesic.h"
#include "internal.h"

static zg_point sub(zg_point a, zg_point b)
{
    return (zg_point){a.x-b.x, a.y-b.y, a.z-b.z};
}

static zg_point cross(zg_point a, zg_point b)
{
    return (zg_point){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static size_t root(zg_vertex *v, size_t i)
{
    while (i != v[i].owner) {
        v[i].owner = v[v[i].owner].owner;
        i = v[i].owner;
    }
    return i;
}

/* Chain distinct edges at their lower endpoint. */
static void edge(zg_mesh *s, size_t index, double length, size_t *count)
{
    zg_face *f = &s->faces[index/3];
    size_t a = f->v[(index+1)%3], b = f->v[(index+2)%3];
    size_t lo = a < b ? a : b;
    zg_vertex *v = s->vertices;
    for (size_t k = v[lo].head; k != SIZE_MAX; k = s->faces[k/3].next[k%3]) {
        const zg_face *g = &s->faces[k/3];
        size_t x = g->v[(k+1)%3], y = g->v[(k+2)%3];
        if ((x == a && y == b) || (x == b && y == a)) return;
    }
    f->next[index%3] = v[lo].head;
    v[lo].head = index;
    v[root(v,a)].owner = root(v,b);
    s->time += length;
    ++*count;
}

static double mass(const zg_face *f, const double len2[3], size_t i, zg_mass mode)
{
    if (mode == ZG_BARYCENTRIC) return f->area/3;
    for (size_t j = 0; j < 3; ++j)
        if (f->weight[j] < 0) return f->area * (i == j ? 0.5 : 0.25);
    size_t j = (i+1)%3, k = (i+2)%3;
    return (len2[j]*f->weight[j] + len2[k]*f->weight[k])/4;
}

static bool assemble(zg_mesh *s, const zg_point *points, size_t t,
                     size_t *count, zg_mass mode)
{
    zg_face *f = &s->faces[t];
    zg_point e[3];
    double len2[3];
    for (size_t i = 0; i < 3; ++i) {
        e[i] = sub(points[f->v[(i+2)%3]], points[f->v[(i+1)%3]]);
        len2[i] = dot(e[i],e[i]);
    }
    zg_point normal = cross(e[0],e[1]);
    double twice = norm(normal);
    if (!(twice > 0) || !isfinite(twice)) return false;
    normal = scale(normal,1/twice);
    f->area = twice/2;
    for (size_t i = 0; i < 3; ++i) {
        double d = -dot(e[(i+1)%3],e[(i+2)%3]);
        f->weight[i] = 0.5*(d/twice);
        f->gradient[i] = scale(cross(normal,e[i]),1/twice);
        if (!isfinite(f->weight[i]) || !isfinite(norm(f->gradient[i]))) return false;
        s->vertices[f->v[i]].curvature -= atan2(twice,d);
        f->length[i] = sqrt(len2[i]);
        edge(s,3*t+i,f->length[i],count);
    }
    for (size_t i = 0; i < 3; ++i)
        s->vertices[f->v[i]].mass += mass(f,len2,i,mode);
    return true;
}

static bool disjoint(const span *ranges, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (!ranges[i].ptr) return false;
        for (size_t j = 0; j < i; ++j)
            if (overlap(ranges[i],ranges[j])) return false;
    }
    return true;
}

static bool finish(zg_mesh *s, size_t count)
{
    zg_vertex *v = s->vertices;
    double h = s->time/count;
    s->time = h*h;
    if (!isfinite(s->time) || s->time <= 0) return false;
    for (size_t i = 0; i < s->n; ++i)
        if (!(v[i].mass > 0) || !isfinite(v[i].mass) || root(v,i) != root(v,0))
            return false;
    for (size_t i = 0; i < s->n; ++i) v[i].owner = SIZE_MAX;
    return true;
}

static bool fits(size_t n, size_t m, size_t nv, size_t nf)
{
    return n && m && n <= nv && m <= nf && n <= SIZE_MAX/sizeof(zg_vertex) &&
           m <= SIZE_MAX/sizeof(zg_face);
}

bool zg_build(zg_mesh *s, const zg_point *points, size_t n,
              const zg_triangle *triangles, size_t m,
              zg_vertex *v, size_t nv, zg_face *f, size_t nf, zg_mass mode)
{
    if (!fits(n,m,nv,nf) || (mode != ZG_BARYCENTRIC && mode != ZG_VORONOI))
        return false;
    span ranges[] = {SPAN(s,1),SPAN(points,n),SPAN(triangles,m),SPAN(v,n),SPAN(f,m)};
    if (!disjoint(ranges,5)) return false;
    *s = (zg_mesh){};
    zg_mesh work = {v,f,n,m,0};
    for (size_t i = 0; i < n; ++i)
        v[i] = (zg_vertex){.curvature=2*acos(-1), .head=SIZE_MAX, .owner=i};
    size_t count = 0;
    for (size_t t = 0; t < m; ++t) {
        f[t] = (zg_face){};
        for (size_t i = 0; i < 3; ++i) {
            f[t].v[i] = triangles[t].v[i];
            if (f[t].v[i] >= n) return false;
        }
        if (!assemble(&work,points,t,&count,mode)) return false;
    }
    if (!finish(&work,count)) return false;
    *s = work;
    return true;
}
