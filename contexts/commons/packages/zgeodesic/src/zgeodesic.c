/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgeodesic/zgeodesic.h"
#include "internal.h"

static bool valid(const zg_mesh *s)
{
    return s && s->vertices && s->faces && s->n && s->m &&
           s->n <= SIZE_MAX/sizeof(zg_vertex) && s->m <= SIZE_MAX/sizeof(zg_face) &&
           s->time > 0 && isfinite(s->time);
}

static bool external(const zg_mesh *s, span a)
{
    return a.ptr && !overlap(a,SPAN(s,1)) && !overlap(a,SPAN(s->vertices,s->n)) &&
           !overlap(a,SPAN(s->faces,s->m));
}

/* Apply each symmetric edge block once per incident face. */
static void product(const zg_mesh *s, const double *x, double *y, bool heat)
{
    zg_vertex *v = s->vertices;
    for (size_t i = 0; i < s->n; ++i) {
        if (y) y[i] = 0;
        else v[i].ap = heat ? v[i].mass*v[i].p : 0;
    }
    for (size_t t = 0; t < s->m; ++t) {
        const zg_face *f = &s->faces[t];
        for (size_t k = 0; k < 3; ++k) {
            size_t i = f->v[(k+1)%3], j = f->v[(k+2)%3];
            double d = x ? x[i]-x[j] : v[i].p-v[j].p;
            double flux = f->weight[k]*d*(heat ? s->time : 1);
            if (y) {
                y[i] += flux;
                y[j] -= flux;
            } else {
                v[i].ap += flux;
                v[j].ap -= flux;
            }
        }
    }
}

bool zg_apply(const zg_mesh *s, const double *x, double *y, size_t count)
{
    if (!valid(s) || count < s->n || !external(s,SPAN(x,s->n)) ||
        !external(s,SPAN(y,s->n)) || overlap(SPAN(x,s->n),SPAN(y,s->n))) return false;
    for (size_t i = 0; i < s->n; ++i)
        if (!isfinite(x[i])) return false;
    product(s,x,y,false);
    for (size_t i = 0; i < s->n; ++i)
        if (!isfinite(y[i])) return false;
    return true;
}

/* The pinned Poisson coordinate stays zero in every search direction. */
static double initialize(zg_mesh *s)
{
    double rr = 0;
    for (size_t i = 0; i < s->n; ++i) {
        zg_vertex *v = s->vertices+i;
        v->x = 0;
        v->p = v->r;
        rr += v->r*v->r;
    }
    return rr;
}

static bool solve(zg_mesh *s, size_t source, bool heat)
{
    zg_vertex *v = s->vertices;
    double rr = initialize(s);
    if (!(rr > 0) || !isfinite(rr)) return false;
    double tolerance = rr*(heat ? 1e-60 : 1e-24);
    for (size_t step = 0; step < 4*s->n; ++step) {
        product(s,NULL,NULL,heat);
        if (!heat) v[source].ap = 0;
        double pap = 0, next = 0;
        for (size_t i = 0; i < s->n; ++i) pap += v[i].p*v[i].ap;
        if (!(pap > 0) || !isfinite(pap)) return false;
        double alpha = rr/pap;
        for (size_t i = 0; i < s->n; ++i) {
            v[i].x += alpha*v[i].p;
            v[i].r -= alpha*v[i].ap;
            next += v[i].r*v[i].r;
        }
        if (next <= tolerance) return true;
        for (size_t i = 0; i < s->n; ++i)
            v[i].p = v[i].r + (next/rr)*v[i].p;
        rr = next;
    }
    return false;
}

static bool poisson_rhs(zg_mesh *s, size_t source)
{
    zg_vertex *v = s->vertices;
    for (size_t i = 0; i < s->n; ++i) v[i].r = 0;
    for (size_t t = 0; t < s->m; ++t) {
        const zg_face *f = &s->faces[t];
        zg_point g = {};
        for (size_t k = 1; k < 3; ++k) {
            zg_point a = scale(f->gradient[k],v[f->v[k]].x-v[f->v[0]].x);
            g.x += a.x;
            g.y += a.y;
            g.z += a.z;
        }
        double length = norm(g);
        if (!isfinite(length)) return false;
        if (length == 0) continue;
        zg_point direction = {-g.x/length,-g.y/length,-g.z/length};
        for (size_t k = 0; k < 3; ++k)
            v[f->v[k]].r += f->area*dot(f->gradient[k],direction);
    }
    v[source].r = 0;
    return true;
}

static bool single(zg_mesh *s, size_t source)
{
    zg_vertex *v = s->vertices;
    for (size_t i = 0; i < s->n; ++i) v[i].r = i == source;
    if (!solve(s,source,true) || !poisson_rhs(s,source) || !solve(s,source,false))
        return false;
    for (size_t i = 0; i < s->n; ++i) {
        if (!isfinite(v[i].x)) return false;
        double d = fmax(0,v[i].x);
        if (i == source || d < v[i].distance) {
            v[i].distance = d;
            v[i].owner = source;
        }
    }
    return true;
}

bool zg_distance(zg_mesh *s, const size_t *sources, size_t count)
{
    if (!valid(s) || !count || count > s->n || !external(s,SPAN(sources,count)))
        return false;
    for (size_t i = 0; i < count; ++i)
        if (sources[i] >= s->n) return false;
    for (size_t i = 0; i < s->n; ++i) s->vertices[i].distance = INFINITY;
    for (size_t i = 0; i < count; ++i)
        if (!single(s,sources[i])) return false;
    return true;
}

static size_t descend(const zg_mesh *s, size_t a)
{
    const zg_vertex *v = s->vertices;
    double best = 0;
    size_t next = a;
    for (size_t t = 0; t < s->m; ++t) {
        const zg_face *f = &s->faces[t];
        for (size_t k = 0; k < 3; ++k) {
            size_t i = f->v[(k+1)%3], j = f->v[(k+2)%3];
            if (a != i && a != j) continue;
            size_t b = a == i ? j : i;
            double slope = (v[a].distance-v[b].distance)/f->length[k];
            if (slope > best) {
                best = slope;
                next = b;
            }
        }
    }
    return next;
}

size_t zg_path(const zg_mesh *s, size_t start, size_t *path, size_t capacity)
{
    if (!valid(s) || start >= s->n || !capacity || capacity > SIZE_MAX/sizeof *path ||
        !external(s,SPAN(path,capacity))) return 0;
    size_t a = start;
    for (size_t i = 0; i < capacity; ++i) {
        path[i] = a;
        if (s->vertices[a].owner == a) return i+1;
        size_t b = descend(s,a);
        if (b == a) return 0;
        a = b;
    }
    return 0;
}
