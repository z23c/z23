/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zuvunwrap/zuvunwrap.h"
#include <math.h>

typedef zuv_uv vec;
typedef zuv_vertex_work vertex;
typedef zuv_face_work face;
typedef struct {
    const zuv_point *p;
    const zuv_triangle *t;
    size_t n, m, a, b;
    vec *uv;
    vertex *w;
    face *f;
} mesh;

typedef struct { const void *ptr; size_t count, width; } span;

static int disjoint(const span *s, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t a = (uintptr_t)s[i].ptr;
        if (!a || s[i].count > (UINTPTR_MAX - a) / s[i].width) return 0;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)s[j].ptr;
            if (a < b + s[j].count*s[j].width && b < a + s[i].count*s[i].width)
                return 0;
        }
    }
    return 1;
}

static zuv_point sub(zuv_point a, zuv_point b)
{
    return (zuv_point){a.x-b.x, a.y-b.y, a.z-b.z};
}

static double length(zuv_point p)
{
    return hypot(hypot(p.x, p.y), p.z);
}

/* Tangent coordinates are (0,0), (l,0), (x,y). */
static int frame(zuv_point a, zuv_point b, zuv_point c, double *l, double *x, double *y)
{
    zuv_point d = sub(b,a), e = sub(c,a);
    *l = length(d);
    if (!(*l > 0) || !isfinite(*l)) return 0;
    d = (zuv_point){d.x / *l, d.y / *l, d.z / *l};
    *x = d.x*e.x + d.y*e.y + d.z*e.z;
    *y = length((zuv_point){d.y*e.z-d.z*e.y, d.z*e.x-d.x*e.z, d.x*e.y-d.y*e.x});
    return isfinite(*x) && isfinite(*y) && *y > 1e-14 * length(e);
}

static zuv_status measure(zuv_point a, zuv_point b, zuv_point c,
                          vec u, vec v, vec w, zuv_metric *out)
{
    double l, x, y;
    if (!frame(a,b,c,&l,&x,&y)) return ZUV_GEOMETRY;
    double s = v.u-u.u, t = v.v-u.v, h = w.u-u.u, k = w.v-u.v;
    double area = (s*k-t*h)/2;
    double j = s/l, r = t/l, q = (h-x*j)/y, z = (k-x*r)/y;
    double hi = (hypot(j+z,r-q) + hypot(j-z,r+q))/2;
    double det = fabs((2*area/l)/y);
    if (!isfinite(area) || !isfinite(hi) || !isfinite(det)) return ZUV_NUMERIC;
    double ratio = det ? hi*hi/det : INFINITY;
    double stretch = det ? hypot(hypot(j,r),hypot(q,z))/(sqrt(2.0)*det) : INFINITY;
    *out = (zuv_metric){area, ratio, stretch};
    return ZUV_OK;
}

zuv_status zuv_measure(const zuv_point p[3], const vec uv[3], zuv_metric *out)
{
    span s[] = {{p,3,sizeof *p},{uv,3,sizeof *uv},{out,1,sizeof *out}};
    if (!disjoint(s,3)) return ZUV_INVALID;
    return measure(p[0],p[1],p[2],uv[0],uv[1],uv[2],out);
}

static size_t root(vertex *w, size_t i)
{
    while (w[i].parent != i) {
        w[i].parent = w[w[i].parent].parent;
        i = w[i].parent;
    }
    return i;
}

static zuv_status prepare(mesh g)
{
    for (size_t i = 0; i < g.n; ++i)
        g.w[i] = (vertex){.parent=i, .head=SIZE_MAX};
    for (size_t i = 0; i < g.m; ++i) {
        const size_t *v = g.t[i].i;
        if (v[0]>=g.n || v[1]>=g.n || v[2]>=g.n) return ZUV_INVALID;
        double l, x, y;
        if (!frame(g.p[v[0]],g.p[v[1]],g.p[v[2]],&l,&x,&y)) return ZUV_GEOMETRY;
        double h = sqrt(l)*sqrt(y/2);
        vec *d = g.f[i].gradient;
        d[1] = (vec){h/l, -(x/l)*(h/y)};
        d[2] = (vec){0, h/y};
        d[0] = (vec){-d[1].u, -d[1].v-d[2].v};
        for (size_t j = 0; j < 3; ++j) {
            vertex *w = g.w+v[j];
            w->diagonal += d[j].u*d[j].u + d[j].v*d[j].v;
            g.f[i].next[j] = w->head;
            w->head = 3*i+j;
            g.w[root(g.w,v[j])].parent = root(g.w,v[0]);
        }
    }
    return ZUV_OK;
}

static size_t next(mesh g, size_t e)
{
    return g.f[e/3].next[e%3];
}

static size_t end(mesh g, size_t e)
{
    return g.t[e/3].i[(e+1)%3];
}

static int link_edges(mesh g, size_t i)
{
    for (size_t e = g.w[i].head; e != SIZE_MAX; e = next(g,e)) {
        size_t j = end(g,e), opp = SIZE_MAX;
        for (size_t k = next(g,e); k != SIZE_MAX; k = next(g,k))
            if (end(g,k) == j) return 0;
        for (size_t k = g.w[j].head; k != SIZE_MAX; k = next(g,k))
            if (end(g,k) == i) opp = k;
        g.f[e/3].opposite[e%3] = opp;
        if (opp == SIZE_MAX && ++g.w[i].boundary > 1) return 0;
    }
    return 1;
}

/* Follow adjacent faces around the vertex to reject split fans. */
static int fan(mesh g, size_t i)
{
    size_t start = g.w[i].head, count = 0;
    for (size_t e = start; e != SIZE_MAX; e = next(g,e)) {
        if (g.f[e/3].opposite[e%3] == SIZE_MAX) start = e;
        ++count;
    }
    size_t e = start;
    do {
        --count;
        e = g.f[e/3].opposite[(e+2)%3];
    } while (e != SIZE_MAX && e != start);
    return count == 0;
}

static void farthest(mesh *g)
{
    double best = 0;
    for (size_t i = 0; i < g->n; ++i) {
        if (!g->w[i].boundary) continue;
        for (size_t j = i+1; j < g->n; ++j) {
            if (!g->w[j].boundary) continue;
            double d = length(sub(g->p[i],g->p[j]));
            if (d > best) {
                best = d;
                g->a = i;
                g->b = j;
            }
        }
    }
}

static zuv_status anchors(mesh *g)
{
    size_t boundary = 0;
    for (size_t i = 0; i < g->n; ++i) {
        if (root(g->w,i) != root(g->w,0) || !link_edges(*g,i)) return ZUV_TOPOLOGY;
        boundary += g->w[i].boundary;
    }
    if (boundary < 3 || g->m+boundary != 2*(g->n-1)) return ZUV_TOPOLOGY;
    for (size_t i = 0; i < g->n; ++i)
        if (!fan(*g,i)) return ZUV_TOPOLOGY;
    if (g->a == SIZE_MAX && g->b == SIZE_MAX) farthest(g);
    if (g->a >= g->n || g->b >= g->n || g->a == g->b) return ZUV_INVALID;
    return ZUV_OK;
}

/* Apply the weighted complex gradient followed by its adjoint.
   Both pinned directions stay zero throughout the solve. */
static double apply(mesh g, int initial)
{
    for (size_t i = 0; i < g.n; ++i) g.w[i].product = (vec){0};
    for (size_t i = 0; i < g.m; ++i) {
        const size_t *v = g.t[i].i;
        vec *d = g.f[i].gradient, r = {0};
        for (size_t j = 0; j < 3; ++j) {
            vec p = initial ? g.uv[v[j]] : g.w[v[j]].direction;
            r.u += d[j].u*p.u - d[j].v*p.v;
            r.v += d[j].v*p.u + d[j].u*p.v;
        }
        for (size_t j = 0; j < 3; ++j) {
            vec *p = &g.w[v[j]].product;
            p->u += d[j].u*r.u + d[j].v*r.v;
            p->v += d[j].u*r.v - d[j].v*r.u;
        }
    }
    g.w[g.a].product = g.w[g.b].product = (vec){0};
    double sum = 0;
    for (size_t i = 0; i < g.n; ++i) {
        vertex w = g.w[i];
        sum += w.direction.u*w.product.u + w.direction.v*w.product.v;
    }
    return sum;
}

static double advance(mesh g, double alpha)
{
    double sum = 0;
    for (size_t i = 0; i < g.n; ++i) {
        vertex *w = g.w+i;
        g.uv[i].u += alpha*w->direction.u;
        g.uv[i].v += alpha*w->direction.v;
        w->residual.u -= alpha*w->product.u;
        w->residual.v -= alpha*w->product.v;
        vec r = w->residual;
        sum += (r.u*r.u+r.v*r.v)/w->diagonal;
    }
    return sum;
}

static zuv_status solve(mesh g, size_t *steps)
{
    for (size_t i = 0; i < g.n; ++i) g.uv[i] = (vec){0};
    g.uv[g.b].u = 1;
    apply(g,1);
    double rho = advance(g,1), target = rho*1e-26, beta = 0;
    for (*steps = 0; *steps < 8*g.n; ++*steps) {
        if (!isfinite(rho)) return ZUV_NUMERIC;
        if (rho <= target) return ZUV_OK;
        for (size_t i = 0; i < g.n; ++i) {
            vertex *w = g.w+i;
            w->direction.u = w->residual.u/w->diagonal + beta*w->direction.u;
            w->direction.v = w->residual.v/w->diagonal + beta*w->direction.v;
        }
        double denom = apply(g,0);
        if (!(denom > 0) || !isfinite(denom)) return ZUV_NUMERIC;
        double updated = advance(g,rho/denom);
        beta = updated/rho;
        rho = updated;
    }
    return ZUV_NUMERIC;
}

static zuv_status finish(mesh g, zuv_metric *metrics, zuv_result *out)
{
    double left = 0, bottom = 0, right = 1, top = 0;
    for (size_t i = 0; i < g.n; ++i) {
        vec p = g.uv[i];
        if (!isfinite(p.u) || !isfinite(p.v)) return ZUV_NUMERIC;
        left = fmin(left,p.u);
        bottom = fmin(bottom,p.v);
        right = fmax(right,p.u);
        top = fmax(top,p.v);
    }
    double width = fmax(right-left,top-bottom);
    if (!isfinite(width)) return ZUV_NUMERIC;
    out->scale = 1/width;
    for (size_t i = 0; i < g.n; ++i) {
        g.uv[i].u = (g.uv[i].u-left)/width;
        g.uv[i].v = (g.uv[i].v-bottom)/width;
    }
    for (size_t i = 0; i < g.m; ++i) {
        size_t a = g.t[i].i[0], b = g.t[i].i[1], c = g.t[i].i[2];
        zuv_status s = measure(g.p[a],g.p[b],g.p[c],g.uv[a],g.uv[b],g.uv[c],metrics+i);
        if (s != ZUV_OK) return s;
        out->flips += metrics[i].signed_area < 0;
    }
    return ZUV_OK;
}

zuv_status zuv_unwrap(const zuv_point *p, size_t n, const zuv_triangle *t, size_t m,
                      size_t a, size_t b, vec *uv, vertex *w, size_t nv,
                      zuv_metric *metrics, face *f, size_t nf, zuv_result *out)
{
    span buffers[] = {{p,n,sizeof *p},{t,m,sizeof *t},{uv,n,sizeof *uv},
                      {w,n,sizeof *w},{metrics,m,sizeof *metrics},
                      {f,m,sizeof *f},{out,1,sizeof *out}};
    if (n < 3 || !m || n > nv || m > nf || !disjoint(buffers,7)) return ZUV_INVALID;
    mesh g = {p,t,n,m,a,b,uv,w,f};
    zuv_status s = prepare(g);
    if (s != ZUV_OK) return s;
    s = anchors(&g);
    if (s != ZUV_OK) return s;
    if (!w[g.a].boundary || !w[g.b].boundary) return ZUV_INVALID;
    zuv_result r = {.a=g.a, .b=g.b};
    s = solve(g,&r.iterations);
    if (s != ZUV_OK) return s;
    s = finish(g,metrics,&r);
    if (s == ZUV_OK) *out = r;
    return s;
}
