/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztessel/ztessel.h"
#include <math.h>
#include <stdint.h>

static zt_vec add(zt_vec a, zt_vec b)
{
    return (zt_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zt_vec mul(zt_vec a, double s)
{
    return (zt_vec){a.x*s, a.y*s, a.z*s};
}

static zt_vec sub(zt_vec a, zt_vec b)
{
    return add(a, mul(b, -1));
}

static double dot(zt_vec a, zt_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static bool finite3(zt_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static bool unit(zt_vec n)
{
    return fabs(dot(n,n)-1) <= 1e-12;
}

static bool normalize(zt_vec v, zt_vec *out)
{
    double d = sqrt(dot(v,v));
    if (!(d > 0) || !isfinite(d)) return false;
    *out = mul(v, 1/d);
    return unit(*out);
}

static bool separate(const void *a, size_t m, const void *b, size_t n)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && (x < y ? y-x >= m : x-y >= n);
}

static bool valid(const zt_triangle *t)
{
    for (int i=0; i<3; ++i)
        if (!finite3(t->v[i].p) || !unit(t->v[i].n)) return false;
    zt_vec a = sub(t->v[1].p,t->v[0].p), b = sub(t->v[2].p,t->v[0].p);
    zt_vec cross = {a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
    double area2 = dot(cross,cross);
    return area2 > 0 && isfinite(area2);
}

static zt_vec project(zt_vertex a, zt_vec p)
{
    return sub(p, mul(a.n, dot(sub(p,a.p),a.n)));
}

static zt_vec control(zt_vertex a, zt_vertex b)
{
    return mul(add(mul(a.p,2),project(a,b.p)), 1.0/3);
}

static bool reflected(zt_vertex a, zt_vertex b, zt_vec *out)
{
    zt_vec d = sub(b.p,a.p), s = add(a.n,b.n);
    double len2 = dot(d,d);
    if (!(len2 > 0) || !isfinite(len2)) return false;
    return normalize(sub(s,mul(d,2*dot(d,s)/len2)),out);
}

bool zt_build(const zt_triangle *face, zt_patch *out)
{
    if (!separate(face,sizeof *face,out,sizeof *out) || !valid(face)) return false;
    zt_vertex a = face->v[0], b = face->v[1], c = face->v[2];
    zt_patch q = {
        .b300=a.p, .b030=b.p, .b003=c.p,
        .n200=a.n, .n020=b.n, .n002=c.n,
        .b210=control(a,b), .b120=control(b,a),
        .b021=control(b,c), .b012=control(c,b),
        .b102=control(c,a), .b201=control(a,c)
    };
    if (!reflected(a,b,&q.n110) || !reflected(b,c,&q.n011) ||
        !reflected(c,a,&q.n101)) return false;
    zt_vec e = mul(add(add(q.b210,q.b120),
                   add(add(q.b021,q.b012),add(q.b102,q.b201))),1.0/6);
    zt_vec v = mul(add(a.p,add(b.p,c.p)),1.0/3);
    q.b111 = add(e,mul(sub(e,v),0.5));
    if (!finite3(q.b111)) return false;
    *out = q;
    return true;
}

static bool simplex(zt_vec w)
{
    return w.x >= 0 && w.y >= 0 && w.z >= 0 && fabs(w.x+w.y+w.z-1) <= 1e-12;
}

static zt_vec blend(zt_vec a, zt_vec b, zt_vec c, zt_vec w)
{
    return add(add(mul(a,w.x),mul(b,w.y)),mul(c,w.z));
}

static bool finish(zt_vec p, zt_vec n, zt_vertex *out)
{
    if (!finite3(p) || !normalize(n,&n)) return false;
    *out = (zt_vertex){p,n};
    return true;
}

static zt_vec pair(zt_vec a, zt_vec b, double u, double v)
{
    return mul(add(mul(a,u),mul(b,v)),3*(u*v));
}

bool zt_pn(const zt_patch *q, zt_vec w, zt_vertex *out)
{
    if (!separate(q,sizeof *q,out,sizeof *out) || !simplex(w)) return false;
    double u=w.x, v=w.y, t=w.z;
    zt_vec p = blend(q->b300,q->b030,q->b003,(zt_vec){u*u*u,v*v*v,t*t*t});
    p = add(p,pair(q->b210,q->b120,u,v));
    p = add(p,pair(q->b021,q->b012,v,t));
    p = add(p,pair(q->b102,q->b201,t,u));
    p = add(p,mul(q->b111,6*u*v*t));
    zt_vec n = blend(q->n200,q->n020,q->n002,(zt_vec){u*u,v*v,t*t});
    n = add(n,blend(q->n110,q->n011,q->n101,(zt_vec){u*v,v*t,t*u}));
    return finish(p,n,out);
}

bool zt_phong(const zt_triangle *face, zt_vec w, double alpha, zt_vertex *out)
{
    if (!separate(face,sizeof *face,out,sizeof *out) || !simplex(w) ||
        !(alpha >= 0 && alpha <= 1) || !valid(face)) return false;
    zt_vertex a=face->v[0], b=face->v[1], c=face->v[2];
    zt_vec p = blend(a.p,b.p,c.p,w);
    zt_vec projected = blend(project(a,p),project(b,p),project(c,p),w);
    return finish(add(p,mul(sub(projected,p),alpha)),blend(a.n,b.n,c.n,w),out);
}

unsigned zt_factor(zt_screen a, zt_screen b, double pixels, double curvature)
{
    if (!(pixels > 0) || !isfinite(pixels) || !(curvature >= 0) ||
        !isfinite(curvature) || !unit(a.n) || !unit(b.n)) return 0;
    double length = hypot(a.x-b.x,a.y-b.y);
    if (!isfinite(length)) return 0;
    zt_vec delta = sub(a.n,b.n);
    double k = length/pixels * (1 + curvature*sqrt(dot(delta,delta)));
    if (!isfinite(k)) return 0;
    return (unsigned)fmin(64,fmax(1,ceil(k)));
}

static unsigned resolution(zt_factors f)
{
    unsigned m = f.ab > f.bc ? f.ab : f.bc;
    return m > f.ca ? m : f.ca;
}

static bool uniform(zt_factors f)
{
    return f.ab == f.bc && f.bc == f.ca;
}

size_t zt_count(zt_factors f)
{
    unsigned m = resolution(f);
    if (!f.ab || !f.bc || !f.ca || m > 64) return 0;
    if (uniform(f)) return m*m;
    unsigned inner = m > 3 ? m-3 : 0;
    return inner*inner + 3*inner + f.ab + f.bc + f.ca;
}

typedef struct {
    const zt_patch *patch;
    zt_height height;
    const void *context;
    zt_triangle *next;
} writer;

static bool emit_one(writer *s, zt_vec a, zt_vec b, zt_vec c)
{
    zt_vec w[] = {a,b,c};
    zt_triangle tri;
    for (int i=0; i<3; ++i) {
        zt_vertex *v = &tri.v[i];
        if (!zt_pn(s->patch,w[i],v)) return false;
        if (s->height) {
            double h = s->height(*v,s->context);
            v->p = add(v->p,mul(v->n,h));
            if (!finite3(v->p)) return false;
        }
    }
    *s->next++ = tri;
    return true;
}

static zt_vec point(unsigned m, unsigned i, unsigned j)
{
    return (zt_vec){(double)(m-i-j)/m,(double)i/m,(double)j/m};
}

static bool grid(writer *s, unsigned m, unsigned inset)
{
    for (unsigned i=inset; i+2*inset<m; ++i) {
        for (unsigned j=inset; i+j+inset<m; ++j) {
            zt_vec b = point(m,i+1,j), c = point(m,i,j+1);
            if (!emit_one(s,point(m,i,j),b,c)) return false;
            if (i+j+inset+1<m && !emit_one(s,b,point(m,i+1,j+1),c)) return false;
        }
    }
    return true;
}

static zt_vec side(unsigned edge, unsigned m, unsigned i, unsigned inset)
{
    zt_vec w = point(m,i+inset,inset);
    while (edge--) w = (zt_vec){w.z,w.x,w.y};
    return w;
}

/* Merge two ordered rows. Each step consumes exactly one segment. */
static bool strip(writer *s, unsigned edge, unsigned n, unsigned m)
{
    unsigned i=0, j=0, inner=m-3;
    zt_vec a = side(edge,n,0,0), b = side(edge,m,0,1);
    while (i<n || j<inner) {
        if (i<n && (i+1)*inner <= (j+1)*n) {
            zt_vec next = side(edge,n,++i,0);
            if (!emit_one(s,a,next,b)) return false;
            a = next;
        } else {
            zt_vec next = side(edge,m,++j,1);
            if (!emit_one(s,a,next,b)) return false;
            b = next;
        }
    }
    return true;
}

bool zt_emit(const zt_patch *patch, zt_factors f, zt_height height,
             const void *context, zt_triangle *out, size_t capacity)
{
    size_t count = zt_count(f);
    if (!count || count > capacity || count > SIZE_MAX/sizeof *out ||
        !separate(patch,sizeof *patch,out,count*sizeof *out)) return false;
    writer s = {patch,height,context,out};
    unsigned m = resolution(f);
    if (uniform(f)) return grid(&s,m,0);
    if (m < 3) m = 3;
    return strip(&s,0,f.ab,m) && strip(&s,1,f.bc,m) &&
           strip(&s,2,f.ca,m) && grid(&s,m,1);
}
