/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

/* Signed subvolumes give the affine projection on each candidate face. */
static bool weights(const Simplex *s, double w[4])
{
    Vec a = s->p[0].v, u = sub(s->p[1].v,a);
    w[0] = 1;
    if (s->n == 1) return true;
    if (s->n == 2) {
        if (!dot(u,u)) return false;
        w[1] = -dot(u,a)/dot(u,u);
    } else {
        Vec v = sub(s->p[2].v,a), n = cross(u,v);
        Vec t = s->n == 3 ? n : sub(s->p[3].v,a);
        double det = dot(n,t);
        if (!det) return false;
        w[1] = dot(cross(v,a),t)/det;
        w[2] = dot(cross(a,u),t)/det;
        if (s->n == 4) w[3] = -dot(n,a)/det;
    }
    w[0] = 1-w[1]-w[2]-w[3];
    for (int i=0; i<s->n; ++i)
        if (!(w[i] >= 0 && w[i] <= 1)) return false;
    return true;
}

static Vertex blend(const Simplex *s, const double *w)
{
    Vertex p = {0};
    for (int i=0; i<s->n; ++i) {
        p.a = add(p.a,mul(s->p[i].a,w[i]));
        p.b = add(p.b,mul(s->p[i].b,w[i]));
        p.v = add(p.v,mul(s->p[i].v,w[i]));
    }
    return p;
}

void zgjk_reduce(Simplex *s)
{
    Simplex best = {0};
    double min = DBL_MAX;
    for (int mask=1; mask<(1<<s->n); ++mask) {
        Simplex f = {0};
        for (int i=0; i<s->n; ++i)
            if (mask & (1<<i)) f.p[f.n++] = s->p[i];
        double w[4] = {0};
        if (!weights(&f,w)) continue;
        f.closest = blend(&f,w);
        double d = dot(f.closest.v,f.closest.v);
        if (d < min) {
            min = d;
            best = f;
        }
    }
    *s = best;
}

static zgjk_status separate(Simplex s, Result *r)
{
    r->a = s.closest.a;
    r->b = s.closest.b;
    r->normal = unit(mul(s.closest.v,-1));
    r->distance = norm(s.closest.v);
    return ZGJK_OK;
}

static zgjk_status distance_core(Pair pair, Result *r)
{
    if (zgjk_section(pair,r)) return ZGJK_OK;
    Vec axis = unit(sub(pair.b->center,pair.a->center));
    Simplex s = {.n=1};
    s.closest = s.p[0] = zgjk_extreme(pair,axis);
    for (int k=0; k<128; ++k) {
        Vec p = s.closest.v;
        double d = norm(p);
        if (d <= pair.eps || s.n == 4) return zgjk_epa(pair,s,r);
        Vertex q = zgjk_extreme(pair,mul(p,-1));
        pair.eps = fmax(pair.eps,64*DBL_EPSILON*norm(q.v));
        if (dot(p,sub(p,q.v)) <= pair.eps*d) return separate(s,r);
        Simplex next = s;
        next.p[next.n++] = q;
        zgjk_reduce(&next);
        if (norm(next.closest.v) >= d) return separate(s,r);
        s = next;
    }
    return ZGJK_LIMIT;
}

zgjk_status zgjk_solve(const Shape *a, const Shape *b, Result *out)
{
    Result r = {0};
    Pair pair = {a,b,64*DBL_EPSILON*norm(sub(a->center,b->center))};
    zgjk_status code = distance_core(pair,&r);
    if (code != ZGJK_OK) return code;
    double ma = zgjk_margin(a), mb = zgjk_margin(b);
    r.a = add(r.a,mul(r.normal,ma));
    r.b = sub(r.b,mul(r.normal,mb));
    double gap = r.distance-r.depth-ma-mb;
    if (fabs(gap) <= 64*DBL_EPSILON*(ma+mb+r.distance)) gap = 0;
    r.distance = fmax(0,gap);
    r.depth = fmax(0,-gap);
    *out = r;
    return ZGJK_OK;
}

zgjk_status zgjk_query(const Shape *a, const Shape *b, Result *out)
{
    if (!zgjk_valid(a,out,sizeof *out) || !zgjk_valid(b,out,sizeof *out))
        return ZGJK_INVALID;
    return zgjk_solve(a,b,out);
}


uint64_t zgjk_digest(const Result *r)
{
    if (!r) return 0;
    double fields[] = {r->a.x,r->a.y,r->a.z,r->b.x,r->b.y,r->b.z,
        r->normal.x,r->normal.y,r->normal.z,r->distance,r->depth,r->time};
    uint64_t h = UINT64_C(14695981039346656037);
    static_assert(sizeof(double) == sizeof(uint64_t));
    for (size_t i=0; i<sizeof fields/sizeof *fields; ++i) {
        uint64_t bits = 0;
        if (!isfinite(fields[i])) return 0;
        if (fields[i]) memcpy(&bits,&fields[i],sizeof bits);
        for (int j=0; j<8; ++j) {
            h = (h ^ (bits & 255))*UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return h;
}
