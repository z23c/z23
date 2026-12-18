/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static Vec rotate(Quat q, Vec v, double sign)
{
    Vec axis = {q.x,q.y,q.z};
    Vec t = mul(cross(axis,v),2);
    return add(v,add(mul(t,sign*q.w),cross(axis,t)));
}

/* Round shapes use point or segment support with a separate radial margin. */
static Vec support(const Body *body, Vec direction)
{
    const Shape *s = body->shape;
    Vec d = rotate(body->q,direction,-1);
    Vec p = {0};
    if (s->kind == ZRIGIDCCD_CAPSULE)
        p.x = d.x < 0 ? -s->half_length : s->half_length;
    if (s->kind == ZRIGIDCCD_OBB)
        p = (Vec){d.x < 0 ? -s->half.x : s->half.x,
                  d.y < 0 ? -s->half.y : s->half.y,
                  d.z < 0 ? -s->half.z : s->half.z};
    if (s->kind == ZRIGIDCCD_HULL) {
        p = s->vertices[0];
        for (size_t i=1; i<s->count; ++i)
            if (dot(s->vertices[i],d) > dot(p,d)) p = s->vertices[i];
    }
    return rotate(body->q,p,1);
}

static Vertex extreme(const Body *a, const Body *b, Vec n)
{
    Vec x = support(a,n), y = support(b,mul(n,-1));
    return (Vertex){x,y,add(a->relative,sub(x,y))};
}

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

static void reduce(Simplex *s)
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

/* Project directly onto the feature to retain the normal across narrow gaps. */
static Vec axis(const Simplex *s)
{
    Vec p = s->p[0].v;
    if (s->n == 1) return unit(mul(p,-1));
    Vec u = sub(s->p[1].v,p);
    Vec n = s->n == 2 ? cross(u,cross(u,p)) : cross(u,sub(s->p[2].v,p));
    return unit(dot(n,p) > 0 ? mul(n,-1) : n);
}

bool zrigidccd_closest(const Body *a, const Body *b, double eps,
                        Result *r, double *lower)
{
    Vec n = unit(mul(a->relative,-1));
    Simplex s = {.n=1};
    s.closest = s.p[0] = extreme(a,b,n);
    double margin = a->margin+b->margin;
    for (int k=0; k<128; ++k) {
        double d = norm(s.closest.v);
        if (d <= eps || s.n == 4) {
            d = 0;
            *lower = -margin;
        } else {
            n = axis(&s);
            Vertex q = extreme(a,b,n);
            double plane = -dot(q.v,n);
            if (d-plane > eps) {
                s.p[s.n++] = q;
                reduce(&s);
                continue;
            }
            *lower = plane-margin;
        }
        r->normal = n;
        r->distance = fmax(0,d-margin);
        r->a = add(a->center,add(s.closest.a,mul(n,a->margin)));
        r->b = add(b->center,sub(s.closest.b,mul(n,b->margin)));
        r->point = mul(add(r->a,r->b),0.5);
        return true;
    }
    return false;
}
