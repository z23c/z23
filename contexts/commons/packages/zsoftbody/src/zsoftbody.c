/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsoftbody/zsoftbody.h"
#include <math.h>
#include <stdint.h>

typedef zs_vec V;
typedef const zs_world World;

static V add(V a, V b) { return (V){a.x+b.x, a.y+b.y, a.z+b.z}; }
static V mul(V a, double s) { return (V){a.x*s, a.y*s, a.z*s}; }
static V sub(V a, V b) { return add(a, mul(b, -1)); }
static double dot(V a, V b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static bool valid(V a) { return isfinite(a.x) && isfinite(a.y) && isfinite(a.z); }
static bool positive(double a) { return isfinite(a) && a > 0; }
static bool nonnegative(double a) { return isfinite(a) && a >= 0; }

typedef struct { const void *ptr; size_t n, width; } Span;
static bool storage(World *w, zs_report *out)
{
    Span s[] = {{w,1,sizeof *w}, {w->nodes,w->count,sizeof(zs_node)},
                {w->rules,w->constraints,sizeof(zs_rule)}, {w->faces,w->triangles,sizeof(zs_face)},
                {w->work,w->capacity,sizeof(zs_work)}, {out,out != NULL,sizeof *out}};
    for (size_t i = 0; i < sizeof s / sizeof *s; ++i) {
        if (!s[i].n) continue;
        uintptr_t a = (uintptr_t)s[i].ptr;
        if (!a || s[i].n > (UINTPTR_MAX-a)/s[i].width) return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)s[j].ptr;
            if (s[j].n && a < b+s[j].n*s[j].width && b < a+s[i].n*s[i].width)
                return false;
        }
    }
    return true;
}

static bool closed_edge(World *w, size_t a, size_t b)
{
    size_t forward = 0, reverse = 0;
    for (size_t i = 0; i < w->triangles; ++i) {
        zs_face f = w->faces[i];
        size_t v[] = {f.a,f.b,f.c,f.a};
        for (int j = 0; j < 3; ++j) {
            forward += v[j] == a && v[j+1] == b;
            reverse += v[j] == b && v[j+1] == a;
        }
    }
    return forward == 1 && reverse == 1;
}

static bool shell(World *w)
{
    if (w->triangles < 4 || !positive(w->pressure)) return false;
    for (size_t i = 0; i < w->triangles; ++i) {
        zs_face f = w->faces[i];
        size_t v[] = {f.a,f.b,f.c,f.a};
        for (int j = 0; j < 3; ++j)
            if (v[j] >= w->count || v[j] == v[j+1] || !closed_edge(w,v[j],v[j+1]))
                return false;
    }
    return true;
}

static size_t arity(zs_kind k)
{
    switch (k) {
    case ZS_STRETCH: return 2;
    case ZS_BEND: return 3;
    case ZS_TET: return 4;
    case ZS_PRESSURE: return 0;
    }
    return 5;
}

static bool rule_ok(World *w, const zs_rule *r)
{
    size_t n = arity(r->kind);
    if (n > 4 || !nonnegative(r->compliance) || !isfinite(r->rest)) return false;
    if (r->kind == ZS_BEND ? r->rest < 0 : r->rest == 0) return false;
    if (r->kind != ZS_TET && r->rest < 0) return false;
    for (size_t i = 0; i < n; ++i) {
        if (r->id[i] >= w->count) return false;
        for (size_t j = 0; j < i; ++j)
            if (r->id[j] == r->id[i]) return false;
    }
    return true;
}

static bool prepare(World *w, zs_report *out)
{
    if (!w || !w->count || w->capacity < w->count || !storage(w,out)) return false;
    if (!valid(w->gravity) || !nonnegative(w->damping) || !nonnegative(w->friction)
        || !isfinite(w->floor_y)) return false;
    size_t shells = 0;
    for (size_t i = 0; i < w->constraints; ++i) {
        if (!rule_ok(w,w->rules+i)) return false;
        shells += w->rules[i].kind == ZS_PRESSURE;
    }
    if (shells > 1 || (shells && !shell(w))) return false;
    return true;
}

static bool load(World *w)
{
    for (size_t i = 0; i < w->count; ++i) {
        zs_node p = w->nodes[i];
        if (!valid(p.x) || !valid(p.v) || !nonnegative(p.inv_mass)) return false;
        w->work[i] = (zs_work){.x=p.x, .v=p.v};
    }
    return true;
}

static double volume(World *w)
{
    zs_work *p = w->work;
    for (size_t i = 0; i < w->count; ++i) p[i].gradient = (V){0};
    V origin = p[w->faces[0].a].x;
    double sum = 0;
    for (size_t i = 0; i < w->triangles; ++i) {
        zs_face f = w->faces[i];
        V a = p[f.a].x, b = p[f.b].x, c = p[f.c].x;
        V g = mul(cross(sub(b,a),sub(c,a)),1.0/6);
        sum += dot(sub(a,origin),g);
        p[f.a].gradient = add(p[f.a].gradient,g);
        p[f.b].gradient = add(p[f.b].gradient,g);
        p[f.c].gradient = add(p[f.c].gradient,g);
    }
    return sum;
}

static double tetra(zs_work *a, zs_work *b, zs_work *c, zs_work *d)
{
    V u = sub(b->x,a->x), v = sub(c->x,a->x), t = sub(d->x,a->x);
    b->gradient = mul(cross(v,t),1.0/6);
    c->gradient = mul(cross(t,u),1.0/6);
    d->gradient = mul(cross(u,v),1.0/6);
    a->gradient = mul(add(add(b->gradient,c->gradient),d->gradient),-1);
    return dot(u,b->gradient);
}

static double evaluate(World *w, const zs_rule *r)
{
    if (r->kind == ZS_PRESSURE) return volume(w);
    zs_work *p = w->work, *a = p+r->id[0], *b = p+r->id[1];
    if (r->kind == ZS_TET) return tetra(a,b,p+r->id[2],p+r->id[3]);
    V d = sub(a->x,b->x);
    if (r->kind == ZS_BEND) d = add(d,sub(p[r->id[2]].x,b->x));
    double length = sqrt(dot(d,d));
    a->gradient = length > 0 ? mul(d,1/length) : (V){1,0,0};
    b->gradient = mul(a->gradient,-1);
    if (r->kind == ZS_BEND) {
        b->gradient = mul(a->gradient,-2);
        p[r->id[2]].gradient = a->gradient;
    }
    return length;
}

static double target(World *w, const zs_rule *r)
{
    return r->kind == ZS_PRESSURE ? w->pressure*r->rest : r->rest;
}

/* For straight rest, solve each curvature component with a fixed Jacobian. */
static bool straight(World *w, zs_rule *r, double alpha)
{
    size_t i = r->id[0], j = r->id[1], k = r->id[2];
    V *a = &w->work[i].x, *b = &w->work[j].x, *c = &w->work[k].x;
    double u = w->nodes[i].inv_mass, v = w->nodes[j].inv_mass, t = w->nodes[k].inv_mass;
    V error = add(sub(*a,*b),sub(*c,*b));
    double denom = u+4*v+t+alpha;
    if (!positive(denom)) return denom == 0 && dot(error,error) == 0;
    V dl = mul(add(error,mul(r->bend_lambda,alpha)),-1/denom);
    r->bend_lambda = add(r->bend_lambda,dl);
    r->lambda = -sqrt(dot(r->bend_lambda,r->bend_lambda));
    *a = add(*a,mul(dl,u));
    *b = add(*b,mul(dl,-2*v));
    *c = add(*c,mul(dl,t));
    return isfinite(r->lambda);
}

static bool project(World *w, zs_rule *r, double h2)
{
    double value = evaluate(w,r), goal = target(w,r);
    double alpha = r->compliance/h2;
    if (!isfinite(value-goal) || !isfinite(alpha)) return false;
    if (r->kind == ZS_TET && signbit(value) != signbit(goal)) alpha = 0;
    size_t n = arity(r->kind);
    size_t count = n ? n : w->count;
    double denom = alpha;
    for (size_t j = 0; j < count; ++j) {
        size_t i = n ? r->id[j] : j;
        V g = w->work[i].gradient;
        denom += w->nodes[i].inv_mass*dot(g,g);
    }
    if (!positive(denom)) return denom == 0 && value == goal;
    double dl = (goal-value-alpha*r->lambda)/denom;
    r->lambda += dl;
    if (!isfinite(r->lambda)) return false;
    for (size_t j = 0; j < count; ++j) {
        size_t i = n ? r->id[j] : j;
        zs_work *p = w->work+i;
        p->x = add(p->x,mul(p->gradient,w->nodes[i].inv_mass*dl));
    }
    return true;
}

static bool solve(World *w, zs_rule *r, double h2)
{
    if (r->kind == ZS_BEND && !r->rest) return straight(w,r,r->compliance/h2);
    return project(w,r,h2);
}

static void contact(zs_work *p, double y, double mu)
{
    if (p->x.y >= y) return;
    V d = sub(p->x,p->old);
    d.y = 0;
    double slip = hypot(d.x,d.z);
    if (slip > 0) p->x = sub(p->x,mul(d,fmin(1,mu*(y-p->x.y)/slip)));
    p->x.y = y;
}

static bool advance(World *w, double h, unsigned iterations)
{
    for (size_t i = 0; i < w->count; ++i) {
        zs_work *p = w->work+i;
        if (!w->nodes[i].inv_mass) continue;
        p->old = p->x;
        p->x = add(p->x,mul(add(p->v,mul(w->gravity,h)),h));
    }
    for (size_t j = 0; j < w->constraints; ++j) {
        w->rules[j].lambda = 0;
        w->rules[j].bend_lambda = (V){0};
    }
    for (unsigned k = 0; k < iterations; ++k) {
        for (size_t j = 0; j < w->constraints; ++j)
            if (!solve(w,w->rules+j,h*h)) return false;
        if (w->ground)
            for (size_t i = 0; i < w->count; ++i)
                if (w->nodes[i].inv_mass) contact(w->work+i,w->floor_y,w->friction);
    }
    double rate = exp(-w->damping*h)/h;
    for (size_t i = 0; i < w->count; ++i) {
        zs_work *p = w->work+i;
        if (!w->nodes[i].inv_mass) continue;
        p->v = mul(sub(p->x,p->old),rate);
        if (!valid(p->x) || !valid(p->v)) return false;
    }
    return true;
}

static bool inverted(double value, double rest)
{
    return value == 0 || signbit(value) != signbit(rest);
}

static bool oriented(World *w)
{
    for (size_t j = 0; j < w->constraints; ++j) {
        const zs_rule *r = w->rules+j;
        if (r->kind != ZS_TET) continue;
        double v = evaluate(w,r);
        if (!isfinite(v) || inverted(v,r->rest)) return false;
    }
    return true;
}

bool zs_step(World *w, double dt, unsigned substeps, unsigned iterations)
{
    if (!positive(dt) || !substeps || !iterations) return false;
    double h = dt/substeps;
    if (!positive(h*h) || !prepare(w,NULL) || !load(w)) return false;
    for (unsigned i = 0; i < substeps; ++i)
        if (!advance(w,h,iterations) || !oriented(w)) return false;
    for (size_t i = 0; i < w->count; ++i) {
        w->nodes[i].x = w->work[i].x;
        w->nodes[i].v = w->work[i].v;
    }
    return true;
}

bool zs_measure(World *w, zs_report *out)
{
    if (!out || !prepare(w,out) || !load(w)) return false;
    zs_report e = {0};
    for (size_t i = 0; i < w->count; ++i) {
        zs_node p = w->nodes[i];
        if (!p.inv_mass) continue;
        e.kinetic += 0.5*dot(p.v,p.v)/p.inv_mass;
        e.potential -= dot(w->gravity,p.x)/p.inv_mass;
    }
    for (size_t i = 0; i < w->constraints; ++i) {
        const zs_rule *r = w->rules+i;
        double value = evaluate(w,r), error = value-target(w,r);
        if (!isfinite(error)) return false;
        if (r->kind == ZS_PRESSURE) e.volume = value;
        if (r->kind == ZS_TET) e.inverted += inverted(value,r->rest);
        if (r->compliance) e.potential += 0.5*error*error/r->compliance;
    }
    if (!isfinite(e.kinetic) || !isfinite(e.potential)) return false;
    *out = e;
    return true;
}
