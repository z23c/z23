/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zimpulse/zimpulse.h"
#include <math.h>
#include <stdint.h>

typedef zi_vec V;
typedef zi_constraint C;
typedef zi_body B;

static V add(V a, V b)
{
    return (V){a.x+b.x, a.y+b.y, a.z+b.z};
}

static V scale(V a, double s)
{
    return (V){a.x*s, a.y*s, a.z*s};
}

static V mul(V a, V b)
{
    return (V){a.x*b.x, a.y*b.y, a.z*b.z};
}

static double dot(V a, V b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static double clamp(double x, double lo, double hi)
{
    return x < lo ? lo : x > hi ? hi : x;
}

static bool bounded(V v)
{
    if (!(fabs(v.x)<=1e12 && fabs(v.y)<=1e12 && fabs(v.z)<=1e12)) return false;
    return dot(v,v) <= 1e24;
}

static bool positive(double x)
{
    return x >= 0 && x <= 1e12;
}

static bool body_ok(const B *b)
{
    V i = b->inv_inertia;
    return bounded(b->position) && bounded(b->velocity) && bounded(b->spin)
        && positive(b->inv_mass) && positive(i.x) && positive(i.y) && positive(i.z);
}

static bool parameters(const C *c)
{
    return positive(c->depth) && positive(c->friction) && positive(c->threshold)
        && positive(c->restitution) && c->restitution <= 1
        && positive(c->erp) && c->erp <= 1 && positive(c->cfm)
        && positive(c->effort) && positive(fabs(c->speed));
}

static bool valid(const C *c, size_t n)
{
    if (c->a >= n || c->b >= n || c->a == c->b || (unsigned)c->kind > ZI_SLIDER)
        return false;
    if (!bounded(c->arm_a) || !bounded(c->arm_b) || !bounded(c->angular_error))
        return false;
    for (size_t i=0; i<6; ++i)
        if (!positive(fabs(c->lambda[i]))) return false;
    return parameters(c) && (c->kind == ZI_BALL || (bounded(c->axis) && fabs(dot(c->axis,c->axis)-1) <= 1e-12));
}

static bool overlaps(const void *a, size_t m, const void *b, size_t n)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x < m : x-y < n;
}

static bool storage(const zi_system *s)
{
    if (!s || !s->bodies || !s->constraints || !s->body_count || !s->count)
        return false;
    if (s->body_count > s->body_capacity || s->count > s->capacity
        || s->body_capacity > PTRDIFF_MAX/sizeof(B) || s->capacity > PTRDIFF_MAX/sizeof(C))
        return false;
    size_t m = s->body_capacity*sizeof(B), n = s->capacity*sizeof(C);
    return (uintptr_t)s->bodies <= UINTPTR_MAX-m && (uintptr_t)s->constraints <= UINTPTR_MAX-n
        && !overlaps(s,sizeof *s,s->bodies,m) && !overlaps(s,sizeof *s,s->constraints,n)
        && !overlaps(s->bodies,m,s->constraints,n);
}

static V pseudo(const B *b, bool angular)
{
    if (!b->inv_mass) return (V){0};
    return angular ? b->turn : b->push;
}

static double rate(const zi_row *r, const B *a, const B *b, bool split)
{
    V va = split ? pseudo(a,false) : a->velocity, vb = split ? pseudo(b,false) : b->velocity;
    return dot(r->linear,add(vb,scale(va,-1))) + dot(r->angular_a,split ? pseudo(a,true) : a->spin)
        + dot(r->angular_b,split ? pseudo(b,true) : b->spin);
}

static double weight(const B *b, V l, V w)
{
    if (!b->inv_mass) return 0;
    return b->inv_mass*dot(l,l) + dot(w,mul(w,b->inv_inertia));
}

static void impulse(B *b, V l, V w, double x, bool split)
{
    if (!b->inv_mass) return;
    V *v = split ? &b->push : &b->velocity;
    V *u = split ? &b->turn : &b->spin;
    *v = add(*v,scale(l,x*b->inv_mass));
    *u = add(*u,scale(mul(w,b->inv_inertia),x));
}

static void apply(B *a, B *b, const zi_row *r, double x, bool split)
{
    impulse(a,scale(r->linear,-1),r->angular_a,x,split);
    impulse(b,r->linear,r->angular_b,x,split);
}

static void append(C *c, V l, V w, double target, double limit)
{
    zi_row *r = &c->rows[c->count++];
    r->linear = l;
    r->angular_a = scale(add(cross(c->arm_a,l),w),-1);
    r->angular_b = add(cross(c->arm_b,l),w);
    r->target = target;
    r->limit = limit;
}

static void joint(C *c, V gap, V u, V v, double dt)
{
    V xyz[] = {{1,0,0},{0,1,0},{0,0,1}}, plane[] = {u,v}, zero = {0};
    bool slide = c->kind == ZI_SLIDER;
    double k = -c->erp/dt;
    for (int i=0; i<(slide ? 2 : 3); ++i) {
        V d = slide ? plane[i] : xyz[i];
        append(c,d,zero,k*dot(gap,d),INFINITY);
        if (slide) {
            zi_row *r = &c->rows[i];
            r->angular_a = add(r->angular_a,cross(d,gap));
        }
    }
    if (c->kind == ZI_BALL) return;
    for (int i=0; i<(slide ? 3 : 2); ++i) {
        V d = slide ? xyz[i] : plane[i];
        append(c,zero,d,k*dot(c->angular_error,d),INFINITY);
    }
    append(c,slide ? c->axis : zero,slide ? zero : c->axis,c->speed,c->effort*dt);
    if (slide) c->rows[5].angular_a = add(c->rows[5].angular_a,cross(c->axis,gap));
}

static double coupling(const B *b, V u, V v)
{
    return b->inv_mass ? dot(u,mul(v,b->inv_inertia)) : 0;
}

static void prepare(C *c, B *a, B *b, double dt)
{
    V n = c->kind == ZI_BALL ? (V){1,0,0} : c->axis;
    V u = cross(n,fabs(n.x)<0.8 ? (V){1,0,0} : (V){0,1,0});
    u = scale(u,1/sqrt(dot(u,u)));
    V v = cross(n,u);
    c->count = 0;
    c->correction = 0;
    if (c->kind == ZI_CONTACT) {
        append(c,n,(V){0},0,INFINITY);
        append(c,u,(V){0},0,INFINITY);
        append(c,v,(V){0},0,INFINITY);
        double vn = rate(c->rows,a,b,false);
        if (vn < -c->threshold) c->rows[0].target = -vn*c->restitution;
    } else {
        V gap = add(add(b->position,c->arm_b),scale(add(a->position,c->arm_a),-1));
        joint(c,gap,u,v,dt);
    }
    for (size_t i=0; i<c->count; ++i) {
        zi_row *r = &c->rows[i];
        r->diagonal = weight(a,r->linear,r->angular_a)+weight(b,r->linear,r->angular_b);
    }
    if (c->kind == ZI_CONTACT) {
        zi_row *urow = c->rows+1, *vrow = c->rows+2;
        double uv = coupling(a,urow->angular_a,vrow->angular_a)
                  + coupling(b,urow->angular_b,vrow->angular_b);
        double p = urow->diagonal, q = vrow->diagonal;
        c->tangent_weight = 0.5*(p+q+hypot(p-q,2*uv));
    }
}

static void disk(double *x, double *y, double radius)
{
    double length = hypot(*x,*y);
    if (length > radius) {
        *x *= radius/length;
        *y *= radius/length;
    }
}

static void start(C *c, B *a, B *b, bool warm)
{
    for (size_t i=0; i<c->count; ++i) {
        double limit = c->rows[i].limit;
        double lo = c->kind == ZI_CONTACT && !i ? 0 : -limit;
        c->lambda[i] = warm && c->rows[i].diagonal ? clamp(c->lambda[i],lo,limit) : 0;
    }
    if (c->kind == ZI_CONTACT)
        disk(&c->lambda[1],&c->lambda[2],c->friction*c->lambda[0]);
    for (size_t i=0; i<c->count; ++i)
        apply(a,b,&c->rows[i],c->lambda[i],false);
}

static void scalar(B *a, B *b, zi_row *r, double *x, double lo, double soft,
                   bool split, double target)
{
    if (!r->diagonal) return;
    double change = (target-rate(r,a,b,split)-soft*(*x))/(r->diagonal+soft);
    double next = clamp(*x+change,lo,r->limit);
    apply(a,b,r,next-*x,split);
    *x = next;
}

static void sweep(C *c, B *a, B *b, double dt)
{
    zi_row *r = c->rows;
    double *x = c->lambda;
    if (c->kind != ZI_CONTACT) {
        for (size_t i=0; i<c->count; ++i)
            scalar(a,b,r+i,x+i,-r[i].limit,c->cfm,false,r[i].target);
        return;
    }
    scalar(a,b,r,x,0,0,false,r->target);
    scalar(a,b,r,&c->correction,0,0,true,c->erp*c->depth/dt);
    /* A common step preserves the slip direction at the disk boundary. */
    double weight_t = c->tangent_weight;
    if (!weight_t) return;
    double p = x[1]-rate(r+1,a,b,false)/weight_t;
    double q = x[2]-rate(r+2,a,b,false)/weight_t;
    disk(&p,&q,c->friction*x[0]);
    apply(a,b,r+1,p-x[1],false);
    apply(a,b,r+2,q-x[2],false);
    x[1] = p;
    x[2] = q;
}

static bool measure(zi_system *s, C *c)
{
    B a = s->bodies[c->a], b = s->bodies[c->b];
    C next = *c;
    sweep(&next,&a,&b,s->dt);
    double d = fabs(next.correction-c->correction);
    if (!positive(c->correction) || !isfinite(d)) return false;
    for (size_t i=0; i<c->count; ++i) {
        double e = fabs(next.lambda[i]-c->lambda[i]);
        if (!positive(fabs(c->lambda[i])) || !isfinite(e)) return false;
        if (e > d) d = e;
    }
    if (d > s->residual) s->residual = d;
    return true;
}

static bool outputs(const zi_system *s)
{
    for (size_t i=0; i<s->body_count; ++i) {
        const B *b = s->bodies+i;
        if (!body_ok(b)) return false;
        if (b->inv_mass && (!bounded(b->push) || !bounded(b->turn))) return false;
    }
    return true;
}

static bool inputs(zi_system *s)
{
    if (!storage(s) || !s->iterations || s->iterations > 1000000
        || !positive(s->dt) || s->dt < 1e-12) return false;
    B *b = s->bodies;
    C *c = s->constraints;
    for (size_t i=0; i<s->body_count; ++i)
        if (!body_ok(b+i)) return false;
    for (size_t i=0; i<s->count; ++i)
        if (!valid(c+i,s->body_count)) return false;
    return true;
}

bool zi_solve(zi_system *s)
{
    if (!inputs(s)) return false;
    B *b = s->bodies;
    C *c = s->constraints;
    for (size_t i=0; i<s->body_count; ++i)
        if (b[i].inv_mass) b[i].push = b[i].turn = (V){0};
    for (size_t i=0; i<s->count; ++i)
        prepare(c+i,b+c[i].a,b+c[i].b,s->dt);
    for (size_t i=0; i<s->count; ++i)
        start(c+i,b+c[i].a,b+c[i].b,s->warm);
    for (unsigned k=0; k<s->iterations; ++k)
        for (size_t i=0; i<s->count; ++i)
            sweep(c+i,b+c[i].a,b+c[i].b,s->dt);
    s->residual = 0;
    for (size_t i=0; i<s->count; ++i)
        if (!measure(s,c+i)) return false;
    return outputs(s);
}
