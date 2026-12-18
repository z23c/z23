/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static const double pi = 3.14159265358979323846;

zc_angle zc_dihedral(vec a, vec b, vec c, vec d)
{
    if (!bounded(a) || !bounded(b) || !bounded(c) || !bounded(d))
        return (zc_angle){0};
    vec edge = sub(b,a), u = sub(c,a), v = sub(d,a);
    double l = length(edge);
    if (l < 1e-12) return (zc_angle){0};
    vec axis = mul(edge,1/l);
    vec r = cross(axis,u), t = cross(axis,v);
    double rr = dot(r,r), tt = dot(t,t);
    if (rr <= 1e-24*fmax(1,dot(u,u)) || tt <= 1e-24*fmax(1,dot(v,v)))
        return (zc_angle){0};

    /* Each opposite vertex rotates about the edge. Motion of an endpoint
       shifts the axis at each projected foot by its interpolation weight. */
    double x = dot(axis,u)/l, y = dot(axis,v)/l;
    vec gc = mul(r,-1/rr), gd = mul(t,1/tt);
    vec ga = add(mul(gc,x-1),mul(gd,y-1));
    vec gb = add(mul(gc,-x),mul(gd,-y));
    double angle = atan2(-dot(axis,cross(r,t)),-dot(r,t));
    return (zc_angle){true,angle,{ga,gb,gc,gd}};
}

static bool scalar(double x)
{
    return x>=0 && x<=1e12;
}

static bool topology(const zc_cloth *s)
{
    size_t n = s->points;
    for (size_t i=0; i<s->links; ++i) {
        zc_link e = s->link[i];
        if (e.a>=n || e.b>=n || e.a==e.b || e.kind>=ZC_KINDS || !scalar(e.rest))
            return false;
    }
    for (size_t i=0; i<s->faces; ++i) {
        zc_face f = s->face[i];
        if (f.a>=n || f.b>=n || f.c>=n) return false;
        if (f.a==f.b || f.a==f.c || f.b==f.c) return false;
    }
    return true;
}

static bool geometry(const zc_cloth *s)
{
    for (size_t i=0; i<s->points; ++i) {
        zc_point p = s->point[i];
        if (!bounded(p.p) || !bounded(p.v) || !scalar(p.inv_mass)) return false;
        if (p.inv_mass>0 && p.inv_mass<1e-12) return false;
    }
    for (size_t i=0; i<s->folds; ++i) {
        const zc_fold *f = &s->fold[i];
        if (!(fabs(f->rest)<=pi) || !scalar(f->compliance)) return false;
        for (size_t j=0; j<4; ++j) {
            if (f->id[j]>=s->points) return false;
            for (size_t k=0; k<j; ++k)
                if (f->id[j]==f->id[k]) return false;
        }
    }
    return true;
}

static bool material(const zc_cloth *s)
{
    if (!bounded(s->gravity) || !bounded(s->wind)) return false;
    if (!scalar(s->drag) || !scalar(s->lift) || !scalar(s->damping)) return false;
    if (!scalar(s->friction) || !scalar(s->thickness)) return false;
    if (s->thickness>0 && s->thickness<1e-12) return false;
    for (size_t i=0; i<ZC_KINDS; ++i)
        if (!scalar(s->compliance[i])) return false;
    return true;
}

static void aero(const zc_cloth *s, zc_face f, vec *force)
{
    const zc_point *a=&s->point[f.a], *b=&s->point[f.b], *c=&s->point[f.c];
    vec area = mul(cross(sub(b->p,a->p),sub(c->p,a->p)),0.5);
    vec mean = mul(add(add(a->v,b->v),c->v),1.0/3);
    vec air = sub(s->wind,mean);
    double speed = length(air), size = length(area);
    if (speed<1e-12 || size<1e-24) return;
    vec flow = mul(air,1/speed), n = mul(area,1/size);
    double cosine = dot(flow,n);
    vec lift = mul(sub(n,mul(flow,cosine)),s->lift*cosine);
    vec drag = mul(flow,s->drag*fabs(cosine));
    vec share = mul(add(drag,lift),size*speed*speed/6);
    force[f.a] = add(force[f.a],share);
    force[f.b] = add(force[f.b],share);
    force[f.c] = add(force[f.c],share);
}

static bool predict(zc_cloth *s, vec *old, double h)
{
    vec force[ZC_POINTS] = {0};
    for (size_t i=0; i<s->points; ++i)
        if (!s->point[i].inv_mass) s->point[i].v = (vec){0};
    for (size_t i=0; i<s->faces; ++i) aero(s,s->face[i],force);
    for (size_t i=0; i<s->points; ++i) {
        zc_point *p = &s->point[i];
        old[i] = p->p;
        if (!p->inv_mass) continue;
        vec acc = add(s->gravity,mul(force[i],p->inv_mass));
        vec velocity = mul(p->v,1/(1+h*s->damping));
        p->p = add(p->p,mul(add(velocity,mul(acc,h)),h));
        if (!bounded(p->p)) return false;
    }
    return true;
}

static double increment(double error, double weight, double alpha, double *lambda)
{
    if (weight==0) return 0;
    double delta = -(error + alpha * *lambda)/(weight+alpha);
    *lambda += delta;
    return delta;
}

static bool stretch(zc_cloth *s, zc_link *e, double h2)
{
    zc_point *a=&s->point[e->a], *b=&s->point[e->b];
    vec r = sub(a->p,b->p);
    double d = length(r);
    vec n = d>0 ? mul(r,1/d) : (vec){1,0,0};
    double alpha = s->compliance[e->kind]/h2;
    double delta = increment(d-e->rest,a->inv_mass+b->inv_mass,alpha,&e->lambda);
    a->p = add(a->p,mul(n,a->inv_mass*delta));
    b->p = sub(b->p,mul(n,b->inv_mass*delta));
    return bounded(a->p) && bounded(b->p);
}

static bool bend(zc_cloth *s, zc_fold *f, double h2)
{
    zc_point *p[4];
    for (size_t i=0; i<4; ++i) p[i]=&s->point[f->id[i]];
    zc_angle a = zc_dihedral(p[0]->p,p[1]->p,p[2]->p,p[3]->p);
    if (!a.valid) return true;
    double w = 0;
    for (size_t i=0; i<4; ++i)
        w += p[i]->inv_mass*dot(a.gradient[i],a.gradient[i]);
    double error = remainder(a.angle-f->rest,2*pi);
    double delta = increment(error,w,f->compliance/h2,&f->lambda);
    for (size_t i=0; i<4; ++i) {
        p[i]->p = add(p[i]->p,mul(a.gradient[i],delta*p[i]->inv_mass));
        if (!bounded(p[i]->p)) return false;
    }
    return true;
}

static bool advance(zc_cloth *s, double h, unsigned iterations)
{
    vec old[ZC_POINTS];
    if (!predict(s,old,h)) return false;
    for (size_t i=0; i<s->links; ++i) s->link[i].lambda=0;
    for (size_t i=0; i<s->folds; ++i) s->fold[i].lambda=0;
    for (unsigned k=0; k<iterations; ++k) {
        for (size_t i=0; i<s->links; ++i)
            if (!stretch(s,&s->link[i],h*h)) return false;
        for (size_t i=0; i<s->folds; ++i)
            if (!bend(s,&s->fold[i],h*h)) return false;
        if (s->thickness && !zc_contacts(s,old)) return false;
    }
    for (size_t i=0; i<s->points; ++i) {
        zc_point *p=&s->point[i];
        p->v = mul(sub(p->p,old[i]),1/h);
        if (!bounded(p->v) || !bounded(p->p)) return false;
    }
    return true;
}

static bool capacity(const zc_cloth *s)
{
    return s->points<=ZC_POINTS && s->links<=ZC_LINKS &&
           s->faces<=ZC_FACES && s->folds<=ZC_FOLDS;
}

bool zc_step(zc_cloth *s, double dt, unsigned steps, unsigned iterations)
{
    if (!s || !steps || steps>1024 || !iterations || iterations>1024) return false;
    if (!capacity(s)) return false;
    double h = dt/steps;
    if (!(h>=1e-9 && h<=1e3)) return false;
    if (!material(s) || !geometry(s) || !topology(s)) return false;
    zc_cloth work = *s;
    for (unsigned i=0; i<steps; ++i)
        if (!advance(&work,h,iterations)) return false;
    *s = work;
    return true;
}
