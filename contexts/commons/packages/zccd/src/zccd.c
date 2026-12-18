/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zccd/zccd.h"
#include <math.h>
#include <stdint.h>

typedef zccd_vec V;
typedef zccd_body Body;
typedef zccd_contact Contact;
static const double tolerance = 1e-10;

static V add(V a, V b) { return (V){a.x+b.x, a.y+b.y, a.z+b.z}; }
static V mul(V a, double s) { return (V){a.x*s, a.y*s, a.z*s}; }
static V sub(V a, V b) { return add(a, mul(b,-1)); }
static double dot(V a, V b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static double length(V a) { return sqrt(dot(a,a)); }
static V cross(V a, V b)
{
    return (V){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static bool bounded(V p)
{
    return fabs(p.x)<=1e8 && fabs(p.y)<=1e8 && fabs(p.z)<=1e8;
}

static bool valid_hull(const Body *b)
{
    if (!b->count || b->count>ZCCD_VERTICES) return false;
    for (size_t i=0; i<b->count; ++i)
        if (!bounded(b->vertices[i])) return false;
    return true;
}

static bool dimensions(const Body *b)
{
    return bounded(b->half) && b->radius>=0 && b->radius<=1e8;
}

static bool valid(const Body *b)
{
    if (!b || !bounded(b->center) || !bounded(b->velocity) || !bounded(b->omega))
        return false;
    if (!dimensions(b)) return false;
    switch (b->kind) {
    case ZCCD_PLANE: return length(b->half)>1e-12 && length(b->omega)==0;
    case ZCCD_BOX: return b->half.x>0 && b->half.y>0 && b->half.z>0;
    case ZCCD_SPHERE:
    case ZCCD_CAPSULE: return b->radius>0;
    case ZCCD_HULL: return valid_hull(b);
    default: return false;
    }
}

static bool overlaps(const Body *a, const void *out, size_t size)
{
    uintptr_t x=(uintptr_t)a, y=(uintptr_t)out;
    return x<=y ? y-x<sizeof *a : x-y<size;
}

static bool inputs(const Body *a, const Body *b, double t, void *out, size_t size)
{
    return out && a!=b && t>=0 && t<=1e4 && valid(a) && valid(b)
        && !(a->kind==ZCCD_PLANE && b->kind==ZCCD_PLANE)
        && !overlaps(a,out,size) && !overlaps(b,out,size);
}

static double margin(const Body *a)
{
    return a->kind==ZCCD_SPHERE || a->kind==ZCCD_CAPSULE ? a->radius : 0;
}

static double spin(const Body *a)
{
    if (a->kind==ZCCD_SPHERE) return 0;
    double r=length(a->half)+margin(a);
    if (a->kind==ZCCD_HULL) {
        r=0;
        for (size_t i=0; i<a->count; ++i) r=fmax(r,length(a->vertices[i]));
    }
    return r*length(a->omega);
}

static V rotate(V p, V w, double t)
{
    double speed=length(w);
    if (speed==0 || t==0) return p;
    V axis=mul(w,1/speed);
    double c=cos(speed*t), s=sin(speed*t);
    return add(add(mul(p,c),mul(cross(axis,p),s)),mul(axis,dot(axis,p)*(1-c)));
}

static V support(const Body *a, V direction, double t)
{
    V d=rotate(direction,a->omega,-t), h=a->half, p={0};
    if (a->kind==ZCCD_BOX)
        p=(V){copysign(h.x,d.x),copysign(h.y,d.y),copysign(h.z,d.z)};
    if (a->kind==ZCCD_CAPSULE) p=mul(h,copysign(1,dot(h,d)));
    if (a->kind==ZCCD_HULL) {
        p=a->vertices[0];
        for (size_t i=1; i<a->count; ++i)
            if (dot(a->vertices[i],d)>dot(p,d)) p=a->vertices[i];
    }
    return rotate(p,a->omega,t);
}

typedef struct { V p[4]; int n; } Simplex;
typedef struct { V v; double squared; unsigned mask; } Closest;

static void consider(Closest *best, V v, unsigned mask)
{
    double d=dot(v,v);
    if (d<best->squared) *best=(Closest){v,d,mask};
}

static void triangle(Closest *best, V a, V u, V v, unsigned mask)
{
    V n=cross(u,v);
    double nn=dot(n,n);
    double x=dot(cross(v,a),n), y=dot(cross(a,u),n);
    if (nn>0 && x>=0 && y>=0 && x+y<=nn)
        consider(best,mul(n,dot(a,n)/nn),mask);
}

static bool inside(const V *p)
{
    V u=sub(p[1],p[0]), v=sub(p[2],p[0]), w=sub(p[3],p[0]);
    double det=dot(u,cross(v,w));
    if (det==0) return false;
    double x=-dot(p[0],cross(v,w))/det, y=-dot(p[0],cross(w,u))/det;
    double z=-dot(p[0],cross(u,v))/det;
    return x>=0 && y>=0 && z>=0 && x+y+z<=1;
}

/* Project onto each feature and retain the closest active face. */
static V reduce(Simplex *s)
{
    V *p=s->p;
    if (s->n==4 && inside(p)) return (V){0};
    Closest best={p[0],dot(p[0],p[0]),1};
    for (int i=0; i<s->n; ++i) {
        consider(&best,p[i],1u<<i);
        for (int j=0; j<i; ++j) {
            unsigned mask=(1u<<i)|(1u<<j);
            V u=sub(p[j],p[i]);
            double t=-dot(p[i],u);
            if (t>0 && t<dot(u,u))
                consider(&best,add(p[i],mul(u,t/dot(u,u))),mask);
            for (int k=0; k<j; ++k)
                triangle(&best,p[i],u,sub(p[k],p[i]),mask|(1u<<k));
        }
    }
    int count=0;
    for (int i=0; i<s->n; ++i)
        if (best.mask & (1u<<i)) p[count++]=p[i];
    s->n=count;
    return best.v;
}

static double plane(const Body *a, const Body *b, V delta, Contact *c)
{
    bool first=a->kind==ZCCD_PLANE;
    V h=first ? a->half : b->half;
    c->normal=mul(h,(first ? 1 : -1)/length(h));
    const Body *shape=first ? b : a;
    V d=mul(c->normal,first ? -1 : 1);
    return dot(delta,c->normal)-dot(support(shape,d,c->time),d)-margin(shape);
}

/* The support plane gives a lower bound even before the simplex converges. */
static bool query(const Body *a, const Body *b, double time, Contact *c)
{
    V delta=add(sub(b->center,a->center),mul(sub(b->velocity,a->velocity),time));
    *c=(Contact){time,0,{1,0,0}};
    if (a->kind==ZCCD_PLANE || b->kind==ZCCD_PLANE) {
        c->distance=fmax(0,plane(a,b,delta,c));
        return true;
    }
    double r=margin(a)+margin(b);
    Simplex s={0};
    V v=length(delta)>0 ? delta : c->normal;
    for (int i=0; i<64; ++i) {
        double upper=length(v);
        if (i && upper<=r+1e-12) {
            if (upper>1e-12) c->normal=mul(v,1/upper);
            return true;
        }
        V n=mul(v,1/upper);
        V p=add(delta,sub(support(b,mul(n,-1),time),support(a,n,time)));
        double lower=dot(n,p);
        c->normal=n;
        if (i && upper-lower<=1e-12+1e-14*upper) {
            c->distance=fmax(0,lower-r);
            return true;
        }
        s.p[s.n++]=p;
        v=reduce(&s);
    }
    return false;
}

zccd_status zccd_distance(const Body *a, const Body *b, double t, Contact *out)
{
    if (!inputs(a,b,t,out,sizeof *out)) return ZCCD_INVALID;
    Contact c;
    if (!query(a,b,t,&c)) return ZCCD_LIMIT;
    *out=c;
    return c.distance<=tolerance ? ZCCD_HIT : ZCCD_MISS;
}

static bool refine(const Body *a, const Body *b, Contact lo, Contact *hi)
{
    for (int i=0; i<64 && hi->time-lo.time>1e-10; ++i) {
        double f=(lo.distance-tolerance)/(lo.distance-hi->distance);
        if (i%2 || f<0.1 || f>0.9) f=0.5;
        Contact mid;
        if (!query(a,b,lo.time+f*(hi->time-lo.time),&mid)) return false;
        if (mid.distance<=tolerance) *hi=mid;
        else lo=mid;
    }
    hi->normal=lo.normal;
    return true;
}

/* Near tangency the gap varies quadratically. Recover the entry time
   from the half chord instead of using a spatial stopping threshold. */
static bool grazing(const Body *a, const Body *b, V relative, Contact *c)
{
    double speed=length(relative);
    if (a->kind!=ZCCD_SPHERE || b->kind!=ZCCD_SPHERE || speed==0) return false;
    V axis=mul(relative,1/speed), delta=sub(b->center,a->center);
    double along=dot(delta,axis), radius=a->radius+b->radius;
    if (along<=0) return false;
    V offset=sub(delta,mul(axis,along));
    double gap=radius-length(offset);
    if (gap<0 || gap>radius*0.001) return false;
    double chord=sqrt(gap*(2*radius-gap));
    c->time=(along-chord)/speed;
    c->distance=0;
    c->normal=mul(add(offset,mul(axis,chord)),1/radius);
    return true;
}

zccd_status zccd_sweep(const Body *a, const Body *b, double duration, Contact *out)
{
    if (!inputs(a,b,duration,out,sizeof *out)) return ZCCD_INVALID;
    double angular=spin(a)+spin(b);
    V relative=sub(a->velocity,b->velocity);
    Contact c;
    if (!query(a,b,0,&c)) return ZCCD_LIMIT;
    if (c.distance>tolerance && grazing(a,b,relative,&c)) {
        if (c.time>duration) return ZCCD_MISS;
        *out=c;
        return ZCCD_HIT;
    }
    for (int i=0; i<512; ++i) {
        if (c.distance<=tolerance) { *out=c; return ZCCD_HIT; }
        double speed=dot(relative,c.normal)+angular;
        if (speed<=0 || c.time>=duration || speed*(duration-c.time)+tolerance<c.distance) return ZCCD_MISS;
        Contact prev=c;
        double next=fmin(duration,c.time+c.distance/speed);
        if (next<=c.time || !query(a,b,next,&c)) return ZCCD_LIMIT;
        if (c.distance<=tolerance && !refine(a,b,prev,&c)) return ZCCD_LIMIT;
    }
    return ZCCD_LIMIT;
}

zccd_status zccd_speculate(const Body *a, const Body *b, double duration,
                           double skin, Contact *out)
{
    if (!inputs(a,b,duration,out,sizeof *out) || !(skin>=0 && skin<=1e8))
        return ZCCD_INVALID;
    Contact c;
    if (!query(a,b,0,&c)) return ZCCD_LIMIT;
    double closing=dot(sub(a->velocity,b->velocity),c.normal)+spin(a)+spin(b);
    if (c.distance>skin+tolerance+duration*fmax(0,closing)) return ZCCD_MISS;
    *out=c;
    return ZCCD_HIT;
}

static V advance(const Body *a, V velocity, double t, double duration)
{
    return add(add(a->center,mul(a->velocity,t)),mul(velocity,duration-t));
}

zccd_status zccd_step(const Body *a, const Body *b, double duration,
                      double ia, double ib, double e, zccd_frame *out)
{
    if (!inputs(a,b,duration,out,sizeof *out) || !(e>=0 && e<=1)
        || !(ia>=0 && ib>=0 && ia+ib>0 && ia<=1e8 && ib<=1e8)) return ZCCD_INVALID;
    Contact c;
    zccd_status status=zccd_sweep(a,b,duration,&c);
    if (status<0) return status;
    if (status==ZCCD_MISS && !query(a,b,duration,&c)) return ZCCD_LIMIT;
    V va=a->velocity, vb=b->velocity;
    if (status==ZCCD_HIT) {
        double closing=fmax(0,dot(sub(va,vb),c.normal));
        V impulse=mul(c.normal,(1+e)*closing);
        va=sub(va,mul(impulse,ia/(ia+ib)));
        vb=add(vb,mul(impulse,ib/(ia+ib)));
    }
    *out=(zccd_frame){c,{advance(a,va,c.time,duration),advance(b,vb,c.time,duration)},
                      {va,vb},c.time};
    return status;
}
