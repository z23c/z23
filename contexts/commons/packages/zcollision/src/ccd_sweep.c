/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static Vec local(Vec p, const Box *b)
{
    return v3(vdot(p,b->axes[0]), vdot(p,b->axes[1]), vdot(p,b->axes[2]));
}

static Vec world(Vec p, const Box *b)
{
    Vec r = vscale(b->axes[0],p.x);
    return offset(offset(r,b->axes[1],p.y),b->axes[2],p.z);
}

bool zcol_sweep_sphere_obb(struct zcol_sphere s, Vec delta, const Box *b, struct zcol_sweep *out)
{
    sweep_zero(out);
    if (!out || !b || !obb_halves(b) || !obb_frame(b)) return false;
    s.center = local(vsub(s.center,b->center),b);
    struct zcol_aabb bounds = {vneg(b->half_extents),b->half_extents};
    if (!zcol_sweep_sphere_aabb(s,local(delta,b),bounds,out)) return false;
    out->point = vadd(b->center,world(out->point,b));
    out->normal = world(out->normal,b);
    if (vfinite(out->point) && vunit(out->normal,&out->normal)) return true;
    sweep_zero(out);
    return false;
}

/* Double precision keeps the separating plane useful near a thin feature. */
typedef struct { double x,y,z; } D;
typedef struct { D w,b; } Support;
typedef struct { Support p[4]; int count; D nearest,witness; } Simplex;
typedef struct {
    struct zcol_hull h;
    D pivot,delta,spin;
    double radius,extent;
} Path;

static D wide(Vec v) { return (D){v.x,v.y,v.z}; }
static D add(D a,D b) { return (D){a.x+b.x,a.y+b.y,a.z+b.z}; }
static D sub(D a,D b) { return (D){a.x-b.x,a.y-b.y,a.z-b.z}; }
static D mul(D a,double k) { return (D){a.x*k,a.y*k,a.z*k}; }
static double dot(D a,D b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static double length(D a) { return sqrt(dot(a,a)); }
static D cross(D a,D b) { return (D){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x}; }

static D turn(D p,D spin,double t)
{
    double speed = length(spin);
    if (!speed) return p;
    D n = mul(spin,1/speed), u = cross(n,p);
    return add(p,add(mul(u,sin(speed*t)),mul(cross(n,u),1-cos(speed*t))));
}

static D extreme(const Path *p,D n,double t)
{
    D dir = turn(n,p->spin,-t);
    D best = wide(p->h.verts[0]);
    for (uint32_t i=1;i<p->h.count;i++) {
        D v = wide(p->h.verts[i]);
        if (dot(v,dir)>dot(best,dir)) best=v;
    }
    return add(add(p->pivot,mul(p->delta,t)),turn(sub(best,p->pivot),p->spin,t));
}

static Support support(const Path *a,const Path *b,D dir,double t)
{
    D q = extreme(b,mul(dir,-1),t);
    return (Support){sub(extreme(a,dir,t),q),q};
}

/* Project the origin onto each affine subset. Only nonnegative barycentric
 * weights belong to that feature. Lower-dimensional subsets handle degeneracy. */
static bool weights(const Support p[4],int count,double w[4])
{
    w[0]=1;
    if (count==1) return true;
    D r=mul(p[0].w,-1), u=sub(p[1].w,p[0].w);
    if (count==2) {
        if (!dot(u,u)) return false;
        w[1]=dot(r,u)/dot(u,u);
    } else {
        D v=sub(p[2].w,p[0].w), normal=cross(u,v);
        D z=count==3 ? normal : sub(p[3].w,p[0].w);
        double det=dot(normal,z);
        if (!det) return false;
        w[1]=dot(r,cross(v,z))/det;
        w[2]=dot(r,cross(z,u))/det;
        if (count==4) w[3]=dot(r,normal)/det;
    }
    for (int i=1;i<count;i++) {
        if (!(w[i]>=0)) return false;
        w[0]-=w[i];
    }
    return w[0]>=0;
}

static void reduce(Simplex *s)
{
    Simplex best={0};
    double min2=DBL_MAX;
    for (int mask=1;mask<(1<<s->count);mask++) {
        Simplex c={0};
        double w[4]={0};
        for (int i=0;i<s->count;i++)
            if (mask & (1<<i)) c.p[c.count++]=s->p[i];
        if (!weights(c.p,c.count,w)) continue;
        for (int i=0;i<c.count;i++) {
            c.nearest=add(c.nearest,mul(c.p[i].w,w[i]));
            c.witness=add(c.witness,mul(c.p[i].b,w[i]));
        }
        double d2=dot(c.nearest,c.nearest);
        if (d2<min2) { best=c; min2=d2; }
    }
    *s=best;
}

static double separation(const Path *a,const Path *b,double t,double eps,D *normal,D *point)
{
    Simplex s={0};
    s.p[s.count++]=support(a,b,mul(*normal,-1),t);
    for (int i=0;i<96;i++) {
        reduce(&s);
        *point=s.witness;
        double d=length(s.nearest);
        if (s.count==4 || d<eps*0.001) return 0;
        *normal=mul(s.nearest,1/d);
        Support q=support(a,b,mul(*normal,-1),t);
        double gap=dot(q.w,*normal);
        if (d-gap<eps*0.01) return gap;
        s.p[s.count++]=q;
    }
    return dot(support(a,b,mul(*normal,-1),t).w,*normal);
}

/* Bound motion toward the opposing shape along a fixed separating axis.
 * The quadratic bound includes centripetal acceleration and each vertex's
 * initial slack behind its support plane. */
static double safe_time(const Path *p,D n,double t,double allowance)
{
    double speed=length(p->spin);
    if (!speed) return INFINITY;
    double plane=dot(extreme(p,n,t),n);
    double step=INFINITY;
    for (uint32_t i=0;i<p->h.count;i++) {
        D r=turn(sub(wide(p->h.verts[i]),p->pivot),p->spin,t);
        double slack=plane-dot(add(add(p->pivot,mul(p->delta,t)),r),n);
        double gap=allowance+fmax(0,slack);
        D v=cross(p->spin,r);
        double rate=dot(v,n), accel=speed*length(v);
        double den=rate+sqrt(rate*rate+2*accel*gap);
        if (den>0) step=fmin(step,2*gap/den);
    }
    return step;
}

static bool advance(Path a,Path b,double radius,struct zcol_sweep *out)
{
    D n=sub(a.pivot,b.pivot),point={0},rel=sub(b.delta,a.delta);
    if (!length(n)) n=(D){1,0,0};
    n=mul(n,1/length(n));
    double eps=1e-9*fmax(radius,fmax(a.extent,b.extent));
    double t=0;
    for (int i=0;i<512;i++) {
        D previous=n;
        double d=separation(&a,&b,t,eps,&n,&point);
        double gap=d-radius;
        if (gap<=eps) {
            if (t>0 && d<=eps*0.001) n=previous;
            Vec q;
            if (!narrow_f(point.x,&q.x) || !narrow_f(point.y,&q.y) || !narrow_f(point.z,&q.z)) return false;
            *out=(struct zcol_sweep){true,(float)t,v3(n.x,n.y,n.z),q};
            return true;
        }
        double linear=dot(rel,n);
        double bound=linear+a.radius*length(a.spin)+b.radius*length(b.spin);
        if (bound<=0) return false;
        double step=gap/bound;
        double tighter=linear>0 ? gap/(3*linear) : INFINITY;
        tighter=fmin(tighter,safe_time(&a,mul(n,-1),t,gap/3));
        tighter=fmin(tighter,safe_time(&b,n,t,gap/3));
        step=fmax(step,tighter);
        if (t+step>1+1e-12) return false;
        t=fmin(1,t+step);
    }
    return false;
}

static bool path(const struct zcol_motion *m,float dt,Path *p)
{
    if (!m || !hull_ok(&m->hull) || !vfinite(m->pivot) ||
        !vfinite(m->linear_velocity) || !vfinite(m->angular_velocity)) return false;
    p->h=m->hull;
    p->pivot=wide(m->pivot);
    p->delta=mul(wide(m->linear_velocity),dt);
    p->spin=mul(wide(m->angular_velocity),dt);
    p->radius=p->extent=0;
    for (uint32_t i=0;i<p->h.count;i++) {
        p->radius=fmax(p->radius,length(sub(wide(p->h.verts[i]),p->pivot)));
        p->extent=fmax(p->extent,length(sub(wide(p->h.verts[i]),wide(p->h.verts[0]))));
    }
    return true;
}

bool zcol_ccd_convex_toi(const struct zcol_motion *a,const struct zcol_motion *b,
                         float dt,struct zcol_sweep *out)
{
    Path x,y;
    sweep_zero(out);
    if (!out || !radius_ok(dt) || !path(a,dt,&x) || !path(b,dt,&y)) return false;
    return advance(x,y,0,out);
}

bool zcol_sweep_capsule_obb(struct zcol_capsule c,Vec delta,const Box *b,struct zcol_sweep *out)
{
    sweep_zero(out);
    if (!b || !out || !obb_halves(b) || !obb_frame(b) || !vfinite(delta)) return false;
    if (!vfinite(c.a) || !vfinite(c.b) || !radius_ok(c.radius)) return false;
    Vec segment[]={c.a,c.b}, corners[8];
    for (int i=0;i<8;i++) {
        corners[i]=b->center;
        for (int j=0;j<3;j++) {
            float h=vcomp(b->half_extents,j);
            corners[i]=offset(corners[i],b->axes[j],i&(1<<j) ? h : -h);
        }
        if (!vfinite(corners[i])) return false;
    }
    Path x={.h={segment,2},.pivot=wide(c.a),.delta=wide(delta)};
    Path y={.h={corners,8},.pivot=wide(b->center),.extent=length(wide(b->half_extents))};
    return advance(x,y,c.radius,out);
}
