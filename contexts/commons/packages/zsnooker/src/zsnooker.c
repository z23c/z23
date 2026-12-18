/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

zs_vec zs_add(zs_vec a, zs_vec b) { return (zs_vec){a.x+b.x,a.y+b.y,a.z+b.z}; }
zs_vec zs_mul(zs_vec a, double k) { return (zs_vec){a.x*k,a.y*k,a.z*k}; }
zs_vec zs_sub(zs_vec a, zs_vec b) { return zs_add(a,zs_mul(b,-1)); }
double zs_dot(zs_vec a, zs_vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
double zs_norm(zs_vec a) { return sqrt(zs_dot(a,a)); }

static zs_vec cross(zs_vec a, zs_vec b)
{
    return (zs_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static bool bounded(zs_vec v, double limit)
{
    return fabs(v.x)<=limit && fabs(v.y)<=limit && fabs(v.z)<=limit;
}

bool zs_sane(zs_ball b)
{
    return bounded(b.p,1e6) && bounded(b.v,1000) && bounded(b.w,1e6);
}

static bool material(double e, double mu)
{
    return e>=0 && e<=1 && mu>=0 && mu<=2;
}

static bool valid_cue(zs_cue c)
{
    return c.speed>0 && c.speed<=100 && fabs(c.heading)<=100 &&
        c.elevation>=0 && c.elevation<1.5707963267948966 &&
        fabs(c.side)<=1 && fabs(c.high)<=1 &&
        c.side*c.side+c.high*c.high<=0.64 &&
        c.cue_mass>=0.01 && c.cue_mass<=10 &&
        c.tip_mass>=0 && c.tip_mass<=c.cue_mass && material(c.restitution,0);
}

bool zs_strike(zs_ball *ball, zs_table t, zs_cue c)
{
    if (!ball || !zs_geometry(t) || !valid_cue(c) || !zs_sane(*ball)) return false;
    if (zs_norm(ball->v)>0 || zs_norm(ball->w)>0 || ball->p.z!=t.radius) return false;
    zs_vec forward={cos(c.heading),sin(c.heading),0};
    zs_vec left={-forward.y,forward.x,0}, up={0,0,1};
    double s=sin(c.elevation), h=cos(c.elevation);
    zs_vec axis=zs_sub(zs_mul(forward,h),zs_mul(up,s));
    zs_vec offset=zs_add(zs_mul(left,c.side),zs_mul(zs_add(zs_mul(forward,s),zs_mul(up,h)),c.high));
    double d2=zs_dot(offset,offset), depth=sqrt(1-d2);
    zs_vec arm=zs_sub(offset,zs_mul(axis,depth));
    /* Eliminate transverse tip recoil from the contact mass matrix. */
    double q=2.5*depth*c.tip_mass/(t.mass+c.tip_mass*(1+2.5*depth*depth));
    double speed=(1+c.restitution)*c.speed/(1+t.mass/c.cue_mass+2.5*d2*(1-depth*q));
    zs_ball out=*ball;
    zs_vec j_cue=zs_mul(zs_sub(axis,zs_mul(offset,q)),t.mass*speed);
    /* The bed cancels only downward momentum. Its normal impulse at
       (0,0,-radius) passes through the centre, so it adds no torque. */
    zs_vec j_bed={0,0,fmax(0,-j_cue.z)};
    out.v=zs_mul(zs_add(j_cue,j_bed),1/t.mass);
    /* arm is in radii and I = 2*m*radius^2/5. */
    out.w=zs_mul(cross(arm,j_cue),2.5/(t.mass*t.radius));
    if (!zs_sane(out)) return false;
    *ball=out;
    return true;
}

static zs_vec slip(zs_ball b, double r)
{
    return (zs_vec){b.v.x-r*b.w.y,b.v.y+r*b.w.x,0};
}

static bool cloth_ok(zs_cloth c)
{
    return c.radius>=0.001 && c.radius<=1 && c.slide>=1e-6 && c.slide<=2 &&
        c.roll>=1e-6 && c.roll<=2 && c.decay>=0 && c.decay<=1e6;
}

double zs_skid(zs_ball b, zs_cloth c)
{
    if (!cloth_ok(c) || !zs_sane(b) || b.p.z!=c.radius || b.v.z!=0) return NAN;
    return zs_norm(slip(b,c.radius))/(3.5*c.slide*GRAVITY);
}

phase zs_segment(zs_ball b, zs_cloth c)
{
    double height=b.p.z-c.radius;
    if (height>0 || b.v.z>0) {
        double root=sqrt(b.v.z*b.v.z+2*GRAVITY*height);
        double dt=b.v.z<0 ? 2*height/(root-b.v.z) : (root+b.v.z)/GRAVITY;
        return (phase){{0,0,-GRAVITY},dt,true,false};
    }
    zs_vec u=slip(b,c.radius);
    bool skid=zs_norm(u)>1e-12;
    if (!skid) u=b.v;
    double speed=zs_norm(u), rate=GRAVITY*(skid ? c.slide : c.roll);
    if (speed==0) return (phase){.duration=INFINITY};
    return (phase){zs_mul(u,-rate/speed),speed/(skid ? 3.5*rate : rate),false,skid};
}

static void advance(zs_ball *b, zs_cloth c, phase p, double dt)
{
    b->p=zs_add(b->p,zs_mul(zs_add(b->v,zs_mul(p.acc,0.5*dt)),dt));
    b->v=zs_add(b->v,zs_mul(p.acc,dt));
    if (p.flight) {
        if (dt>=p.duration) {
            b->p.z=c.radius;
            b->v.z=0;
        }
        return;
    }
    if (!p.skid && dt>=p.duration) b->v=(zs_vec){0};
    if (p.skid && dt<p.duration) {
        b->w.x+=2.5*p.acc.y*dt/c.radius;
        b->w.y-=2.5*p.acc.x*dt/c.radius;
    } else {
        b->w.x=-b->v.y/c.radius;
        b->w.y=b->v.x/c.radius;
    }
    if (c.decay>0 && dt>=fabs(b->w.z)/c.decay) b->w.z=0;
    else b->w.z=copysign(fmax(0,fabs(b->w.z)-c.decay*dt),b->w.z);
}

bool zs_move(zs_ball *ball, zs_cloth c, double dt)
{
    if (!ball || !cloth_ok(c) || !zs_sane(*ball) || ball->p.z<c.radius ||
        !(dt>=0 && dt<=1e5)) return false;
    zs_ball b=*ball;
    if (b.p.z==c.radius && b.v.z<0) b.v.z=0;
    for (int i=0;i<4 && dt>0;i++) {
        phase p=zs_segment(b,c);
        double step=fmin(dt,p.duration);
        advance(&b,c,p,step);
        dt-=step;
        if (!zs_sane(b)) return false;
    }
    if (dt>0) return false;
    *ball=b;
    return true;
}

/* Normal points toward a. The tangential inverse mass per sphere is 7/(2m). */
static zs_vec impulse(zs_vec u, zs_vec n, double e, double mu)
{
    double vn=zs_dot(u,n);
    zs_vec tangent=zs_sub(u,zs_mul(n,vn));
    double j=-(1+e)*vn;
    double scale=zs_norm(tangent)>0 ? fmin(2.0/7,mu*j/zs_norm(tangent)) : 0;
    return zs_sub(zs_mul(n,j),zs_mul(tangent,scale));
}

static bool separate(const void *a, const void *b, size_t size)
{
    uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
    return (x>y ? x-y : y-x)>=size;
}

bool zs_hit(zs_ball *a, zs_ball *b, double r, double e, double mu)
{
    if (!a || !b || !separate(a,b,sizeof *a) || !material(e,mu) ||
        !(r>=0.001 && r<=1) || !zs_sane(*a) || !zs_sane(*b)) return false;
    zs_vec n=zs_sub(a->p,b->p), dv=zs_sub(a->v,b->v);
    if (fabs(zs_norm(n)-2*r)>1e-8 || zs_dot(n,dv)>=0) return false;
    n=zs_mul(n,1/zs_norm(n));
    zs_vec u=zs_sub(dv,zs_mul(cross(zs_add(a->w,b->w),n),r));
    zs_vec j=zs_mul(impulse(u,n,e,mu),0.5);
    zs_vec dw=zs_mul(cross(j,n),2.5/r);
    zs_ball x={a->p,zs_add(a->v,j),zs_add(a->w,dw)};
    zs_ball y={b->p,zs_sub(b->v,j),zs_add(b->w,dw)};
    if (!zs_sane(x) || !zs_sane(y)) return false;
    *a=x;
    *b=y;
    return true;
}

bool zs_rebound(zs_ball *a, zs_vec n, double r, double e, double mu)
{
    if (!a || zs_dot(a->v,n)>=0) return false;
    zs_vec j=impulse(zs_sub(a->v,zs_mul(cross(a->w,n),r)),n,e,mu);
    zs_ball out={a->p,zs_add(a->v,j),zs_add(a->w,zs_mul(cross(j,n),2.5/r))};
    if (out.p.z==r && out.v.z<0) out.v.z=0;
    if (!zs_sane(out)) return false;
    *a=out;
    return true;
}

bool zs_bank(zs_ball *a, zs_table t, zs_vec inward, double e, double mu)
{
    if (!a || !zs_geometry(t) || !material(e,mu) || !zs_sane(*a) ||
        inward.z!=0 || !(fabs(zs_norm(inward)-1)<1e-10)) return false;
    double z=(a->p.z-t.nose)/t.radius;
    if (fabs(z)>=1) return false;
    zs_vec n=zs_mul(inward,sqrt(1-z*z));
    n.z=z;
    return zs_rebound(a,n,t.radius,e,mu);
}
