/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct { zs_vec p,v,h; } path;
typedef struct { zs_vec start, axis; double length; } rail;
typedef struct { double c[5]; int degree; } poly;

static double value(poly p, double x)
{
    double y=p.c[p.degree];
    for (int i=p.degree-1;i>=0;i--) y=y*x+p.c[i];
    return y;
}

static double bisect(poly p, double a, double b)
{
    bool positive=value(p,a)>0;
    for (int i=0;i<90;i++) {
        double m=a+(b-a)*0.5, f=value(p,m);
        if (f==0 || m==a || m==b) return m;
        if ((f>0)==positive) a=m;
        else b=m;
    }
    return (a+b)*0.5;
}

/* Derivative roots split the interval into monotone pieces. */
static int roots(poly p, double end, double out[5])
{
    while (p.degree && p.c[p.degree]==0) p.degree--;
    if (!p.degree) return 0;
    poly d={.degree=p.degree-1};
    for (int i=1;i<=p.degree;i++) d.c[i-1]=p.c[i]*i;
    double cuts[5]={0};
    int n=roots(d,end,cuts), count=0;
    cuts[n]=end;
    double a=0;
    for (int i=0;i<=n && count<p.degree;i++) {
        double b=cuts[i], x=value(p,a), y=value(p,b);
        if ((x<0 && y>0) || (x>0 && y<0)) out[count++]=bisect(p,a,b);
        else if (y==0 && b>a) out[count++]=b;
        a=b;
    }
    return count;
}

static zs_vec point(path p, double t)
{
    return zs_add(p.p,zs_mul(zs_add(p.v,zs_mul(p.h,t)),t));
}

static zs_vec perpendicular(zs_vec v, zs_vec axis)
{
    return zs_sub(v,zs_mul(axis,zs_dot(axis,v)));
}

static bool on_face(path p, rail r, double t)
{
    double along=zs_dot(point(p,t),r.axis);
    return along>=0 && along<=r.length;
}

static double contact(path p, rail r, double radius, double end)
{
    zs_vec x=perpendicular(p.p,r.axis), v=perpendicular(p.v,r.axis);
    zs_vec h=perpendicular(p.h,r.axis);
    poly f={{zs_dot(x,x)-radius*radius,2*zs_dot(x,v),zs_dot(v,v)+2*zs_dot(x,h),
             2*zs_dot(v,h),zs_dot(h,h)},4};
    if (f.c[0]<=1e-13 && f.c[1]<0 && on_face(p,r,0)) return 0;
    double times[5];
    int count=roots(f,end,times);
    for (int i=0;i<count;i++) {
        double t=times[i];
        zs_vec u=zs_add(v,zs_mul(h,2*t));
        if (zs_dot(zs_add(x,zs_mul(zs_add(v,zs_mul(h,t)),t)),u)<0 && on_face(p,r,t)) return t;
    }
    return INFINITY;
}

static rail cushion(zs_table t, unsigned i)
{
    double gap=t.mouth/2, corner=gap*sqrt(2);
    if (i<2) return (rail){{i*t.length,corner,t.nose},{0,1,0},t.width-2*corner};
    double x=i%2 ? t.length/2+gap : corner;
    return (rail){{x,i>=4 ? t.width : 0,t.nose},{1,0,0},t.length/2-gap-corner};
}

static void consider(zs_event *best, zs_kind k, double time, unsigned a, unsigned b)
{
    if (time<best->time || (time==best->time && best->kind<=ZS_PHASE))
        *best=(zs_event){k,time,a,b};
}

static void boundaries(path p, zs_table t, unsigned i, zs_event *best)
{
    for (unsigned j=0;j<6;j++) {
        rail r=cushion(t,j);
        path q={zs_sub(p.p,r.start),p.v,p.h};
        consider(best,ZS_RAIL,contact(q,r,t.radius,best->time),i,j);
        consider(best,ZS_JAW,contact(q,(rail){0},t.radius,best->time),i,2*j);
        q.p=zs_sub(q.p,zs_mul(r.axis,r.length));
        consider(best,ZS_JAW,contact(q,(rail){0},t.radius,best->time),i,2*j+1);
        if (p.p.z!=t.radius || p.v.z!=0) continue;
        zs_vec hole={(j%3)*t.length/2,(j/3)*t.width,t.radius};
        q.p=zs_sub(p.p,hole);
        double dt=zs_norm(q.p)<=t.drop ? 0 : contact(q,(rail){0},t.drop,best->time);
        consider(best,ZS_DROP,dt,i,j);
    }
}

static void search(const path paths[], uint32_t live, zs_table t, zs_event *best)
{
    for (unsigned i=0;i<t.count;i++) {
        if (!(live & (1u<<i))) continue;
        path a=paths[i];
        boundaries(a,t,i,best);
        for (unsigned j=0;j<i;j++) {
            if (!(live & (1u<<j))) continue;
            path b=paths[j];
            path d={zs_sub(a.p,b.p),zs_sub(a.v,b.v),zs_sub(a.h,b.h)};
            consider(best,ZS_PAIR,contact(d,(rail){0},2*t.radius,best->time),i,j);
        }
    }
}

static bool resolve(zs_layout *l, zs_table t, zs_event e)
{
    zs_ball *a=&l->ball[e.a];
    if (e.kind==ZS_PAIR) {
        zs_ball *b=&l->ball[e.b];
        if (!zs_hit(a,b,t.radius,0.96,0.06)) return false;
        if (a->p.z==t.radius) a->v.z=fmax(0,a->v.z);
        if (b->p.z==t.radius) b->v.z=fmax(0,b->v.z);
    }
    if (e.kind==ZS_DROP) l->live &= ~(1u<<e.a);
    if (e.kind!=ZS_RAIL && e.kind!=ZS_JAW) return true;
    rail r=cushion(t,e.kind==ZS_RAIL ? e.b : e.b/2);
    zs_vec n=zs_sub(a->p,r.start);
    if (e.kind==ZS_RAIL) n=perpendicular(n,r.axis);
    else if (e.b%2) n=zs_sub(n,zs_mul(r.axis,r.length));
    return zs_norm(n)>0 && zs_rebound(a,zs_mul(n,1/zs_norm(n)),t.radius,0.85,0.18);
}

static bool disjoint(zs_layout *l, zs_event *e)
{
    uintptr_t x=(uintptr_t)l,y=(uintptr_t)e;
    return x>y ? x-y>=sizeof *e : y-x>=sizeof *l;
}

static bool advance_all(zs_layout *l, unsigned count, zs_cloth c, double dt)
{
    for (unsigned i=0;i<count;i++)
        if ((l->live & (1u<<i)) && !zs_move(&l->ball[i],c,dt)) return false;
    return true;
}

static double transition(phase p, double spin, double decay)
{
    if (p.flight || spin==0) return p.duration;
    return fmin(p.duration,fabs(spin)/decay);
}

bool zs_next(zs_layout *layout, zs_game game, double limit, zs_event *event)
{
    zs_table t;
    if (!layout || !event || !disjoint(layout,event) || !zs_preset(game,&t) ||
        !(limit>=0 && limit<=1e5) || (layout->live>>t.count)) return false;
    zs_layout l=*layout;
    zs_event best={ZS_TIME,limit,0,0};
    zs_cloth c={t.radius,0.2,0.01,6};
    path paths[22]={0};
    for (unsigned i=0;i<t.count;i++) {
        if (!(l.live & (1u<<i))) continue;
        zs_ball *a=&l.ball[i];
        if (!zs_move(a,c,0)) return false;
        phase p=zs_segment(*a,c);
        paths[i]=(path){a->p,a->v,zs_mul(p.acc,0.5)};
        consider(&best,ZS_PHASE,transition(p,a->w.z,c.decay),i,0);
    }
    search(paths,l.live,t,&best);
    if (!advance_all(&l,t.count,c,best.time)) return false;
    if (!resolve(&l,t,best)) return false;
    *layout=l;
    *event=best;
    return true;
}
