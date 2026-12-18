/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

typedef struct {
    zc_vec a, cloth;
    double end;
    bool sliding;
} motion;

typedef struct {
    double time;
    enum { PHASE, PAIR, RAIL, DROP } kind;
    unsigned i, j;
    zc_vec normal;
    bool sustained;
} event;

static motion path(const zc_table *t, const zc_ball *b)
{
    zc_vec u=slip(b,t->radius);
    bool sliding=norm(u)>1e-12;
    if (!sliding) u=b->v;
    double speed=norm(u);
    if (speed<1e-14) return (motion){.end=INFINITY};
    double decel=gravity*(sliding?t->slide:t->roll);
    zc_vec a=mul(u,-decel/speed);
    return (motion){a,a,speed/(decel*(sliding?3.5:1)),sliding};
}

static zc_vec travel(zc_vec p, zc_vec v, zc_vec a, double dt)
{
    return add(p,mul(add(v,mul(a,.5*dt)),dt));
}

static void move(const zc_table *t, zc_ball *b, motion m, double dt)
{
    b->p=travel(b->p,b->v,m.a,dt);
    b->v=add(b->v,mul(m.a,dt));
    double r=t->radius;
    /* Contact forces change slip decay. At the free-motion phase boundary
       retain the actual spin so path() can reassess the remaining slip. */
    bool constrained=m.a.x!=m.cloth.x || m.a.y!=m.cloth.y;
    if (m.sliding && (dt<m.end || constrained)) {
        b->wx+=2.5*m.cloth.y*dt/r;
        b->wy-=2.5*m.cloth.x*dt/r;
    } else {
        if (!m.sliding && dt>=m.end && !constrained) b->v=(zc_vec){0};
        b->wx=-b->v.y/r;
        b->wy=b->v.x/r;
    }
    b->wz=copysign(fmax(0,fabs(b->wz)-t->spin*dt),b->wz);
}

static double evaluate(const double *c, int n, double x)
{
    double y=c[n];
    while (n>0) y=y*x+c[--n];
    return y;
}

static double bisect(const double *c, int n, double lo, double hi)
{
    bool negative=evaluate(c,n,lo)<0;
    for (int i=0; i<80; ++i) {
        double mid=(lo+hi)*.5;
        if (mid==lo || mid==hi) break;
        if ((evaluate(c,n,mid)<0)==negative) lo=mid;
        else hi=mid;
    }
    return (lo+hi)*.5;
}

/* Derivative roots partition the interval into monotone pieces. */
static int roots(const double *c, int n, double end, double *out)
{
    while (n>0 && c[n]==0) --n;
    if (!n) return 0;
    double d[4]={0}, points[5];
    for (int i=1; i<=n; ++i) d[i-1]=i*c[i];
    int count=roots(d,n-1,end,points);
    points[count]=end;
    double lo=0, a=c[0];
    int used=0;
    for (int i=0; i<=count && used<n; ++i) {
        double hi=points[i], b=evaluate(c,n,hi);
        if (a==0 && hi>lo) out[used++]=lo;
        else if (a*b<0) out[used++]=bisect(c,n,lo,hi);
        lo=hi;
        a=b;
    }
    if (a==0 && used<n) out[used++]=end;
    return used;
}

/* Relative parabolas meet at a descending root of squared separation. */
static void circle(const zc_table *t, event *e, event hit, zc_vec p, zc_vec v, zc_vec a, double r)
{
    double gap=norm(p)-r;
    if (gap>e->time*(norm(v)+.5*e->time*norm(a))+ZC_CONTACT_EPS) return;
    double c[]={dot(p,p)-r*r,2*dot(p,v),dot(v,v)+dot(p,a),dot(v,a),.25*dot(a,a)};
    if (gap<=ZC_CONTACT_EPS) {
        c[0]=0;
        /* Ignore closing impulses below the precision of the stored speeds. */
        double speed=norm(t->balls[hit.i].v);
        if (hit.kind==PAIR) speed+=norm(t->balls[hit.j].v);
        double roundoff=2*norm(p)*DBL_EPSILON*speed;
        hit.sustained=fabs(c[1])<=roundoff && c[2]<-1e-13;
        if (c[1]<-roundoff || hit.sustained) {
            hit.normal=mul(p,1/norm(p));
            *e=hit;
            return;
        }
    }
    double times[4];
    int n=roots(c,4,e->time,times);
    for (int i=0; i<n; ++i) {
        hit.time=times[i];
        if (hit.time==0) continue;
        zc_vec q=travel(p,v,a,hit.time);
        if (dot(q,add(v,mul(a,hit.time)))>=-1e-14) continue;
        hit.normal=mul(q,1/norm(q));
        *e=hit;
        return;
    }
}

static void pair_events(const zc_table *t, unsigned i, const motion *m, event *e)
{
    const zc_ball *a=&t->balls[i];
    for (unsigned j=i+1; j<t->count; ++j) {
        const zc_ball *b=&t->balls[j];
        if (b->pocket) continue;
        event hit={.kind=PAIR,.i=i,.j=j};
        circle(t,e,hit,sub(b->p,a->p),sub(b->v,a->v),sub(m[j].a,m[i].a),2*t->radius);
    }
}

static double along(zc_vec p, bool vertical)
{
    return vertical?p.y:p.x;
}

static bool mouth(const zc_table *t, bool vertical, double x)
{
    double len=vertical?t->width:t->length;
    return x<t->corner || x>len-t->corner || (!vertical && fabs(x-len/2)<t->side);
}

static void line(const zc_table *t, unsigned i, motion m, event *e,
                 zc_vec normal, double wall, bool drop)
{
    const zc_ball *b=&t->balls[i];
    double c[]={wall-dot(normal,b->p),-dot(normal,b->v),-.5*dot(normal,m.a)};
    if (!drop) c[0]-=t->radius;
    if (fabs(c[0])<=ZC_CONTACT_EPS) c[0]=0;
    double times[2];
    int n=roots(c,2,e->time,times);
    for (int k=0; k<n; ++k) {
        double dt=times[k];
        /* Linear wall distance uses an absolute 1e-13 velocity tolerance
           matching the closing-velocity gate (not circle()'s squared-distance
           speed-scaled bound), capturing roundoff normal speeds at rest. */
        const double vel_eps=1e-13;
        bool sustained=dt==0 && fabs(c[1])<=vel_eps && c[2]<-vel_eps;
        if (!sustained && c[1]+2*dt*c[2]>=-vel_eps) continue;
        zc_vec p=travel(b->p,b->v,m.a,dt);
        bool vertical=normal.x!=0;
        if (mouth(t,vertical,along(p,vertical))!=drop) continue;
        unsigned pocket=(p.y>t->width/2?4:1)+(p.x>t->length*.25)+(p.x>t->length*.75);
        *e=(event){dt,drop?DROP:RAIL,i,pocket,normal,sustained && !drop};
        return;
    }
}

static void boundaries(const zc_table *t, unsigned i, motion m, event *e)
{
    const zc_ball *b=&t->balls[i];
    const zc_vec normals[]={{-1,0},{1,0},{0,-1},{0,1}};
    for (unsigned k=0; k<4; ++k) {
        bool vertical=k<2;
        double len=vertical?t->width:t->length;
        double wall=k%2 ? (vertical?t->length:t->width) : 0;
        zc_vec n=normals[k];
        line(t,i,m,e,n,wall,false);
        line(t,i,m,e,n,wall,true);
        double tips[]={t->corner,len-t->corner,len/2-t->side,len/2+t->side};
        for (int j=0; j<(vertical?2:4); ++j) {
            zc_vec tip=vertical?(zc_vec){fabs(wall),tips[j]}:(zc_vec){tips[j],fabs(wall)};
            circle(t,e,(event){.kind=RAIL,.i=i},sub(tip,b->p),mul(b->v,-1),mul(m.a,-1),t->radius);
        }
    }
}

static void resolve(zc_table *t, event e)
{
    if (e.kind==PHASE) return;
    zc_ball *a=&t->balls[e.i];
    if (e.kind==DROP) {
        *a=(zc_ball){.pocket=e.j};
        return;
    }
    bool pair=e.kind==PAIR;
    zc_ball wall={0};
    zc_ball *b=pair?&t->balls[e.j]:&wall;
    zc_vec v=sub(a->v,b->v), tangent=left(e.normal);
    double jn=dot(v,e.normal)*(pair?1:1+t->restitution);
    double limit=jn*(pair?t->throw_mu:t->rail_mu);
    double slip_speed=dot(v,tangent)+t->radius*(a->wz+b->wz);
    double jt=fmin(limit,fmax(-limit,slip_speed/(pair?7:3.5)));
    zc_vec impulse=add(mul(e.normal,jn),mul(tangent,jt));
    a->v=sub(a->v,impulse);
    b->v=add(b->v,impulse);
    a->wz-=2.5*jt/t->radius;
    b->wz-=2.5*jt/t->radius;
}

static double step(zc_table *t, double remaining, unsigned *budget)
{
    motion m[ZC_MAX]={0};
    event e={.time=remaining};
    for (unsigned i=0; i<t->count; ++i) {
        if (t->balls[i].pocket) continue;
        m[i]=path(t,&t->balls[i]);
        e.time=fmin(e.time,m[i].end);
    }
    double end=e.time;
    for (;;) {
        if (!*budget) return -1;
        --*budget;
        e=(event){.time=end};
        for (unsigned i=0; i<t->count; ++i) {
            if (t->balls[i].pocket) continue;
            pair_events(t,i,m,&e);
            boundaries(t,i,m[i],&e);
        }
        if (!e.sustained) break;
        /* At rest an impulse is zero. Cancel inward acceleration for this
           segment, retaining cloth torque, then recompute affected roots. */
        bool pair=e.kind==PAIR;
        zc_vec relative=m[e.i].a;
        if (pair) relative=sub(relative,m[e.j].a);
        zc_vec reaction=mul(e.normal,dot(relative,e.normal)/(pair?2:1));
        m[e.i].a=sub(m[e.i].a,reaction);
        if (pair) m[e.j].a=add(m[e.j].a,reaction);
    }
    for (unsigned i=0; i<t->count; ++i)
        if (!t->balls[i].pocket) move(t,&t->balls[i],m[i],e.time);
    resolve(t,e);
    return e.time;
}

bool zc_advance(zc_table *t, double seconds)
{
    if (!zc_valid(t) || !(seconds>=0 && seconds<=3600)) return false;
    zc_table next=*t;
    unsigned budget=8192;
    while (seconds>0) {
        double dt=step(&next,seconds,&budget);
        if (dt<0) return false;
        seconds-=dt;
    }
    if (!zc_valid(&next)) return false;
    *t=next;
    return true;
}
