/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct { vec center, velocity; double radius; } bead;
typedef struct { unsigned i,j; vec point, normal; double time; int k,l; } event;
enum { BEADS=7, SIDE=11 };
static const double height[BEADS]={.036,.074,.1143,.161,.213,.274,.348};
static const double radius[BEADS]={.035,.054,.0605282,.054,.032,.023,.03235};

double zp_floor(const body *b, double cm)
{
    double z=0;
    for (int k=0; k<BEADS; ++k)
        z=fmax(z,radius[k]-(height[k]-cm)*b->axis.z);
    return z;
}

static bead sample(const body *b, double cm, int k)
{
    if (k==BEADS) return (bead){b->position,b->velocity,BALL_RADIUS};
    vec r=mul(b->axis,height[k]-cm);
    return (bead){add(b->position,r),add(b->velocity,cross(omega(b),r)),radius[k]};
}

static zp_totals totals(const body *b)
{
    vec p=mul(b->velocity,b->mass);
    return (zp_totals){p,add(cross(b->position,p),b->angular_momentum),
        .5*(dot(p,b->velocity)+dot(omega(b),b->angular_momentum))};
}

static zp_totals combine(zp_totals a, zp_totals b)
{
    return (zp_totals){add(a.linear,b.linear),add(a.angular,b.angular),a.kinetic+b.kinetic};
}

zp_totals zp_account(const zp_deck *d)
{
    zp_totals sum={0};
    if (!d) return (zp_totals){.kinetic=NAN};
    for (unsigned i=0; i<=ZP_BALL; ++i) sum=combine(sum,totals(d->body+i));
    return sum;
}

static vec surface(body *b, vec point)
{
    if (!b) return (vec){0};
    return add(b->velocity,cross(omega(b),sub(point,b->position)));
}

static double response(body *b, vec point, vec n)
{
    if (!b) return 0;
    vec u=cross(sub(point,b->position),n);
    return 1/b->mass+dot(u,inverse(b,u));
}

static void apply(body *a, body *b, vec point, vec j)
{
    kick(a,sub(point,a->position),j);
    if (b) kick(b,sub(point,b->position),mul(j,-1));
}

static double impulse(body *a, body *b, vec p, vec n, double scale, double limit)
{
    double speed=dot(sub(surface(b,p),surface(a,p)),n);
    if (speed<=1e-9) return 0;
    double j=fmin(limit,scale*speed/(response(a,p,n)+response(b,p,n)));
    apply(a,b,p,mul(n,j));
    return j;
}

static void impact(zp_deck *d, event e)
{
    body *a=d->body+e.i, *b=e.j==SIDE ? NULL : d->body+e.j;
    zp_totals before=totals(a);
    if (b) before=combine(before,totals(b));
    double j=impulse(a,b,e.point,e.normal,b ? 1.67 : 1.55,INFINITY);
    if (!j) return;
    vec slip=sub(surface(b,e.point),surface(a,e.point));
    vec t=sub(slip,mul(e.normal,dot(slip,e.normal)));
    if (norm(t)>1e-9) impulse(a,b,e.point,mul(t,1/norm(t)),1,.18*j);
    zp_totals after=totals(a);
    zp_audit *s=&d->audit;
    if (b) {
        after=combine(after,totals(b));
        s->linear_error=fmax(s->linear_error,norm(sub(after.linear,before.linear)));
        s->angular_error=fmax(s->angular_error,norm(sub(after.angular,before.angular)));
        if (e.j==ZP_BALL) ++s->ball_hits;
        else ++s->pin_hits;
    } else ++s->wall_hits;
    s->energy_gain=fmax(s->energy_gain,after.kinetic-before.kinetic);
    s->dissipated+=before.kinetic-after.kinetic;
}

static void sweep(event *e, unsigned i, unsigned j, bead a, bead b)
{
    vec x=sub(a.center,b.center), v=sub(a.velocity,b.velocity);
    double approach=-dot(x,v), r=a.radius+b.radius;
    if (approach<=1e-9*r) return;
    double gap=dot(x,x)-r*r;
    double discriminant=approach*approach-dot(v,v)*gap;
    if (discriminant<=0) return;
    double t=fmax(0,gap/(approach+sqrt(discriminant)));
    if (t>=e->time) return;
    vec delta=add(x,mul(v,t));
    if (norm(delta)<1e-10) return;
    vec n=mul(delta,1/norm(delta));
    *e=(event){i,j,sub(add(a.center,mul(a.velocity,t)),mul(n,a.radius)),n,t,0,0};
}

static void side(event *e, unsigned i, bead a)
{
    double sign=copysign(1,a.velocity.x);
    if (fabs(a.velocity.x)<1e-8) return;
    double t=fmax(0,(WALL-a.radius-sign*a.center.x)/fabs(a.velocity.x));
    if (t>=e->time) return;
    vec n={-sign,0,0};
    *e=(event){i,SIDE,sub(add(a.center,mul(a.velocity,t)),mul(n,a.radius)),n,t,0,0};
}

static event earliest(zp_deck *d, double h)
{
    bead cloud[11][BEADS];
    event e={.time=h};
    for (unsigned i=0; i<=ZP_BALL; ++i) {
        unsigned count=i==ZP_BALL ? 1 : BEADS;
        for (unsigned k=0; k<count; ++k) {
            cloud[i][k]=sample(d->body+i,d->pin.cm,i==ZP_BALL ? BEADS : (int)k);
            double prior=e.time;
            if (i!=ZP_BALL) side(&e,i,cloud[i][k]);
            if (e.time<prior) e.k=(int)k;
        }
        for (unsigned j=0; j<i; ++j) {
            vec x=sub(d->body[i].position,d->body[j].position);
            vec v=sub(d->body[i].velocity,d->body[j].velocity);
            if (norm(x)>.50+h*norm(v)) continue;
            for (unsigned k=0; k<count; ++k)
                for (unsigned l=0; l<BEADS; ++l)
                {
                    double prior=e.time;
                    sweep(&e,j,i,cloud[j][l],cloud[i][k]);
                    if (e.time<prior) { e.k=(int)l; e.l=(int)k; }
                }
        }
    }
    return e;
}

static bool refresh(zp_deck *d, event *e)
{
    bead a=sample(d->body+e->i,d->pin.cm,e->k);
    if (e->j==SIDE) {
        if (fabs(a.center.x)+a.radius<WALL-1e-10) return false;
    } else {
        bead b=sample(d->body+e->j,d->pin.cm,e->j==ZP_BALL ? BEADS : e->l);
        vec delta=sub(a.center,b.center);
        double dist=norm(delta);
        if (dist>a.radius+b.radius+1e-10 || dist<1e-10) return false;
        e->normal=mul(delta,1/dist);
    }
    e->point=sub(a.center,mul(e->normal,a.radius));
    return true;
}

static double horizon(zp_deck *d, double h)
{
    for (int i=0; i<10; ++i) {
        body *b=d->body+i;
        double rate=norm(b->angular_momentum)/b->transverse;
        if (rate*h>.025) h=.025/rate;
    }
    return h;
}

bool zp_contacts(zp_deck *d, double h)
{
    for (int count=0; count<256 && h>0; ++count) {
        double limit=horizon(d,h);
        event e=earliest(d,limit);
        for (int i=0; i<=ZP_BALL; ++i) zp_drift(d->body+i,e.time);
        h-=e.time;
        if (e.time<limit && refresh(d,&e)) impact(d,e);
    }
    return h==0;
}
