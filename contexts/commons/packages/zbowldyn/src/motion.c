/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbowldyn/zbowldyn.h"
#include <math.h>
#include <stdint.h>
#include <stddef.h>

static zb_vec plus(zb_vec a, zb_vec b)
{
    return (zb_vec){a.x+b.x,a.y+b.y,a.z+b.z};
}

static zb_vec scale(zb_vec a, double k)
{
    return (zb_vec){a.x*k,a.y*k,a.z*k};
}

static double dot(zb_vec a, zb_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static double length(zb_vec a)
{
    return sqrt(dot(a,a));
}

static zb_vec cross(zb_vec a, zb_vec b)
{
    return (zb_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static zb_quat unit(zb_quat q)
{
    double n = sqrt(q.w*q.w+dot(q.v,q.v));
    return (zb_quat){q.w/n,scale(q.v,1/n)};
}

static zb_vec turn(zb_quat q, zb_vec a, double sign)
{
    zb_vec t = scale(cross(q.v,a),2);
    return plus(a,plus(scale(t,sign*q.w),cross(q.v,t)));
}

static zb_vec omega(const zb_ball *b, zb_quat q, zb_vec l)
{
    zb_vec p = turn(q,l,-1);
    double w[3];
    for (int i = 0; i < 3; ++i) {
        const double *r = b->inverse[i];
        w[i] = r[0]*p.x+r[1]*p.y+r[2]*p.z;
    }
    return (zb_vec){w[0],w[1],w[2]};
}

static zb_quat slope(const zb_ball *b, zb_quat q, zb_vec l)
{
    zb_vec h = scale(omega(b,q,l),0.5);
    return (zb_quat){-dot(q.v,h),plus(scale(h,q.w),cross(q.v,h))};
}

static zb_quat advance(zb_quat q, zb_quat k, double t)
{
    return (zb_quat){q.w+t*k.w,plus(q.v,scale(k.v,t))};
}

/* RK4 attitude drift at fixed spatial angular momentum. */
static zb_quat drift(const zb_ball *b, zb_quat q, zb_vec l, double dt)
{
    zb_quat a = slope(b,q,l);
    zb_quat c = slope(b,unit(advance(q,a,dt/2)),l);
    zb_quat d = slope(b,unit(advance(q,c,dt/2)),l);
    zb_quat e = slope(b,unit(advance(q,d,dt)),l);
    zb_quat sum = advance(advance(advance(a,c,2),d,2),e,1);
    return unit(advance(q,sum,dt/6));
}

static bool bounded(zb_vec v, double limit)
{
    return fabs(v.x)<=limit && fabs(v.y)<=limit && fabs(v.z)<=limit;
}

static bool physical(const zb_ball *b)
{
    if (!b || !(b->mass >= 1e-8 && b->mass <= 100) ||
        !(b->radius > 0 && b->radius <= 1) || !bounded(b->com,1)) return false;
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            if (!(fabs(b->inverse[i][j]) <= 1e12) || !isfinite(b->inertia[i][j])) return false;
    return true;
}

static bool valid(const zb_ball *b, const zb_state *s)
{
    if (!s || !physical(b)) return false;
    if (!(fabs(s->q.w)<=1.01) || !bounded(s->q.v,1.01)) return false;
    return fabs(s->q.w*s->q.w+dot(s->q.v,s->q.v)-1)<1e-8 &&
           bounded(s->momentum,1e4) && bounded(s->velocity,1e4);
}

double zb_energy(const zb_ball *b, const zb_state *s)
{
    if (!valid(b,s)) return NAN;
    zb_vec l = turn(s->q,s->momentum,-1);
    return 0.5*(b->mass*dot(s->velocity,s->velocity)+dot(l,omega(b,s->q,s->momentum)));
}

bool zb_fill(zb_lane *lane, zb_pattern p, double depth)
{
    if (!lane || p < ZB_HOUSE || p > ZB_REVERSE || !(depth>=0 && depth<=0.001))
        return false;
    for (int i = 0; i < ZB_ROWS; ++i) {
        double x = (i+0.5)*18.288/ZB_ROWS;
        double taper = fmin(1,fmax(0,(13-x)/3));
        for (int j = 0; j < ZB_COLS; ++j) {
            double edge = fabs(2*(j+0.5)/ZB_COLS-1);
            double factor = p == ZB_HOUSE ? 1-0.94*edge*edge :
                            p == ZB_REVERSE ? 0.15+0.85*edge*edge : 1;
            lane->depth[i][j] = depth*taper*factor;
        }
    }
    return true;
}

double zb_mu(double depth, double slip, double grit)
{
    if (!(depth>=0 && depth<=0.002) || !(slip>=0 && slip<=1e6) ||
        !(grit>=100 && grit<=10000)) return NAN;
    double rough = sqrt(1000/grit);
    double film = depth*1e6/rough;
    double dry = 0.16+0.04*rough;
    double mu = 0.012+(dry-0.012)*exp(-film*(0.12+0.08*slip))
                +0.0004*film*slip/(1+slip);
    return fmin(mu,0.65);
}

typedef struct {
    double *cell, *track, transfer;
} exchange;

static int bin(double fraction, int count)
{
    return (int)fmin(count-1,fmax(0,fraction*count));
}

static bool patch(zb_state *s, zb_lane *lane, zb_vec point, zb_vec normal,
                  double dt, exchange *e)
{
    double x = point.x/18.288, y = point.y/1.0668+0.5;
    if (x<0 || x>=1 || y<0 || y>=1) return false;
    int i = bin(0.5+normal.z*0.5,ZB_TRACK);
    int j = bin(0.5+atan2(normal.y,normal.x)/6.283185307179586,ZB_TRACK);
    e->cell = &lane->depth[bin(x,ZB_ROWS)][bin(y,ZB_COLS)];
    e->track = &s->oil[i][j];
    double a = *e->cell, b = *e->track;
    if (!(a>=0 && a<=0.001 && b>=0 && b<=0.001)) return false;
    e->transfer = (a-b)*(-0.5*expm1(-160*dt));
    return true;
}

static zb_vec response(const zb_ball *b, zb_quat q, zb_vec r, zb_vec impulse)
{
    zb_vec w = turn(q,omega(b,q,cross(r,impulse)),1);
    return plus(scale(impulse,1/b->mass),cross(w,r));
}

/* Solve the two tangential constraints for the sticking impulse. */
static zb_vec friction(const zb_ball *b, zb_quat q, zb_vec r, zb_vec u, double cap)
{
    zb_vec x = response(b,q,r,(zb_vec){1,0,0});
    zb_vec y = response(b,q,r,(zb_vec){0,1,0});
    double det = x.x*y.y-x.y*y.x;
    if (!(det>0)) return (zb_vec){NAN,NAN,NAN};
    zb_vec stick = {(u.y*y.x-u.x*y.y)/det,(u.x*x.y-u.y*x.x)/det,0};
    if (length(stick)<=cap) return stick;
    double speed = length(u);
    zb_vec d = scale(u,1/speed);
    double k = d.x*dot(d,x)+d.y*dot(d,y);
    return scale(d,-fmin(cap,speed/k));
}

static bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x >= n : x-y >= m;
}

static bool ready(const zb_ball *b, zb_state *s, zb_lane *lane, double dt)
{
    if (!b || !s || !separate(b,sizeof *b,s,sizeof *s)) return false;
    if (lane && (!separate(lane,sizeof *lane,s,sizeof *s) ||
                 !separate(lane,sizeof *lane,b,sizeof *b))) return false;
    return valid(b,s) && dt>0 && dt<=0.01 && bounded(s->position,1e8) &&
           s->time>=0 && s->time<1e8 && s->flare>=0 && s->flare<1e8;
}

static zb_vec axis(zb_vec v)
{
    double n = length(v);
    return n>1e-12 ? scale(v,1/n) : (zb_vec){0};
}

static double migration(zb_vec a, zb_vec b)
{
    if (dot(a,a)==0 || dot(b,b)==0) return 0;
    return atan2(length(cross(a,b)),dot(a,b));
}

bool zb_step(const zb_ball *b, zb_state *s, zb_lane *lane, double grit, double dt)
{
    if (!ready(b,s,lane,dt)) return false;
    zb_quat q = unit(s->q);
    zb_vec l = s->momentum, v = s->velocity;
    zb_vec w = omega(b,q,l);
    if (length(w)*dt>0.25) return false;
    zb_vec down = {0,0,-1};
    exchange e = {0};
    if (lane) {
        zb_vec r = plus(scale(down,b->radius),scale(turn(q,b->com,1),-1));
        if (!patch(s,lane,plus(s->position,r),turn(q,down,-1),dt,&e)) return false;
        zb_vec u = plus(v,cross(turn(q,w,1),r));
        u.z = 0;
        double mu = zb_mu(*e.cell+*e.track,length(u),grit);
        if (!isfinite(mu)) return false;
        zb_vec j = friction(b,q,r,u,mu*b->mass*9.80665*dt);
        v = plus(v,scale(j,1/b->mass));
        l = plus(l,cross(r,j));
        w = omega(b,q,l);
    }
    if (length(w)*dt>0.25 || !bounded(v,1e4) || !bounded(l,1e4))
        return false;
    q = drift(b,q,l,dt);
    zb_vec pap = axis(omega(b,q,l));
    if (lane) {
        *e.cell -= e.transfer;
        *e.track += e.transfer;
    }
    s->position = plus(s->position,scale(plus(s->velocity,v),dt/2));
    s->velocity = v;
    s->momentum = l;
    s->q = q;
    s->time += dt;
    s->flare += b->radius*migration(axis(w),pap);
    s->pap = pap;
    s->contact = turn(q,down,-1);
    return true;
}

/* Instantaneous body-frame track circle through the current contact. */
zb_vec zb_ring(const zb_state *s, double phase)
{
    if (!s || !isfinite(phase) || !bounded(s->pap,1.01) ||
        !bounded(s->contact,1.01) || fabs(length(s->pap)-1)>1e-8 ||
        fabs(length(s->contact)-1)>1e-8) return (zb_vec){NAN,NAN,NAN};
    zb_vec center = scale(s->pap,dot(s->pap,s->contact));
    zb_vec radial = plus(s->contact,scale(center,-1));
    return plus(center,plus(scale(radial,cos(phase)),
                            scale(cross(s->pap,radial),sin(phase))));
}
