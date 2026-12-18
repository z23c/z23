/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>
#include <stddef.h>
#include <string.h>

static bool range(double x, double lo, double hi) { return x >= lo && x <= hi; }

static bool overlaps(const zc_table *t, const void *p, size_t size)
{
    uintptr_t a = (uintptr_t)t, b = (uintptr_t)p;
    return a <= b ? b-a < sizeof *t : a-b < size;
}

bool zc_init(zc_table *t, zc_game game)
{
    if (!t || (unsigned)game > ZC_NINE) return false;
    bool s = game == ZC_SNOOKER;
    *t = (zc_table){
        .length=s?3.569:2.54, .width=s?1.778:1.27,
        .radius=s?.02625:.028575, .mass=s?.142:.170,
        .corner=s?.064:.082, .side=s?.044:.064,
        .slide=.2, .roll=.012, .spin=10, .throw_mu=.05,
        .rail_mu=.2, .restitution=.85
    };
    return true;
}

static bool dimensions(const zc_table *t)
{
    return range(t->length,2,4) && range(t->width,1,2)
        && range(t->mass,.1,.25) && range(t->radius,.02,.035)
        && range(t->corner,2*t->radius,.12) && range(t->side,t->radius,.1);
}

static bool valid_ball(const zc_table *t, const zc_ball *b)
{
    return range(b->p.x,0,t->length) && range(b->p.y,0,t->width)
        && range(b->v.x,-100,100) && range(b->v.y,-100,100)
        && range(b->wx,-10000,10000) && range(b->wy,-10000,10000)
        && range(b->wz,-10000,10000) && b->pocket <= 6;
}

static bool clear_rails(const zc_table *t, zc_vec p)
{
    double x=fmin(p.x,t->length-p.x), y=fmin(p.y,t->width-p.y);
    double end=fmax(0,t->corner-y);
    double side=fmax(0,fmax(t->corner-x,x-t->length/2+t->side));
    return hypot(x,end)-t->radius>=-ZC_CONTACT_EPS
        && hypot(y,side)-t->radius>=-ZC_CONTACT_EPS;
}

static bool fits(const zc_table *t, const zc_ball *b, unsigned n)
{
    if (!valid_ball(t,b)) return false;
    if (b->pocket) return true;
    if (!clear_rails(t,b->p)) return false;
    for (unsigned i=0; i<n; ++i) {
        const zc_ball *a = &t->balls[i];
        if (!a->pocket && norm(sub(a->p,b->p))-2*t->radius < -ZC_CONTACT_EPS) return false;
    }
    return true;
}

bool zc_valid(const zc_table *t)
{
    if (!t || t->count>ZC_MAX || !dimensions(t)) return false;
    if (!range(t->slide,.001,1) || !range(t->roll,.0001,1)
        || !range(t->spin,0,100) || !range(t->throw_mu,0,1)
        || !range(t->rail_mu,0,1) || !range(t->restitution,0,1)) return false;
    for (unsigned i=0; i<t->count; ++i)
        if (!fits(t,&t->balls[i],i)) return false;
    return true;
}

bool zc_add(zc_table *t, const zc_ball *b)
{
    if (!zc_valid(t) || !b || overlaps(t,b,sizeof *b) || t->count==ZC_MAX
        || b->pocket || !fits(t,b,t->count)) return false;
    t->balls[t->count++] = *b;
    return true;
}

bool zc_rack(zc_table *t, zc_game game)
{
    zc_table next;
    if (!t || !zc_init(&next,game)) return false;
    double mid = next.width/2, step = next.radius*2;
    next.balls[next.count++] = (zc_ball){.p={next.length/4,mid}};
    for (int row=0; row<5; ++row) {
        int n = game==ZC_NINE && row>2 ? 5-row : row+1;
        for (int i=0; i<n; ++i) {
            double x = .75*next.length + (game==ZC_SNOOKER ? step+.001 : 0) + row*step*sqrt(.75);
            double y = mid + (i-.5*(n-1))*step;
            next.balls[next.count++] = (zc_ball){.p={x,y}};
        }
    }
    if (game==ZC_SNOOKER) {
        next.balls[0].p=(zc_vec){.65,mid+.12};
        for (int k=-1; k<=1; ++k)
            next.balls[next.count++]=(zc_ball){.p={.737,mid+.292*k}};
        next.balls[next.count++]=(zc_ball){.p={next.length/2,mid}};
        next.balls[next.count++]=(zc_ball){.p={.75*next.length,mid}};
        next.balls[next.count++]=(zc_ball){.p={next.length-.324,mid}};
    }
    if (!zc_valid(&next)) return false;
    *t = next;
    return true;
}

static bool cue_ok(const zc_cue *c, double r)
{
    if (!(range(c->mass,.1,2) && range(c->end_mass,.0001,c->mass)
        && range(c->speed,0,30) && range(c->heading,-100,100)
        && range(c->elevation,0,1.5707963267948966)
        && range(c->a,-r,r) && range(c->b,-r,r) && hypot(c->a,c->b)<r)) return false;
    double depth=sqrt(fmax(0,r*r-c->a*c->a-c->b*c->b));
    return depth*cos(c->elevation)+c->b*sin(c->elevation)>0;
}

bool zc_strike(zc_table *t, unsigned i, const zc_cue *c)
{
    if (!zc_valid(t) || i>=t->count || !c || overlaps(t,c,sizeof *c)
        || !cue_ok(c,t->radius)) return false;
    zc_ball b = t->balls[i];
    if (b.pocket || norm(b.v)>0 || b.wx || b.wy || b.wz) return false;
    double r=t->radius, a=c->a/r, h=c->b/r;
    double s=sin(c->elevation), k=cos(c->elevation);
    double lever=h*k-s*sqrt(fmax(0,1-a*a-h*h));
    double impulse=2*c->speed/(1+t->mass/c->mass+2.5*(a*a+lever*lever));
    double angle=c->heading-atan2(2.5*a*sqrt(1-a*a),1+t->mass/c->end_mass+2.5*(1-a*a));
    b.v=mul((zc_vec){cos(angle),sin(angle)},impulse*k);
    zc_vec axis={cos(c->heading),sin(c->heading)};
    double omega=2.5*impulse/r;
    zc_vec w=mul(add(mul(axis,-a*s),mul(left(axis),lever)),omega);
    b.wx=w.x;
    b.wy=w.y;
    b.wz=-omega*a*k;
    t->balls[i]=b;
    return true;
}


double zc_slide_time(const zc_table *t, unsigned i)
{
    if (!zc_valid(t) || i>=t->count) return NAN;
    return 2*norm(slip(&t->balls[i],t->radius))/(7*t->slide*gravity);
}

double zc_energy(const zc_table *t)
{
    if (!zc_valid(t)) return NAN;
    double sum=0;
    for (unsigned i=0; i<t->count; ++i) {
        const zc_ball *b=&t->balls[i];
        if (!b->pocket)
            sum+=dot(b->v,b->v)+.4*t->radius*t->radius*(b->wx*b->wx+b->wy*b->wy+b->wz*b->wz);
    }
    return .5*t->mass*sum;
}

static uint64_t mix(uint64_t h, double value)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof value);
    memcpy(&bits,&value,sizeof bits);
    for (unsigned i=0; i<8; ++i)
        h=(h^(uint8_t)(bits>>(8*i)))*UINT64_C(1099511628211);
    return h;
}

uint64_t zc_digest(const zc_table *t)
{
    if (!zc_valid(t)) return 0;
    uint64_t h=mix(UINT64_C(14695981039346656037),zc_energy(t));
    const double params[]={t->length,t->width,t->radius,t->mass,t->corner,t->side,
        t->slide,t->roll,t->spin,t->throw_mu,t->rail_mu,t->restitution,t->count};
    for (size_t i=0; i<sizeof params/sizeof *params; ++i) h=mix(h,params[i]);
    for (unsigned i=0; i<t->count; ++i) {
        const zc_ball *b=&t->balls[i];
        h=mix(mix(mix(h,b->p.x),b->p.y),b->pocket);
        h=mix(mix(h,b->v.x),b->v.y);
        h=mix(mix(mix(h,b->wx),b->wy),b->wz);
    }
    return h;
}
