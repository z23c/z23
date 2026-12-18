/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcuephys/zcuephys.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zc_table single(zc_ball b)
{
    zc_table t;
    assert(zc_init(&t,ZC_EIGHT));
    assert(zc_add(&t,&b));
    return t;
}

static zc_table contact(double top, double side)
{
    zc_table t=single((zc_ball){.p={1,.6},.v={1,0},.wy=top,.wz=side});
    assert(zc_add(&t,&(zc_ball){.p={1+2*t.radius,.6}}));
    assert(zc_advance(&t,1e-13));
    return t;
}

static void transfer(void)
{
    zc_table t=contact(0,0);
    assert(hypot(t.balls[0].v.x,t.balls[0].v.y)<1e-11);
    assert(fabs(t.balls[1].v.x-1)<1e-11);
    t=contact(-50,0);
    assert(zc_advance(&t,.1));
    assert(t.balls[0].v.x<0 && t.balls[0].p.x<1);
    t=contact(50,0);
    assert(zc_advance(&t,.1));
    assert(t.balls[0].v.x>0 && t.balls[0].p.x>1);
    t=contact(0,50);
    assert(fabs(t.balls[1].v.y-t.throw_mu)<1e-11);
    assert(t.balls[1].wz<0 && fabs(t.balls[0].v.y+t.balls[1].v.y)<1e-11);
}

static void initial_contacts(void)
{
    zc_table t=single((zc_ball){.p={1,.6},.v={1,0}});
    double x=1+2*t.radius-5e-11;
    assert(zc_add(&t,&(zc_ball){.p={x,.6},.v={-1,0}}));
    assert(zc_advance(&t,.1));
    assert(t.balls[0].p.x<1 && t.balls[1].p.x>x);

    /* A normal impulse smaller than both velocities' rounding errors
       must not repeat at time zero. */
    t=single((zc_ball){.p={1,.5},.v={nextafter(1,2),10}});
    t.throw_mu=0;
    double dx=.1*t.radius, dy=sqrt(4*t.radius*t.radius-dx*dx);
    assert(zc_add(&t,&(zc_ball){.p={1+dx,.5+dy},.v={1,10}}));
    assert(zc_advance(&t,.001) && t.balls[0].p.y>.5);

    /* Cloth friction drives these initially stationary contacts inward. */
    t=single((zc_ball){.p={1,.6},.wy=10});
    assert(zc_add(&t,&(zc_ball){.p={x,.6}}));
    assert(zc_advance(&t,.01));
    assert(t.balls[1].v.x>0 && fabs(t.balls[0].v.x-t.balls[1].v.x)<1e-12);

    t=single((zc_ball){.p={1,.028575-5e-11},.wx=10});
    assert(zc_advance(&t,zc_slide_time(&t,0)));
    assert(t.balls[0].v.y==0 && fabs(t.balls[0].wx-20./7)<1e-12);
    assert(zc_advance(&t,.1));
    assert(t.balls[0].v.y==0 && t.balls[0].wx==0);
}

static void cushion_roundoff(void)
{
    zc_table t=single((zc_ball){.p={1,.028575},.v={0,-1e-16},.wx=10});
    t.restitution=0;
    /* Success requires finishing within zc_advance's event budget. */
    assert(zc_advance(&t,.1));
    const zc_ball *b=&t.balls[0];
    assert(!b->pocket && fabs(b->p.y-t.radius)<1e-14);
    /* A spurious inelastic impulse would zero the tiny normal velocity. */
    assert(b->v.y==-1e-16 && b->v.x==0 && fabs(b->wx)<1e-10);
}

static void cut(void)
{
    zc_table t=single((zc_ball){.p={.5,.6},.v={2,0}});
    t.throw_mu=0;
    double dt=.1, a=t.slide*9.80665, x=.5+2*dt-.5*a*dt*dt;
    zc_ball object={.p={x+1.6*t.radius,.6+1.2*t.radius}};
    assert(zc_add(&t,&object));
    assert(zc_advance(&t,dt+1e-13));
    double speed=(2-a*dt)*.8;
    assert(fabs(t.balls[1].v.x-.8*speed)<1e-10);
    assert(fabs(t.balls[1].v.y-.6*speed)<1e-10);
}

static void cloth(void)
{
    zc_table t=single((zc_ball){.p={.5,.6},.v={2,0},.wz=20});
    double a=t.slide*9.80665, end=4/(7*a);
    assert(fabs(zc_slide_time(&t,0)-end)<1e-12);
    assert(zc_advance(&t,end));
    zc_ball *b=&t.balls[0];
    assert(fabs(b->v.x-10./7)<1e-10);
    assert(fabs(b->p.x-(.5+2*end-a*end*end/2))<1e-12);
    assert(fabs(b->wy*t.radius-b->v.x)<1e-12);
    assert(fabs(b->wz-(20-end*t.spin))<1e-12);
    assert(zc_advance(&t,.1));
    assert(fabs(b->v.x-(10./7-.1*t.roll*9.80665))<1e-12);
}

static const zc_cue stroke={.mass=.55,.end_mass=.012,.speed=3};

static void strike(void)
{
    zc_table t=single((zc_ball){.p={.5,.6}});
    assert(zc_strike(&t,0,&stroke));
    assert(fabs(t.balls[0].v.x-6/(1+t.mass/stroke.mass))<1e-12);
    zc_cue c=stroke;
    c.elevation=.6;
    c.a=.01;
    t=single((zc_ball){.p={.5,.6}});
    assert(zc_strike(&t,0,&c));
    zc_vec v=t.balls[0].v;
    assert(v.y<0 && t.balls[0].wz<0);
    double speed=hypot(v.x,v.y);
    zc_ball blocker={.p={.5+.35*v.x+.05*v.y/speed,.6+.35*v.y-.05*v.x/speed}};
    assert(zc_add(&t,&blocker));
    assert(zc_advance(&t,.1));
    zc_vec p=t.balls[0].p;
    assert(fabs((p.y-.6)*v.x-(p.x-.5)*v.y)>1e-5);
    assert(zc_advance(&t,.4));
    assert(t.balls[0].p.x>blocker.p.x);
    assert(t.balls[1].v.x==0 && t.balls[1].v.y==0);
}

static double rebound(double spin)
{
    zc_table t=single((zc_ball){.p={1,.028575},.v={.6,-1},.wz=spin});
    assert(zc_advance(&t,1e-12));
    zc_vec v=t.balls[0].v;
    assert(fabs(v.y-t.restitution)<1e-10);
    return atan2(v.x,v.y);
}

static void geometry(void)
{
    assert(rebound(-30)>rebound(30));
    zc_table t=single((zc_ball){.p={1.27,.15},.v={0,-2}});
    assert(t.length==2.54 && t.width==1.27 && t.radius==.028575);
    assert(zc_advance(&t,.1) && t.balls[0].pocket==2);
    t=single((zc_ball){.p={.15,.15},.v={-2,-2}});
    assert(zc_advance(&t,.1) && t.balls[0].pocket==1);
    t=single((zc_ball){.p={1.22,.1},.v={0,-2}});
    assert(zc_advance(&t,.05));
    assert(t.balls[0].v.x>0 && !t.balls[0].pocket);
    assert(zc_init(&t,ZC_SNOOKER));
    assert(t.length==3.569 && t.width==1.778 && t.radius==.02625);
    assert(!zc_add(&t,&(zc_ball){.p={0,.5}}));
}

static void guards(void)
{
    zc_ball b={.p={1,.5}};
    zc_table t=single(b);
    uint64_t before=zc_digest(&t);
    zc_cue c=stroke;
    c.a=t.radius*1.1;
    assert(!zc_strike(&t,0,&c));
    c.a=NAN;
    assert(!zc_strike(&t,0,&c));
    c=stroke;
    c.elevation=80*acos(-1)/180;
    c.b=-.5*t.radius;
    assert(!zc_strike(&t,0,&c));
    zc_table above=t;
    c.b=.5*t.radius;
    assert(zc_strike(&above,0,&c));
    assert(!zc_strike(&t,0,NULL));
    assert(!zc_strike(&t,0,(const zc_cue *)&t));
    assert(!zc_add(NULL,&b) && !zc_add(&t,NULL));
    assert(!zc_add(&t,&t.balls[1]) && !zc_add(&t,&b));
    assert(!zc_advance(&t,DBL_MAX) && !zc_advance(&t,NAN));
    assert(before==zc_digest(&t));
    t.count=ZC_MAX+1;
    assert(!zc_advance(&t,1) && !zc_digest(&t));
    assert(zc_init(&t,ZC_SNOOKER));
    for (unsigned i=0; i<ZC_MAX; ++i) {
        b.p.x=.2+.1*i;
        assert(zc_add(&t,&b));
    }
    b.p.x=3;
    assert(!zc_add(&t,&b));
    t.balls[1].p=t.balls[0].p;
    assert(!zc_advance(&t,1));
    t.balls[1].p.x=DBL_MAX;
    assert(!zc_advance(&t,1));
}

static uint64_t run(zc_game game)
{
    zc_table t;
    assert(zc_rack(&t,game));
    assert(t.count==(game==ZC_NINE?10u:game==ZC_EIGHT?16u:22u));
    zc_cue c=stroke;
    c.speed=6;
    c.a=.001;
    assert(zc_strike(&t,0,&c));
    double start=zc_energy(&t);
    assert(zc_advance(&t,.4));
    assert(zc_energy(&t)>0 && zc_energy(&t)<start);
    if (game!=ZC_SNOOKER) assert(t.balls[1].p.x!=.75*t.length);
    assert(zc_advance(&t,20));
    assert(zc_energy(&t)==0);
    return zc_digest(&t);
}

int main(void)
{
    transfer();
    initial_contacts();
    cushion_roundoff();
    cloth();
    cut();
    strike();
    geometry();
    guards();
    uint64_t digest=UINT64_C(14695981039346656037);
    for (int g=ZC_SNOOKER; g<=ZC_NINE; ++g) {
        uint64_t h=run(g);
        assert(h && run(g)==h);
        for (int i=0; i<8; ++i)
            digest=(digest^(uint8_t)(h>>(i*8)))*UINT64_C(1099511628211);
    }
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
