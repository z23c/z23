/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbowldyn/zbowldyn.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static const zb_shape solid = {.radius=.108,.density=1300};
static const zb_shape asymmetric = {.radius=.108,.inner=.08,.density=1300,
                                    .axes={.074,.05,.035},.core_mass=2.7};

static void record(double x)
{
    uint64_t value = (uint64_t)llround(x*1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value)*UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void inertia(void)
{
    zb_shape shape = solid;
    zb_ball b;
    assert(zb_build(&shape,&b));
    double pi = acos(-1), r = shape.radius;
    double m = 4*pi*r*r*r*1300/3, moment = 0.4*m*r*r;
    assert(fabs(b.mass-m)<1e-12);
    for (int i = 0; i < 3; ++i) {
        assert(fabs(b.inertia[i][i]-moment)<1e-12);
        assert(fabs(b.rg[i]-sqrt(.4)*r)<1e-12);
    }
    shape.count = 1;
    shape.holes[0] = (zb_hole){{.02,.03,0},{1,1,0},.01,.05,1300};
    assert(zb_build(&shape,&b));
    double h = pi*.01*.01*.05*1300;
    assert(fabs(b.mass-(m-h))<1e-12);
    assert(fabs(b.com.x+.02*h/(m-h))<1e-12);
    assert(fabs(b.com.y+.03*h/(m-h))<1e-12);
    double t = .01*.01/4+.05*.05/12;
    double xy = h*((t-.00005)/2+.02*.03*m/(m-h));
    assert(fabs(b.inertia[0][1]-xy)<1e-12);
    assert(b.inertia[1][0]==b.inertia[0][1]);
    assert(fabs(b.inertia[2][2]-(moment-h*(t+.0013*m/(m-h))))<1e-12);
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j) {
            double x = 0;
            for (int k = 0; k < 3; ++k) x += b.inertia[i][k]*b.inverse[k][j];
            assert(fabs(x-(i==j))<1e-12);
        }
    record(b.mass);
    record(b.com.y);
}

static void precession(void)
{
    zb_ball b;
    assert(zb_build(&asymmetric,&b));
    assert(fabs(b.rg[0]-sqrt(b.inertia[0][0]/b.mass))<1e-12);
    assert(fabs(b.intermediate-(sqrt(b.inertia[2][2]/b.mass)-
                                sqrt(b.inertia[1][1]/b.mass)))<1e-12);
    zb_state s = {.q.w=1,.velocity={7,1,0},.momentum={.6,1,.4}};
    double h = zb_energy(&b,&s);
    for (int i = 0; i < 20000; ++i) {
        assert(zb_step(&b,&s,NULL,1000,.0001));
        assert(fabs(zb_energy(&b,&s)-h)<1e-9);
        assert(s.momentum.x==.6 && s.momentum.y==1 && s.momentum.z==.4);
    }
    assert(s.flare>.01);
    zb_vec ring = zb_ring(&s,1.25);
    double offset = s.pap.x*s.contact.x+s.pap.y*s.contact.y+s.pap.z*s.contact.z;
    assert(fabs(ring.x*s.pap.x+ring.y*s.pap.y+ring.z*s.pap.z-offset)<1e-12);
    assert(fabs(ring.x*ring.x+ring.y*ring.y+ring.z*ring.z-1)<1e-12);
    assert(fabs(ring.z-s.contact.z)>.01);
    record(s.flare);
    record(s.q.w);
}

static void rolling(void)
{
    zb_ball b;
    zb_lane lane;
    assert(zb_build(&solid,&b) && zb_fill(&lane,ZB_FLAT,0));
    zb_state s = {.q.w=1,.velocity.x=5};
    double expected = 10/(7*.2*9.80665);
    for (int i = 0; i < 20000; ++i) {
        assert(zb_step(&b,&s,&lane,1000,.00005));
        double slip = s.velocity.x-b.radius*s.momentum.y/b.inertia[1][1];
        assert(slip > -1e-10);
        if (slip < 1e-10) break;
    }
    assert(fabs(s.time-expected)<1e-4);
    assert(fabs(s.velocity.x-25.0/7)<1e-9);
    record(s.time);
    record(s.velocity.x);
}

static double film(const zb_lane *lane, int start)
{
    double total = 0;
    for (int i = start; i < ZB_ROWS; ++i)
        for (int j = 0; j < ZB_COLS; ++j) total += lane->depth[i][j];
    return total;
}

typedef struct { double diff, flare, breakpoint, hook; } result;

static result shot(zb_shape shape)
{
    zb_ball b;
    zb_lane lane;
    assert(zb_build(&shape,&b) && zb_fill(&lane,ZB_HOUSE,18e-6));
    double initial = film(&lane,0);
    assert(film(&lane,140)==0);
    zb_state s = {.q.w=1,.velocity={7,-.22,0}};
    s.momentum = (zb_vec){-36*b.inertia[0][0],38*b.inertia[1][1],7*b.inertia[2][2]};
    double low = 0, x = 0;
    for (int i = 0; i < 8000 && s.position.x < 18.28; ++i) {
        assert(zb_step(&b,&s,&lane,1000,.0005));
        if (s.position.y < low) {
            low = s.position.y;
            x = s.position.x;
        }
    }
    assert(s.position.x>=18.28 && x>0 && x<18 && s.position.y>low);
    double carried = 0;
    for (int i = 0; i < ZB_TRACK; ++i)
        for (int j = 0; j < ZB_TRACK; ++j) carried += s.oil[i][j];
    assert(film(&lane,140)>0 && carried>0 && film(&lane,0)<initial);
    assert(fabs(initial-film(&lane,0)-carried)<1e-14);
    record(x);
    record(s.flare);
    record(s.position.y-low);
    record(carried);
    return (result){b.differential,s.flare,x,s.position.y-low};
}

static void displaced_contact(void)
{
    zb_shape shape = asymmetric;
    shape.center.x = .004;
    zb_ball b;
    zb_lane lane = {0};
    assert(zb_build(&shape,&b) && b.com.x>0 && b.com.x<.004);
    /* A quarter turn puts the COM in column 16 and contact in column 15. */
    zb_quat q = {.w=sqrt(.5),.v.z=sqrt(.5)};
    zb_state s = {.q=q,.position={.05,b.com.x/2,0},.velocity.x=5};
    double depth = 18e-6, dt = .001;
    lane.depth[0][15] = depth;
    assert(zb_step(&b,&s,&lane,1000,dt));
    assert(fabs(s.velocity.x-(5-zb_mu(depth,5,1000)*9.80665*dt))<1e-12);
    assert(lane.depth[0][15]<depth && lane.depth[0][16]==0);

    /* Present the same wet track bin to a dry row farther down the lane. */
    s.q = q;
    s.position = (zb_vec){.15,b.com.x/2,0};
    assert(zb_step(&b,&s,&lane,1000,dt));
    assert(lane.depth[1][15]>0 && lane.depth[1][16]==0);
}

static void friction_bounds(void)
{
    const double speeds[] = {0,.01,.1,1,5,10,100,1000,1e6};
    for (int d = 0; d <= 100; ++d)
        for (int grit = 100; grit <= 10000; grit += 100)
            for (size_t i = 0; i < sizeof speeds/sizeof speeds[0]; ++i) {
                double mu = zb_mu(.002*d/100,speeds[i],grit);
                assert(mu>=0 && mu<=.65);
            }
    assert(zb_mu(.002,1e6,10000)==.65);
}

static void patterns(void)
{
    zb_lane lane;
    assert(zb_fill(&lane,ZB_FLAT,1e-5));
    assert(lane.depth[0][0]==lane.depth[0][16]);
    assert(zb_fill(&lane,ZB_REVERSE,1e-5));
    assert(lane.depth[0][0]>lane.depth[0][16]);
    assert(zb_fill(&lane,ZB_HOUSE,1e-5));
    assert(lane.depth[0][0]<lane.depth[0][16]);
    assert(zb_mu(1e-5,3,1000)<zb_mu(1e-5,1,1000));
    assert(zb_mu(1e-5,3,500)>zb_mu(1e-5,3,2000));
    zb_shape round = asymmetric;
    round.axes = (zb_vec){.05,.05,.05};
    result a = shot(round), b = shot(asymmetric);
    assert(b.diff>a.diff && b.flare>a.flare);
    assert(b.breakpoint>a.breakpoint && b.hook>a.hook);
}

static void dissipation(void)
{
    zb_shape shape = {.radius=.1,.inner=.09999,.density=1,
                      .axes={.07,.008,.008},.core_mass=1};
    zb_ball b;
    zb_lane lane;
    zb_state s = {.q.w=1,.position.x=.5,.velocity={.15,.15,0}};
    assert(zb_build(&shape,&b) && zb_fill(&lane,ZB_FLAT,0));
    double before = zb_energy(&b,&s);
    assert(zb_step(&b,&s,&lane,1000,.005));
    assert(zb_energy(&b,&s)<before);
}

static void guards(void)
{
    union { zb_shape shape; zb_ball ball; zb_state state; zb_lane lane; } u = {.shape=solid};
    assert(!zb_build(&u.shape,&u.ball));
    assert(!zb_build(NULL,&u.ball) && !zb_build(&solid,NULL));
    zb_shape bad = solid;
    bad.density = DBL_MAX;
    assert(!zb_build(&bad,&u.ball));
    bad = asymmetric;
    bad.axes.x = NAN;
    assert(!zb_build(&bad,&u.ball));
    assert(!zb_fill(NULL,ZB_HOUSE,0) && !zb_fill(&u.lane,ZB_HOUSE,NAN));
    assert(isnan(zb_mu(NAN,0,1000)));
    zb_ball b;
    assert(zb_build(&solid,&b));
    zb_state s = {.q.w=1};
    assert(!zb_step(&b,&u.state,&u.lane,1000,.001));
    assert(!zb_step(NULL,&s,NULL,1000,.001));
    assert(!zb_step(&b,NULL,NULL,1000,.001));
    assert(!zb_step(&b,&s,NULL,1000,DBL_MAX));
    s.momentum.x = DBL_MAX;
    assert(!zb_step(&b,&s,NULL,1000,.001));
    s.momentum.x = NAN;
    assert(isnan(zb_energy(&b,&s)));
    assert(!zb_step(&b,&s,NULL,1000,.001) && s.time==0);
}

int main(void)
{
    inertia();
    precession();
    rolling();
    displaced_contact();
    friction_bounds();
    patterns();
    dissipation();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
