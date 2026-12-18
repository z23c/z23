/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnooker/zsnooker.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest=UINT64_C(14695981039346656037);
static const double r=0.028575;
static const zs_cloth cloth={0.028575,0.2,0.01,6};

static void record(double x)
{
    assert(isfinite(x) && fabs(x)<1e9);
    uint64_t bits=(uint64_t)llround(x*1e8);
    for (int i=0;i<8;i++,bits>>=8)
        digest=(digest ^ (bits & 255))*UINT64_C(1099511628211);
}

static void near(double actual, double expected)
{
    assert(fabs(actual-expected)<1e-9);
    record(actual);
}

static void skid(void)
{
    for (int i=-1;i<=2;i++) {
        zs_ball b={{1,1,r},{2,0,0},{0,2*i/r,30}};
        double t=2*fabs(2.0-2*i)/(7*0.2*9.80665);
        near(zs_skid(b,cloth),t);
        assert(zs_move(&b,cloth,t));
        near(b.v.x,(10+4*i)/7.0);
        near(b.w.y*r,b.v.x);
        near(b.w.z,30-6*t);
        assert(zs_move(&b,cloth,100));
        near(b.v.x,0);
        near(b.w.z,0);
    }
}

static void impacts(zs_table table)
{
    zs_ball a={{1,1,r},{2,0,0},{0,0,0}}, b={.p={1+2*r,1,r}};
    assert(zs_hit(&a,&b,r,1,0));
    near(a.v.x,0);
    near(b.v.x,2);
    near(a.v.x+b.v.x,2);
    near(a.v.x*a.v.x+b.v.x*b.v.x,4);
    a.v=(zs_vec){1,0.3,0};
    b.v=(zs_vec){0};
    assert(zs_hit(&a,&b,r,0.9,0.1));
    near(b.v.y,0.3/7);
    near(a.v.y+b.v.y,0.3);
    near(a.w.z,b.w.z);
    a=(zs_ball){{0,0,r},{1,0,0},{0,0,100}};
    b=(zs_ball){.p={2*r,0,r}};
    assert(zs_hit(&a,&b,r,1,0.05));
    near(b.v.y,0.05);
    a=(zs_ball){{0,0,r},{0,0,1},{0,0,0}};
    b=(zs_ball){.p={0,0,3*r}};
    assert(zs_hit(&a,&b,r,1,0));
    near(b.v.z,1);
    a=(zs_ball){{1,0,r},{1,-2,0},{0,0,0}};
    b=a;
    b.w.z=40;
    zs_vec n={0,1,0};
    assert(zs_bank(&a,table,n,0.85,0.2));
    assert(zs_bank(&b,table,n,0.85,0.2));
    assert(b.v.y>0 && b.v.x>0 && b.v.x/b.v.y<a.v.x/a.v.y);
    record(b.v.x);
}

static void masse_momentum(zs_table t)
{
    /* Zero tip mass gives a purely axial cue impulse along (0.8,0,-0.6).
       Only the lateral offset contributes to its moment about the centre. */
    zs_cue cue={2,0,atan2(3,4),0.4,0,0.52,0,0.7};
    zs_ball b={.p={1,1,r}};
    assert(zs_strike(&b,t,cue));
    double inertia=0.4*t.mass*r*r, lever=cue.side*r;
    double j=(1+cue.restitution)*cue.speed /
        (1/cue.cue_mass+1/t.mass+lever*lever/inertia);
    double bed=0.6*j;
    near(t.mass*b.v.x,0.8*j);
    near(t.mass*b.v.y,0);
    near(t.mass*b.v.z,-0.6*j+bed);
    near(inertia*b.w.x,-0.6*j*lever);
    near(inertia*b.w.y,0);
    near(inertia*b.w.z,-0.8*j*lever);
}

static void masse(zs_table t)
{
    zs_ball b={.p={1,1,r}};
    zs_cue cue={2,0,0.65,0.4,0,0.52,0.01,0.7};
    assert(zs_strike(&b,t,cue));
    assert(b.w.z<0 && b.w.x<0 && b.v.y<0);
    double initial=b.v.y/b.v.x, last=0;
    double dt=zs_skid(b,cloth)/10;
    for (int i=0;i<10;i++) {
        assert(zs_move(&b,cloth,dt));
        double bend=b.p.y-1-initial*(b.p.x-1);
        assert(bend>last);
        last=bend;
        record(bend);
    }
}

static void racks(void)
{
    for (int g=0;g<3;g++) {
        zs_layout l;
        zs_table t;
        assert(zs_preset(g,&t) && zs_rack(g,&l) && zs_valid_rack(g,&l));
        assert(t.count==(g==0 ? 22u : g==1 ? 16u : 10u));
        near(t.radius,g==0 ? 0.02625 : r);
        for (unsigned i=0;i<t.count;i++) {
            zs_vec a=l.ball[i].p;
            assert(a.x>=t.radius && a.x<=t.length-t.radius);
            assert(a.y>=t.radius && a.y<=t.width-t.radius);
            record(a.x);
            record(a.y);
            for (unsigned j=0;j<i;j++) {
                zs_vec b=l.ball[j].p;
                assert(hypot(a.x-b.x,a.y-b.y)>=2*t.radius);
            }
        }
        l.ball[1]=l.ball[2];
        assert(!zs_valid_rack(g,&l));
    }
}

static void rules(void)
{
    zs_shot s={1,1,0xfffeu,2,false,false,false};
    assert(zs_legal(ZS_EIGHT,s));
    s.target=0;
    assert(zs_legal(ZS_SNOOKER,s));
    s.remaining=0x3fe;
    assert(zs_legal(ZS_NINE,s));
    s.first=2;
    assert(!zs_legal(ZS_NINE,s));
    s.scratch=true;
    assert(!zs_legal(ZS_EIGHT,s));
    s=(zs_shot){.first=21,.target=21,.remaining=0x3f0000u};
    assert(!zs_legal(ZS_SNOOKER,s));
    s.after_last_red=true;
    assert(zs_legal(ZS_SNOOKER,s));
    zs_layout l;
    assert(zs_rack(ZS_EIGHT,&l));
    zs_ball tmp=l.ball[6];
    l.ball[6]=l.ball[2];
    l.ball[2]=tmp;
    assert(zs_valid_rack(ZS_EIGHT,&l));
    l.ball[2]=l.ball[9];
    l.ball[9]=tmp;
    assert(!zs_valid_rack(ZS_EIGHT,&l));
}

static void events(zs_table t)
{
    zs_layout l={.live=3};
    l.ball[0]=(zs_ball){{1,0.5,r},{3,0,0},{0,0,0}};
    l.ball[1].p=(zs_vec){1.1+2*r,0.5,r};
    zs_event e;
    assert(zs_next(&l,ZS_NINE,1,&e) && e.kind==ZS_PAIR);
    near(e.time,0.2/(3+sqrt(9-0.4*9.80665*0.1)));
    near(l.ball[1].p.x-l.ball[0].p.x,2*r);
    l.live=1;
    l.ball[0]=(zs_ball){{1,0.1,r},{0,-3,0},{0,0,0}};
    assert(zs_next(&l,ZS_NINE,1,&e) && e.kind==ZS_RAIL);
    near(l.ball[0].p.y,sqrt(r*r-(t.nose-r)*(t.nose-r)));
    assert(l.ball[0].v.y>0);
    l.ball[0]=(zs_ball){{1.27,0.10,r},{0,-3,0},{0,0,0}};
    assert(zs_next(&l,ZS_NINE,1,&e) && e.kind==ZS_DROP && !l.live);
    near(l.ball[0].p.y,t.drop);
    l.live=1;
    l.ball[0]=(zs_ball){{1.324,0.10,r},{0,-3,0},{0,0,0}};
    assert(zs_next(&l,ZS_NINE,1,&e) && e.kind==ZS_JAW);
    record(e.time);
    l.ball[0]=(zs_ball){.p={1,0.5,r+0.1}};
    assert(zs_next(&l,ZS_NINE,1,&e) && e.kind==ZS_PHASE);
    near(e.time,sqrt(0.2/9.80665));
    near(l.ball[0].p.z,r);
    l.ball[0].w.z=-12;
    assert(zs_next(&l,ZS_NINE,3,&e) && e.kind==ZS_PHASE);
    near(e.time,2);
    near(l.ball[0].w.z,0);
}

static void guards(zs_table t)
{
    zs_ball a={.p={1,1,r}}, b=a;
    assert(!zs_hit(&a,&a,r,1,0) && !zs_hit(NULL,&b,r,1,0));
    assert(!zs_hit(&a,&b,r,NAN,0) && !zs_move(NULL,cloth,1));
    assert(!zs_move(&a,cloth,DBL_MAX) && !zs_move(&a,cloth,NAN));
    a.v.x=DBL_MAX;
    assert(!zs_move(&a,cloth,1));
    assert(!zs_strike(&b,t,(zs_cue){.speed=INFINITY}));
    assert(!zs_rack(ZS_NINE,NULL) && !zs_valid_rack(ZS_EIGHT,NULL));
    assert(!zs_preset((zs_game)99,&t));
    assert(!zs_legal(ZS_NINE,(zs_shot){.first=UINT32_MAX}));
    zs_layout l={.live=1};
    l.ball[0]=b;
    assert(!zs_next(&l,ZS_NINE,1,(zs_event *)(void *)&l));
    assert(!zs_next(&l,ZS_NINE,NAN,NULL));
    near(l.ball[0].p.x,1);
}

int main(void)
{
    zs_table t;
    assert(zs_preset(ZS_NINE,&t));
    skid();
    impacts(t);
    masse_momentum(t);
    masse(t);
    racks();
    rules();
    events(t);
    guards(t);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
