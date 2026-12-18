/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskyatmos/zskyatmos.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zsky_tables table;
static const zsky_vec up = {0,0,1}, down = {0,0,-1}, east = {1,0,0};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(zsky_rgb v)
{
    for (int i=0; i<3; ++i) {
        assert(v.c[i]>=0 && v.c[i]<100);
        uint64_t q = (uint64_t)llround(v.c[i]*1e9);
        digest = (digest ^ q)*UINT64_C(1099511628211);
    }
}

static void optics(void)
{
    zsky_rgb prev = {{1,1,1}}, t;
    for (int j=100; j>=0; --j) {
        assert(zsky_sun(&table,0,j/100.0,&t));
        for (int i=0; i<3; ++i) assert(t.c[i]>0 && t.c[i]<prev.c[i]);
        record(t);
        prev = t;
    }
    assert(zsky_sun(&table,0,sin(2*acos(-1)/180),&t));
    assert(t.c[0]>t.c[1] && t.c[1]>t.c[2]);
    assert(zsky_sun(&table,0,-0.001,&t));
    for (int i=0; i<3; ++i) assert(t.c[i]==0);
    zsky_result sky;
    assert(zsky_view(&table,0,up,up,3e6,true,&sky));
    assert(sky.light.c[2]>sky.light.c[1] && sky.light.c[1]>sky.light.c[0]);
    record(sky.light);
}

static void vertical(void)
{
    const double ray[] = {0.005802,0.013558,0.033100};
    const double ozone[] = {0.000650,0.001881,0.000085};
    zsky_rgb t;
    assert(zsky_sun(&table,0,1,&t));
    for (int i=0; i<3; ++i) {
        double depth = ray[i]*8*(1-exp(-12.5))+0.004440*1.2+15*ozone[i];
        assert(fabs(t.c[i]-exp(-depth))<1e-5);
    }
    assert(zsky_sun(&table,100000,0,&t));
    for (int i=0; i<3; ++i) assert(t.c[i]==1);
}

static void composition(double mu)
{
    const double r = 6360000, split = 17000;
    double rb = sqrt(r*r+split*(2*r*mu+split));
    zsky_rgb ab,bc,ac;
    assert(zsky_segment(0,mu,split,&ab));
    assert(zsky_segment(rb-r,(r*mu+split)/rb,100000-split,&bc));
    assert(zsky_segment(0,mu,100000,&ac));
    for (int i=0; i<3; ++i) {
        assert(ac.c[i]>0 && ac.c[i]<ab.c[i]);
        assert(fabs(ac.c[i]-ab.c[i]*bc.c[i])<1e-4);
    }
    record(ac);
}

static void twilight(void)
{
    zsky_vec sun = {0,1,-0.035};
    zsky_result a,b;
    assert(zsky_view(&table,0,east,sun,3e6,false,&a));
    assert(zsky_view(&table,0,east,sun,3e6,true,&b));
    for (int i=0; i<3; ++i) {
        assert(b.light.c[i]>a.light.c[i] && b.light.c[i]<1-b.transmission.c[i]);
        assert(a.transmission.c[i]==b.transmission.c[i]);
    }
    record(a.light);
    record(b.light);
}

static void flight(void)
{
    zsky_result s;
    assert(zsky_view(&table,30000,down,up,12000,true,&s));
    assert(s.path_m==12000 && !s.ground && s.light.c[0]>0);
    record(s.light);
    assert(zsky_view(&table,400000,down,up,1e6,true,&s));
    assert(s.ground && s.path_m==100000 && s.transmission.c[2]<1);
    record(s.light);
    assert(zsky_view(&table,1e8,up,up,1e6,true,&s));
    assert(s.path_m==0 && s.light.c[0]==0 && s.transmission.c[1]==1);
    assert(zsky_view(&table,100000,up,up,1e6,true,&s));
    assert(s.path_m==0 && s.light.c[0]==0 && s.transmission.c[1]==1);
    assert(zsky_view(&table,0,down,up,1e6,true,&s));
    assert(s.path_m==0 && s.ground);
    double edge = -sqrt(100.0*12820)/6460;
    zsky_rgb t;
    assert(zsky_sun(&table,100000,edge-1e-8,&t) && t.c[0]==0);
    assert(zsky_sun(&table,100000,edge+1e-8,&t) && t.c[0]>0 && t.c[0]<1);
}

static void guards(void)
{
    zsky_result s;
    zsky_vec zero = {0}, huge = {DBL_MAX,DBL_MAX,1};
    assert(!zsky_build(NULL,sizeof table));
    assert(!zsky_build(&table,sizeof table-1));
    assert(!zsky_view(NULL,0,up,up,1,true,&s));
    assert(!zsky_view(&table,-1,up,up,1,true,&s));
    assert(!zsky_view(&table,DBL_MAX,up,up,1,true,&s));
    assert(!zsky_view(&table,0,zero,up,1,true,&s));
    assert(!zsky_view(&table,0,up,zero,1,true,&s));
    assert(!zsky_view(&table,0,huge,up,1,true,&s));
    assert(!zsky_view(&table,0,up,up,NAN,true,&s));
    assert(!zsky_view(&table,0,up,up,1,true,NULL));
    assert(!zsky_sun(&table,0,1,&table.trans[0][0]));
    assert(!zsky_sun(&table,NAN,0,&s.light));
    assert(!zsky_segment(0,1,DBL_MAX,&s.light));
    assert(!zsky_segment(0,1.01,1,&s.light));
}

int main(void)
{
    assert(zsky_build(&table,sizeof table));
    guards();
    optics();
    vertical();
    composition(0);
    composition(0.35);
    composition(1);
    twilight();
    flight();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
