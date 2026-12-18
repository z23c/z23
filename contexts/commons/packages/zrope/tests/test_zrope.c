/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrope/zrope.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static const zr_vec zero = {0,0}, gravity = {0,-9.81};
static const zr_material steel = {2e11, 1e-4, 0.2, 0, 1000, true};

static void record(double x)
{
    digest = (digest ^ (uint64_t)llround(x*1e7)) * UINT64_C(1099511628211);
}

static void catenary(void)
{
    zr_vec p[65];
    zr_curve c;
    for (int h = -3; h <= 3; ++h) {
        assert(zr_catenary((zr_vec){-2,0}, (zr_vec){6,h}, 10, 65, p, 65, &c));
        assert(p[0].x == -2 && p[64].x == 6 && p[64].y == h);
        double start = sinh((-2-c.x0)/c.a);
        for (int i = 0; i <= 64; ++i) {
            double t = (p[i].x-c.x0)/c.a;
            assert(fabs(p[i].y - (c.a*cosh(t)+c.y0)) < 1e-9);
            assert(fabs(c.a*(sinh(t)-start) - 10.0*i/64) < 1e-9);
            record(p[i].y);
        }
    }
}

static void traction(void)
{
    double t;
    for (int i = 0; i <= 256; ++i) {
        double theta = 4*acos(-1.0)*i/256;
        assert(zr_capstan(17, 0.32, theta, &t));
        assert(fabs(t/17 - exp(0.32*theta)) < 1e-12);
        record(t);
    }
    assert(zr_pulley(4, 1, &t) && t == 4);
    assert(zr_pulley(4, 0.9, &t) && fabs(t-3.439) < 1e-12);
}

static void hanging(void)
{
    zr_node p[2] = {{.fixed=true, .rest=1}, {.position={0,-1}, .payload=1.9}};
    zr_material m = steel;
    m.inextensible = false;
    for (int i = 0; i < 20; ++i)
        assert(zr_step(p,2,2,m,gravity,0.01,4));
    assert(fabs(p[0].tension - 2*9.81) < 1e-6);
    assert(fabs(-p[1].position.y-1-19.62/(m.young*m.area)) < 1e-12);
    record(p[0].tension);
    m.snap_tension = 19;
    assert(zr_step(p,2,2,m,gravity,0.01,4));
    assert(p[0].broken && p[0].tension == 0);
    assert(zr_step(p,2,2,m,gravity,0.01,4));
    assert(fabs(p[1].velocity.y+0.0981) < 1e-9);
}

static void rod(void)
{
    zr_node p[4] = {{.fixed=true,.rest=1}, {.position={1,0},.rest=1},
                    {.position={2,0},.rest=1}, {.position={3,0},.velocity={0,1}}};
    zr_material m = steel;
    m.rigidity = 100;
    for (int i = 0; i < 100; ++i) {
        assert(zr_step(p,4,4,m,zero,0.01,128));
        if (!i) assert(p[2].position.y > 0);
        for (int j = 0; j < 3; ++j) {
            zr_vec a = p[j].position, b = p[j+1].position;
            assert(!p[j].broken && fabs(hypot(a.x-b.x,a.y-b.y)-1) < 1e-9);
            record(b.y);
        }
    }
}

static void drum(void)
{
    zr_drum d = {1,0};
    zr_node p[2] = {{.fixed=true,.rest=1}, {.position={0,-1},.payload=1.9}};
    for (int i = 0; i < 80; ++i) {
        double last = d.length;
        assert(zr_winch(&d,i < 40 ? -10 : 10,1,0.01,0.001));
        assert(fabs(d.length-last) <= 0.0010000001);
        p[0].rest = d.length;
        assert(zr_step(p,2,2,steel,gravity,0.01,4));
        assert(!p[0].broken && fabs(p[0].tension-19.62) < 2.1);
        if (i == 39) assert(d.length < 0.97);
    }
    assert(d.speed > 0);
    record(d.length);
}

static void guards(void)
{
    zr_vec p[2], end = {1,0};
    zr_curve c;
    assert(!zr_catenary(zero,end,2,2,NULL,2,&c));
    assert(!zr_catenary(zero,end,2,2,p,1,&c));
    assert(!zr_catenary(zero,end,2,2,p,2,(zr_curve *)(void *)p));
    assert(!zr_catenary(zero,end,2,SIZE_MAX,p,SIZE_MAX,&c));
    assert(!zr_catenary(zero,end,1,2,p,2,&c));
    assert(!zr_catenary(zero,end,NAN,2,p,2,&c));
    assert(!zr_catenary(zero,end,1e307,2,p,2,&c));
    double t = 42;
    assert(!zr_capstan(1,1,1,NULL));
    assert(!zr_capstan(DBL_MAX,1,1,&t) && t == 42);
    assert(!zr_pulley(2,NAN,&t));
    zr_drum d = {1,0};
    assert(!zr_winch(&d,-1,1,1,1) && d.length == 1);
    assert(!zr_winch(&d,NAN,1,1,1));
    d = (zr_drum){100,10};
    assert(!zr_winch(&d,10,1,1,1) && d.speed == 10);
}

static void invalid_rod(void)
{
    zr_node p[2] = {{.rest=1},{.position={1,0}}};
    assert(!zr_step(NULL,2,2,steel,gravity,1,1));
    assert(!zr_step(p,1,2,steel,gravity,1,1));
    assert(!zr_step(p,SIZE_MAX,SIZE_MAX,steel,gravity,1,1));
    assert(!zr_step(p,2,2,steel,gravity,DBL_MAX,1));
    p[1].velocity.x = NAN;
    assert(!zr_step(p,2,2,steel,gravity,1,1));
    assert(p[0].position.y == 0);
}

int main(void)
{
    catenary();
    traction();
    hanging();
    rod();
    drum();
    guards();
    invalid_rod();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
