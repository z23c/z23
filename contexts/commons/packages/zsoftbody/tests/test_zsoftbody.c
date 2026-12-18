/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsoftbody/zsoftbody.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t bits = (uint64_t)llround(x*1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static double length(zs_vec a, zs_vec b)
{
    return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z);
}

static void impact(void)
{
    zs_node p[] = {{.x={0,1,0},.inv_mass=1}, {.x={1,1,0},.inv_mass=1},
                   {.x={0,1.4,0},.inv_mass=1}, {.x={0,1,1},.inv_mass=1}};
    zs_rule tet = {.kind=ZS_TET,.id={0,1,2,3},.rest=1.0/6};
    zs_work work[4];
    zs_world w = {.nodes=p,.count=4,.rules=&tet,.constraints=1,.work=work,.capacity=4,
                  .gravity={0,-9.81,0},.ground=true,.friction=0.6,.damping=1};
    bool hit = false;
    for (int i = 0; i < 120; ++i) {
        assert(zs_step(&w,1.0/120,1,100));
        double a = p[1].x.x-p[0].x.x, b = p[1].x.y-p[0].x.y, c = p[1].x.z-p[0].x.z;
        double d = p[2].x.x-p[0].x.x, e = p[2].x.y-p[0].x.y, f = p[2].x.z-p[0].x.z;
        double g = p[3].x.x-p[0].x.x, h = p[3].x.y-p[0].x.y, j = p[3].x.z-p[0].x.z;
        double v = (a*(e*j-f*h)-b*(d*j-f*g)+c*(d*h-e*g))/6;
        assert(fabs(v-tet.rest) < 1e-8);
        for (int k = 0; k < 4; ++k) {
            assert(p[k].x.y >= 0);
            if (p[k].x.y == 0) hit = true;
        }
    }
    assert(hit);
    record(p[2].x.y);
}

static void recovery(void)
{
    zs_node p[] = {{.x={0,0,0}}, {.x={1,0,0}}, {.x={0,1,0}}, {.x={0,0,-1}}};
    zs_rule tet = {.kind=ZS_TET,.id={0,1,2,3},.rest=1.0/6};
    zs_work work[4];
    zs_world w = {.nodes=p,.count=4,.rules=&tet,.constraints=1,.work=work,.capacity=4};
    zs_report e;
    assert(zs_measure(&w,&e) && e.inverted == 1);
    assert(!zs_step(&w,0.1,1,4));
    p[3].inv_mass = 1;
    assert(zs_step(&w,0.1,1,4));
    assert(zs_measure(&w,&e) && !e.inverted);
    assert(fabs(p[3].x.z-1) < 1e-12);
    record(e.kinetic);
}

static void balloon(void)
{
    const double t = (1+sqrt(5))/2;
    const zs_vec x[] = {{-1,t,0},{1,t,0},{-1,-t,0},{1,-t,0},
                        {0,-1,t},{0,1,t},{0,-1,-t},{0,1,-t},
                        {t,0,-1},{t,0,1},{-t,0,-1},{-t,0,1}};
    const zs_face faces[] = {{0,11,5},{0,5,1},{0,1,7},{0,7,10},{0,10,11},
        {1,5,9},{5,11,4},{11,10,2},{10,7,6},{7,1,8},
        {3,9,4},{3,4,2},{3,2,6},{3,6,8},{3,8,9},
        {4,9,5},{2,4,11},{6,2,10},{8,6,7},{9,8,1}};
    zs_rule r = {.kind=ZS_PRESSURE,.rest=10*(3+sqrt(5))/3};
    zs_node p[12];
    zs_work work[12];
    zs_world w = {.nodes=p,.count=12,.rules=&r,.constraints=1,.work=work,.capacity=12,
                  .faces=faces,.triangles=20,.pressure=1,.damping=8};
    for (int i = 0; i < 12; ++i) p[i] = (zs_node){.x=x[i],.inv_mass=1};
    zs_report e;
    assert(zs_measure(&w,&e) && fabs(e.volume-r.rest) < 1e-12);
    for (int k = 1; k <= 5; ++k) {
        double before = e.volume;
        w.pressure = 1+0.2*k;
        for (int j = 0; j < 5; ++j) assert(zs_step(&w,0.02,1,8));
        assert(zs_measure(&w,&e) && e.volume > before);
        assert(fabs(e.volume-w.pressure*r.rest) < 1e-10 && e.kinetic < 1e-18);
        double s = cbrt(w.pressure);
        for (int i = 0; i < 12; ++i) {
            zs_vec goal = {s*x[i].x,s*x[i].y,s*x[i].z};
            assert(length(p[i].x,goal) < 1e-10);
        }
        record(e.volume);
    }
    --w.triangles;
    assert(!zs_step(&w,0.02,1,8));
}

static void cable(void)
{
    zs_node p[9];
    zs_work work[9];
    zs_rule r[15];
    for (int i = 0; i <= 8; ++i) {
        double y = fabs(i-4.0)*0.6;
        p[i] = (zs_node){.x={0.8*i,y,0},.inv_mass=(i != 0 && i != 8)};
    }
    for (size_t i = 0; i < 7; ++i)
        r[i] = (zs_rule){.kind=ZS_BEND,.id={i,i+1,i+2},.compliance=0.1};
    for (size_t i = 0; i < 8; ++i)
        r[i+7] = (zs_rule){.kind=ZS_STRETCH,.id={i,i+1},.rest=1};
    zs_world w = {.nodes=p,.count=9,.work=work,.capacity=9,.rules=r,.constraints=15,
                  .gravity={0,-9.81,0},.damping=6};
    for (int i = 0; i < 480; ++i) {
        assert(zs_step(&w,1.0/60,32,128));
        for (int j = 0; j < 8; ++j) assert(fabs(length(p[j].x,p[j+1].x)-1) < 1e-7);
    }
    zs_report e;
    assert(zs_measure(&w,&e) && e.kinetic < 1e-10);
    assert(p[0].x.y == 2.4 && p[8].x.y == 2.4 && p[4].x.y < 1);
    if (fabs(p[4].x.x-3.2) >= 1e-7) fprintf(stderr,"center %.16g\n",p[4].x.x);
    assert(fabs(p[4].x.x-3.2) < 1e-7 && fabs(r[3].lambda) > 0);
    record(p[4].x.y);
}

static double extension(unsigned steps)
{
    zs_node p[] = {{.x={0,0,0}}, {.x={0,-1,0},.inv_mass=0.5}};
    zs_work work[2];
    zs_rule r = {.kind=ZS_STRETCH,.id={0,1},.rest=1,.compliance=0.01};
    zs_world w = {.nodes=p,.count=2,.work=work,.capacity=2,.rules=&r,.constraints=1,
                  .gravity={0,-10,0},.damping=5};
    for (int i = 0; i < 600; ++i) assert(zs_step(&w,1.0/60,steps,8));
    double dx = -p[1].x.y-1;
    assert(fabs(dx-0.2) < 1e-8);
    double h = 1.0/(60*steps);
    assert(fabs(r.lambda/(h*h)+20) < 1e-6);
    record(dx);
    return dx;
}

static void friction(void)
{
    zs_node p = {.v={3,0,4},.inv_mass=0.5};
    zs_work work;
    zs_world w = {.nodes=&p,.count=1,.work=&work,.capacity=1,
                  .gravity={0,-10,0},.friction=0.5,.ground=true};
    zs_report e;
    assert(zs_measure(&w,&e) && e.kinetic == 25);
    assert(zs_step(&w,0.1,1,4));
    assert(fabs(hypot(p.v.x,p.v.z)-4.5) < 1e-12 && p.x.y == 0);
    w.friction = 5;
    assert(zs_step(&w,0.1,1,4));
    assert(hypot(p.v.x,p.v.z) < 1e-12);
}

static void guards(void)
{
    zs_node p[] = {{.x={0,0,0}}, {.x={0,2,0},.inv_mass=1}};
    zs_work work[2];
    zs_rule r = {.kind=ZS_STRETCH,.id={0,1},.rest=1,.compliance=0.25};
    zs_world w = {.nodes=p,.count=2,.work=work,.capacity=2,.rules=&r,.constraints=1,
                  .gravity={0,-10,0}};
    zs_report e;
    assert(zs_measure(&w,&e) && e.potential == 22);
    assert(!zs_step(NULL,1,1,1));
    assert(!zs_measure(&w,NULL));
    assert(!zs_measure(&w,(zs_report *)(void *)p));
    assert(!zs_step(&w,NAN,1,1));
    assert(!zs_step(&w,DBL_MAX,1,1));
    assert(!zs_step(&w,1,0,1));
    w.capacity = 1;
    assert(!zs_step(&w,1,1,1));
    w.capacity = SIZE_MAX;
    assert(!zs_step(&w,1,1,1));
    w.capacity = 2;
    w.work = (zs_work *)(void *)(p+1);
    assert(!zs_step(&w,1,1,1));
    w.work = work;
    r.id[1] = 2;
    assert(!zs_step(&w,1,1,1));
    r.id[1] = 1;
    p[1].v.x = NAN;
    assert(!zs_step(&w,1,1,1));
    p[1].v.x = DBL_MAX;
    assert(!zs_step(&w,2,1,1));
    assert(p[1].x.y == 2 && p[1].x.x == 0);
}

int main(void)
{
    impact();
    recovery();
    balloon();
    cable();
    double one = extension(1);
    double two = extension(2);
    assert(fabs(one-two) < 0.02*one);
    friction();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
