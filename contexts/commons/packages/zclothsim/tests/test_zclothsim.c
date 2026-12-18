/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclothsim/zclothsim.h"
#include <inttypes.h>
#include <stdio.h>
#include <float.h>
#include <math.h>
#undef NDEBUG
#include <assert.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t bits = (uint64_t)llround(1e7*x);
    for (unsigned i=0; i<8; ++i) {
        digest = (digest ^ (bits&255))*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static double strip(size_t kind)
{
    zc_cloth s = {.points=4,.links=3,.gravity={0,-9.81,0},.damping=14,
                  .compliance={0.001,0.002,0.005,0}};
    for (size_t i=1; i<=3; ++i) {
        s.point[i].p.y = -(double)i;
        s.point[i].inv_mass = 1;
        s.link[i-1] = (zc_link){i-1,i,kind,1,0};
    }
    for (int i=0; i<360; ++i) assert(zc_step(&s,1.0/60,2,8));
    assert(s.point[0].p.y==0);
    for (size_t i=0; i<3; ++i) {
        double extra = s.point[i].p.y-s.point[i+1].p.y-1;
        assert(fabs(extra-(3-i)*9.81*s.compliance[kind])<1e-4);
        record(extra);
    }
    return -s.point[3].p.y-3;
}

static zc_angle measure(const zc_vec *p)
{
    return zc_dihedral(p[0],p[1],p[2],p[3]);
}

static double *component(zc_vec *p, int j)
{
    if (j==0) return &p->x;
    if (j==1) return &p->y;
    return &p->z;
}

static void gradient(void)
{
    zc_vec p[] = {{0.2,0.4,-0.1},{1.3,-0.1,0.6},{0.5,1,0.3},{1,-1,1.7}};
    zc_angle a = measure(p);
    assert(a.valid);
    for (int i=0; i<4; ++i) {
        for (int j=0; j<3; ++j) {
            double *x = component(&p[i],j), saved = *x;
            *x = saved+1e-6;
            double plus = measure(p).angle;
            *x = saved-1e-6;
            double minus = measure(p).angle;
            *x = saved;
            double g = *component(&a.gradient[i],j);
            assert(fabs((plus-minus)/2e-6-g)<1e-6);
            record(g);
        }
    }
}

static void flap(void)
{
    zc_cloth s = {
        .points=4, .folds=1, .damping=1e6,
        .point={{.inv_mass=0},{.p={1,0,0}},{.p={0,1,0}},
                {.p={0,-1,0},.inv_mass=1}},
        .fold={{{0,1,2,3},0.9,0.0001,0}}
    };
    double last = 0.9;
    for (int i=0; i<24; ++i) {
        assert(zc_step(&s,0.01,1,5));
        zc_vec p = s.point[3].p;
        double angle = atan2(-p.z,-p.y);
        double error = fabs(angle-0.9);
        assert(error<last);
        last = error;
        record(angle);
    }
    assert(last<1e-6);
}

static void sheets(void)
{
    zc_cloth s = {
        .points=8, .faces=4, .thickness=0.1, .gravity={0,0,-1}, .damping=1e6,
        .face={{0,1,2},{1,2,3},{4,5,6},{5,6,7}}
    };
    for (int i=0; i<8; ++i) {
        s.point[i].p = (zc_vec){(i%2)-0.5,((i/2)%2)-0.5,i>=4 ? 0.01 : 0};
        s.point[i].inv_mass = i>=4;
    }
    for (int k=0; k<100; ++k) {
        assert(zc_step(&s,0.01,1,4));
        assert(fabs(s.point[4].p.z-s.thickness)<1e-12);
        for (int i=4; i<8; ++i)
            for (int j=0; j<4; ++j)
                assert(s.point[i].p.z-s.point[j].p.z>=s.thickness-1e-5);
    }
    record(s.point[4].p.z);
}

static void contacts(void)
{
    zc_cloth s = {.points=2,.thickness=1,.friction=0.25};
    s.point[1]=(zc_point){{-0.3,0,0.8},{3,0,0},1};
    assert(zc_step(&s,0.1,1,1));
    assert(fabs(s.point[1].p.x+0.05)<1e-12);
    assert(fabs(s.point[1].p.z-1)<1e-12);
    s.point[1]=(zc_point){.inv_mass=1};
    assert(zc_step(&s,0.1,1,1));
    assert(s.point[1].p.z==1);
    s.points=3;
    s.friction=0;
    s.point[0].inv_mass=1;
    s.point[1]=(zc_point){.p={0.1,0,0},.inv_mass=1};
    s.point[2]=(zc_point){.p={-1.4,0,0},.inv_mass=1};
    assert(zc_step(&s,0.1,1,1));
    assert(fabs(s.point[2].p.x+1.425)<1e-12);
}

static void sewing(void)
{
    zc_cloth s = {.points=2,.links=1,.link={{0,1,ZC_SEAM,0,0}}};
    s.point[1]=(zc_point){.p={2,0,0},.inv_mass=1};
    s.compliance[ZC_SEAM]=0.01;
    assert(zc_step(&s,0.1,1,8));
    assert(fabs(s.point[1].p.x-1)<1e-12);
    assert(fabs(s.link[0].lambda+1)<1e-12);
    s.point[1].v.x=0;
    s.compliance[ZC_SEAM]=0;
    assert(zc_step(&s,0.1,1,8));
    assert(s.point[1].p.x==0);
}

static void wind(void)
{
    zc_cloth s = {.points=3,.faces=1,.face={{0,1,2}},.wind={1,0,1},.lift=1};
    s.point[1].p.x=1;
    s.point[2]=(zc_point){.p={0,1,0},.inv_mass=1};
    assert(zc_step(&s,0.1,1,1));
    zc_vec v = s.point[2].v;
    assert(v.z>0 && fabs(v.x+v.z)<1e-12);
    s.point[2]=(zc_point){.p={0,1,0},.inv_mass=1};
    s.drag=1;
    s.lift=0;
    assert(zc_step(&s,0.1,1,1));
    v = s.point[2].v;
    assert(v.z>0 && fabs(v.x-v.z)<1e-12);
    record(v.z);
}

static void guards(void)
{
    zc_cloth s = {.points=4,.faces=1,.folds=1,.links=1,.face={{0,1,2}},
                  .fold={{{0,1,2,3},1,0,0}},.link={{0,1,ZC_WARP,3,0}}};
    for (int i=0; i<4; ++i) s.point[i].p.x=i;
    assert(!zc_dihedral(s.point[0].p,s.point[1].p,s.point[2].p,s.point[3].p).valid);
    assert(zc_step(&s,0.1,1,2));
    assert(s.point[1].p.x==1 && s.fold[0].lambda==0 && s.link[0].lambda==0);
    assert(!zc_step(NULL,0.1,1,1));
    assert(!zc_step(&s,DBL_MAX,1,1));
    assert(!zc_step(&s,NAN,1,1));
    assert(!zc_step(&s,0.1,0,1));
    assert(!zc_step(&s,0.1,1,0));
    s.points=SIZE_MAX;
    assert(!zc_step(&s,0.1,1,1));
    s.points=4;
    s.fold[0].id[3]=2;
    assert(!zc_step(&s,0.1,1,1));
    s.folds=0;
    s.link[0].a=1;
    assert(!zc_step(&s,0.1,1,1));
    s.links=0;
    s.point[0].p.z=NAN;
    assert(!zc_step(&s,0.1,1,1));
    s.point[0].p.z=DBL_MAX;
    assert(!zc_step(&s,0.1,1,1));
    s.point[0].p.z=100;
    s.thickness=1e-12;
    assert(!zc_step(&s,0.1,1,1));
    assert(s.point[0].p.z==100);
}

int main(void)
{
    double warp = strip(ZC_WARP);
    double weft = strip(ZC_WEFT);
    double bias = strip(ZC_SHEAR);
    assert(bias>weft && weft>warp);
    gradient();
    flap();
    sheets();
    contacts();
    sewing();
    wind();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
