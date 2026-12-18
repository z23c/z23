/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zheightmap/zheightmap.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void check(double actual, double expected)
{
    assert(fabs(actual-expected) < 1e-10);
    uint64_t bits = (uint64_t)llround(actual*1e6);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static double field(double x, double z, double k)
{
    return 1.25*x*x-0.75*x*z+0.375*z*z-2*x+3*z-7+
           k*(x*x*x-2*z*z*z+x*z*z);
}

static void analytical(zh_grid *g, double x, double z, double k)
{
    double a = 2.5*x-0.75*z-2+k*(3*x*x+z*z);
    double b = -0.75*x+0.75*z+3+k*(2*x*z-6*z*z);
    double u = 2.5+6*k*x, v = -0.75+2*k*z, w = 0.75+k*(2*x-12*z);
    double s = a*a+b*b, l = sqrt(1+s);
    zh_surface r;
    assert(zh_eval(g,x,z,&r));
    check(r.height,field(x,z,k));
    check(r.dx,a);
    check(r.dz,b);
    check(r.xx,u);
    check(r.xz,v);
    check(r.zz,w);
    check(r.nx,-a/l);
    check(r.ny,1/l);
    check(r.nz,-b/l);
    check(r.slope,atan(sqrt(s)));
    check(r.gaussian,(u*w-v*v)/((1+s)*(1+s)));
    check(r.mean,((1+b*b)*u-2*a*b*v+(1+a*a)*w)/(2*l*l*l));
    check(r.profile,-(u*a*a+2*v*a*b+w*b*b)/(s*l*l*l));
    check(r.planform,-(u*b*b-2*v*a*b+w*a*a)/(s*sqrt(s)));
}

static void polynomials(void)
{
    zh_grid g;
    double h[42], m[50];
    for (int mode = 0; mode <= 1; ++mode) {
        double k = mode/8.0;
        for (int i = 0; i < 42; ++i) h[i] = field(i%7,i/7,k);
        assert(zh_build(&g,7,6,mode,h,42,m,50));
        for (int j = 0; j <= 20; ++j)
            for (int i = 0; i <= 24; ++i) analytical(&g,i/4.0,j/4.0,k);
    }
}

static void rays(void)
{
    double h[35], m[40];
    zh_grid g;
    zh_hit r;
    for (int i = 0; i < 35; ++i) h[i] = 2*(i%7)-(i/7)+1;
    assert(zh_build(&g,7,5,ZH_CATMULL,h,35,m,40));
    zh_point o = {-1,9,1}, d = {1,-2,0.5};
    assert(zh_ray(&g,o,d,6,&r) == ZH_HIT);
    check(r.t,22.0/7);
    check(r.point.x,15.0/7);
    check(r.point.z,18.0/7);
    check(r.point.y,19.0/7);
    assert(zh_ray(&g,o,d,3,&r) == ZH_MISS);
    for (int i = 0; i < 35; ++i) {
        double x = i%7-3.25, z = i/7-2.0;
        h[i] = 9-x*x-z*z;
    }
    assert(zh_build(&g,7,5,ZH_CATMULL,h,35,m,40));
    assert(m[zh_capacity(7,5)-1] >= 9);
    d = (zh_point){1,0,0};
    for (int i = 0; i < 16; ++i) {
        double y = 9-i*0.001;
        assert(zh_ray(&g,(zh_point){0,y,2},d,6,&r) == ZH_HIT);
        check(r.t,3.25-sqrt(9-y));
        check(r.point.y,y);
        check(r.point.x,r.t);
    }
    assert(zh_ray(&g,(zh_point){6,9,2},(zh_point){-1,0,0},6,&r) == ZH_HIT);
    check(r.t,2.75);
    assert(zh_ray(&g,(zh_point){0,9.001,2},d,6,&r) == ZH_MISS);
    assert(zh_ray(&g,(zh_point){3.25,10,2},(zh_point){0,-1,0},1,&r) == ZH_HIT);
    check(r.t,1);
    assert(zh_ray(&g,(zh_point){3.25,10,2},(zh_point){0,-1,0},1e60,&r) == ZH_HIT);
    check(r.t,1);
}

static void ridge(void)
{
    double h[14] = {0,0,0,4,0,0,0, 0,0,0,4,0,0,0}, m[12], a[14];
    zh_grid g;
    assert(zh_build(&g,7,2,ZH_CATMULL,h,14,m,12));
    assert(zh_horizon(&g,0,a,14));
    assert(a[0] >= atan(4.0/3));
    for (int i = 0; i < 7; ++i) {
        check(a[i],a[i+7]);
        assert(zh_shadow(a[i],0.7) == (i < 3));
        assert(!zh_shadow(a[i],a[i]));
        assert(!zh_shadow(a[i],1.55));
    }
    assert(zh_horizon(&g,acos(-1),a,14));
    assert(zh_shadow(a[5],0.7));
    assert(!zh_shadow(a[1],0.7));
    check(zh_sky_view((double[]){0,acos(0),-0.5,atan(1)},4),0.625);
    assert(isnan(zh_sky_view(NULL,0)));
}

static void guards(void)
{
    double h[4] = {0,1,2,3}, m[4], a[4];
    zh_grid g;
    assert(!zh_capacity(0,3));
    assert(!zh_capacity(3,1));
    assert(!zh_capacity(SIZE_MAX,SIZE_MAX));
    assert(!zh_capacity(UINT32_MAX,UINT32_MAX));
    assert(zh_capacity(2,2) == 1);
    assert(!zh_build(NULL,2,2,ZH_CATMULL,h,4,m,1));
    assert(!zh_build(&g,2,2,ZH_CATMULL,NULL,4,m,1));
    assert(!zh_build(&g,2,2,ZH_CATMULL,h,3,m,1));
    assert(!zh_build(&g,2,2,ZH_CATMULL,h,4,m,0));
    assert(!zh_build(&g,2,2,ZH_CATMULL,h,4,h+2,1));
    h[0] = NAN;
    assert(!zh_build(&g,2,2,ZH_CATMULL,h,4,m,1));
    h[0] = 1e308;
    assert(!zh_build(&g,2,2,ZH_CATMULL,h,4,m,1));
    h[0] = 0;
    assert(zh_build(&g,2,2,ZH_CATMULL,h,4,m,1));
    assert(!zh_horizon(&g,0,h,4));
    assert(!zh_horizon(&g,0,m,4));
    assert(!zh_horizon(&g,0,a,3));
    assert(!zh_horizon(&g,NAN,a,4));
}

static void ground(void)
{
    double h[4] = {0,1,2,3}, m[1];
    zh_grid g;
    zh_surface r;
    zh_point p = {-2,99,5}, d = {0,0,0};
    zh_hit hit;
    bool walk;
    assert(zh_build(&g,2,2,ZH_CATMULL,h,4,m,1));
    assert(!zh_eval(&g,NAN,0,&r));
    assert(!zh_eval(&g,0,0,NULL));
    assert(zh_eval(&g,0.5,0.5,&r));
    check(r.height,1.5);
    assert(zh_ground(&g,&p,0.5,&walk));
    assert(!walk);
    check(p.x,0);
    check(p.z,1);
    check(p.y,2);
    assert(zh_ground(&g,&p,r.slope,&walk) && walk);
    assert(!zh_ground(&g,&p,NAN,&walk));
    assert(zh_ray(&g,p,d,1,&hit) == ZH_INVALID);
    d.x = NAN;
    assert(zh_ray(&g,p,d,1,&hit) == ZH_INVALID);
    assert(zh_ray(&g,p,p,INFINITY,&hit) == ZH_INVALID);
}

static void clearance(void)
{
    double h[6] = {0,0,2e18,0,0,2e18}, m[3];
    zh_grid g;
    zh_hit hit;
    assert(zh_build(&g,3,2,ZH_CATMULL,h,6,m,3));
    assert(zh_ray(&g,(zh_point){0,1,0},(zh_point){1,0,0},1,&hit) == ZH_MISS);
}

static void diagonal(void)
{
    double h[16], m[14];
    zh_grid g;
    zh_hit r;
    for (int i = 0; i < 16; ++i) {
        double a = (i%4)*(i/4);
        h[i] = a*a*a;
    }
    assert(zh_build(&g,4,4,ZH_CUBIC,h,16,m,14));
    for (int j = 1; j <= 24; ++j) {
        double t = j/8.0, u = t*t*t;
        zh_point o = {0,u*u,0}, d = {1,0,1};
        assert(zh_ray(&g,o,d,3,&r) == ZH_HIT);
        check(r.t,t);
    }
    assert(zh_horizon(&g,atan(1),h,16) == false);
    double angles[16];
    assert(zh_horizon(&g,atan(1),angles,16));
    check(angles[0],atan(729/(3*sqrt(2))));
}

int main(void)
{
    polynomials();
    rays();
    ridge();
    guards();
    ground();
    clearance();
    diagonal();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
