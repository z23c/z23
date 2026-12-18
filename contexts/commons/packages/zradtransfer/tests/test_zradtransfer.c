/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zradtransfer/zradtransfer.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zr_patch wall(zr_vec a, zr_vec b, zr_vec c, zr_vec d)
{
    return (zr_patch){4,{a,b,c,d},{1,2,3},{.65,.65,.65}};
}

static void cube(zr_patch *p)
{
    zr_vec o={0}, x={1,0,0}, y={0,1,0}, z={0,0,1};
    zr_vec xy={1,1,0}, xz={1,0,1}, yz={0,1,1}, xyz={1,1,1};
    p[0]=wall(o,x,xy,y);
    p[1]=wall(z,yz,xyz,xz);
    p[2]=wall(o,y,yz,z);
    p[3]=wall(x,xz,xyz,xy);
    p[4]=wall(o,z,xz,x);
    p[5]=wall(y,xy,xyz,yz);
}

static void energy(zr_report r)
{
    for (int c=0;c<3;c++)
        assert(fabs(r.emitted[c]-r.absorbed[c]-r.escaped[c])<1e-10);
}

static void uniform(zr_scene s)
{
    for (size_t i=0;i<s.n;i++) {
        double sum=0;
        for (size_t j=0;j<s.n;j++) {
            double f=s.f[i*s.n+j];
            assert(f>=0);
            assert(fabs(s.state[i].area*f-s.state[j].area*s.f[j*s.n+i])<1e-12);
            sum+=f;
        }
        assert(sum<=1 && 1-sum<1e-5);
    }
    assert(fabs(s.f[1]-.19982489569838746)<1e-13);
    zr_report r;
    for (int m=0;m<2;m++) {
        assert(zr_solve(s,m,2000,1e-13,&r)==ZR_OK);
        assert(r.residual<=1e-13);
        energy(r);
        for (size_t i=0;i<s.n;i++)
            for (int c=0;c<3;c++)
                assert(fabs(s.state[i].b[c]-(c+1)/.35)<1e-9);
    }
}

static void paint(zr_patch *p)
{
    for (int i=0;i<6;i++)
        for (int c=0;c<3;c++) {
            p[i].emission[c]=i==1 ? 2 : 0;
            if (i==2 || i==3) p[i].rho[c]=c==i-2 ? .85 : .05;
        }
}

static void check_first(zr_scene s)
{
    zr_report r;
    assert(zr_solve(s,ZR_SHOOT,1,1e-13,&r)==ZR_LIMIT);
    assert(r.steps==1 && r.first_shot==1 && r.ambient[0]>0);
}

static uint64_t colored(zr_scene s, zr_patch *p)
{
    paint(p);
    zr_report r;
    check_first(s);
    assert(zr_solve(s,ZR_SWEEP,500,1e-13,&r)==ZR_OK);
    energy(r);
    double ref[6][3];
    for (int i=0;i<6;i++)
        for (int c=0;c<3;c++) ref[i][c]=s.state[i].b[c];
    assert(ref[0][0]>ref[0][2]+.01 && ref[0][1]>ref[0][2]+.01);
    assert(ref[2][0]>ref[2][1] && ref[3][1]>ref[3][0]);
    assert(zr_solve(s,ZR_SHOOT,2000,1e-13,&r)==ZR_OK);
    energy(r);
    uint64_t hash=UINT64_C(14695981039346656037);
    for (int i=0;i<6;i++)
        for (int c=0;c<3;c++) {
            assert(fabs(ref[i][c]-s.state[i].b[c])<1e-7);
            hash=(hash^(uint64_t)llround(ref[i][c]*1e9))*UINT64_C(1099511628211);
        }
    return hash;
}

static bool block(size_t i, size_t j, void *ctx)
{
    assert(i==0 && j==1);
    ++*(int *)ctx;
    return false;
}

static void open_pair(zr_scene s, zr_patch *p)
{
    cube(p);
    s.n=2;
    p[1].count=3;
    p[1].emission[0]=2;
    assert(zr_build(s,NULL,NULL)==ZR_OK);
    assert(fabs(s.f[1]-.09991244784919373)<1e-13);
    assert(s.f[2]==2*s.f[1]);
    zr_report r;
    assert(zr_solve(s,ZR_SHOOT,500,1e-13,&r)==ZR_OK);
    assert(r.first_shot==0 && r.escaped[0]>0 && r.absorbed[0]>0);
    energy(r);
}

static void occluded(zr_scene s, zr_patch *p)
{
    s.n=2;
    zr_report r;
    int calls=0;
    assert(zr_build(s,block,&calls)==ZR_OK);
    assert(calls==1 && s.f[1]==0 && s.f[2]==0);
    assert(zr_solve(s,ZR_SWEEP,0,0,&r)==ZR_OK);
    assert(r.escaped[0]==r.emitted[0]);
    p[1]=p[0];
    assert(zr_build(s,NULL,NULL)==ZR_OK && s.f[1]==0);
}

static void close_gap(zr_scene s, zr_patch *p)
{
    cube(p);
    s.n=2;
    double x=10000, h=hypot(1,x);
    for (int i=0;i<4;i++) p[1].v[i].z=1/x;
    double expected=2/(acos(-1)*x*x)*(log((1+x*x)/sqrt(1+2*x*x))
        +2*x*h*atan(x/h)-2*x*atan(x));
    assert(zr_build(s,NULL,NULL)==ZR_OK);
    assert(fabs(s.f[1]-expected)<1e-12);
}

static void reflectance_bounds(zr_scene s, zr_patch *p)
{
    zr_report r;
    cube(p);
    p[0].rho[1]=nextafter(1.0,0.0);
    assert(zr_build(s,NULL,NULL)==ZR_OK);
    p[0].rho[1]=1.0;
    assert(zr_solve(s,ZR_SWEEP,1,0,&r)==ZR_INVALID);
    assert(zr_build(s,NULL,NULL)==ZR_INVALID);
}

static void guards(zr_scene s, zr_patch *p)
{
    zr_report r;
    cube(p);
    assert(zr_build((zr_scene){0},NULL,NULL)==ZR_INVALID);
    zr_scene bad=s;
    bad.n=SIZE_MAX;
    assert(zr_build(bad,NULL,NULL)==ZR_INVALID);
    bad=s;
    bad.states--;
    assert(zr_build(bad,NULL,NULL)==ZR_INVALID);
    bad=s;
    bad.factors--;
    assert(zr_build(bad,NULL,NULL)==ZR_INVALID);
    bad=s;
    bad.f=&s.state[0].b[1];
    assert(zr_build(bad,NULL,NULL)==ZR_INVALID);
    p[0].rho[1]=NAN;
    assert(zr_build(s,NULL,NULL)==ZR_INVALID);
    cube(p);
    p[1].v[2]=p[1].v[0];
    assert(zr_build(s,NULL,NULL)==ZR_INVALID);
    cube(p);
    p[1].v[2].x=DBL_MAX;
    assert(zr_build(s,NULL,NULL)==ZR_INVALID);
    cube(p);
    assert(zr_build(s,NULL,NULL)==ZR_OK);
    assert(zr_solve(s,ZR_SWEEP,1,0,NULL)==ZR_INVALID);
    assert(zr_solve(s,ZR_SWEEP,1,NAN,&r)==ZR_INVALID);
    assert(zr_solve(s,ZR_SWEEP,1,0,(zr_report *)(void *)s.f)==ZR_INVALID);
    p[1].emission[0]=p[2].emission[0]=DBL_MAX;
    assert(zr_solve(s,ZR_SWEEP,1,0,&r)==ZR_RANGE);
    s.f[2]=NAN;
    assert(zr_solve(s,ZR_SHOOT,1,0,&r)==ZR_INVALID);
}

int main(void)
{
    zr_patch p[6];
    zr_state state[6];
    double f[36];
    zr_scene s={p,6,f,36,state,6};
    cube(p);
    assert(zr_build(s,NULL,NULL)==ZR_OK);
    uniform(s);
    uint64_t digest=colored(s,p);
    assert(digest==UINT64_C(0x0e0b23c74339d3e7));
    open_pair(s,p);
    occluded(s,p);
    close_gap(s,p);
    reflectance_bounds(s,p);
    guards(s,p);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
