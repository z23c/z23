/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztessel/ztessel.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zt_vec x={1,0,0}, y={0,1,0}, z={0,0,1};
static zt_triangle mesh[4096];
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double d)
{
    uint64_t v = (uint64_t)llround(d*1000000);
    for (int i=0; i<8; ++i) {
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static void near3(zt_vec a, zt_vec b)
{
    assert(fabs(a.x-b.x)<1e-12);
    assert(fabs(a.y-b.y)<1e-12);
    assert(fabs(a.z-b.z)<1e-12);
    record(a.x);
    record(a.y);
    record(a.z);
}

static void corners(const zt_triangle *face, const zt_patch *q)
{
    zt_vec axes[] = {x,y,z};
    for (int i=0; i<3; ++i) {
        zt_vertex v;
        assert(zt_pn(q,axes[i],&v));
        near3(v.p,face->v[i].p);
        near3(v.n,face->v[i].n);
    }
    near3(q->b210,(zt_vec){1,1.0/3,0});
    near3(q->b111,(zt_vec){0.5,0.5,0.5});
    double k = sqrt(0.5);
    near3(q->n110,(zt_vec){k,k,0});
    zt_vertex sample;
    assert(zt_pn(q,(zt_vec){0.25,0.25,0.5},&sample));
    double a=0.0625+0.1875*k, b=0.25+0.25*k;
    double length=sqrt(2*a*a+b*b);
    near3(sample.n,(zt_vec){a/length,a/length,b/length});
}

static void planar(void)
{
    zt_triangle face = {{{{0,0,0},z},{x,z},{y,z}}};
    zt_patch q;
    assert(zt_build(&face,&q));
    zt_triangle tilted = face;
    tilted.v[0].n=x;
    zt_patch reflected;
    assert(zt_build(&tilted,&reflected));
    near3(reflected.n110,(zt_vec){-sqrt(0.5),0,sqrt(0.5)});
    zt_factors cases[] = {{1,1,1},{1,2,1},{2,3,1},{5,2,7},{64,1,2},{64,64,64}};
    for (size_t i=0; i<sizeof cases/sizeof *cases; ++i) {
        size_t n = zt_count(cases[i]);
        assert(zt_emit(&q,cases[i],NULL,NULL,mesh,n));
        double sum=0;
        for (size_t j=0; j<n; ++j) {
            zt_vec a=mesh[j].v[0].p, b=mesh[j].v[1].p, c=mesh[j].v[2].p;
            assert(a.z==0 && b.z==0 && c.z==0);
            double area=(b.x-a.x)*(c.y-a.y)-(b.y-a.y)*(c.x-a.x);
            assert(area>0);
            sum+=area;
        }
        assert(fabs(sum-1)<1e-12);
        record(sum);
    }
}

static double height(zt_vertex v, const void *context)
{
    return *(const double *)context + v.p.x*v.p.y;
}

static void boundary(const zt_patch *q)
{
    zt_vec d={0,0,-1};
    zt_triangle other = {{{d,d},{y,y},{x,x}}};
    zt_patch r;
    assert(zt_build(&other,&r));
    zt_screen a={10,10,x}, b={40,50,y};
    unsigned n = zt_factor(a,b,10,0.25);
    assert(n==7 && n==zt_factor(b,a,10,0.25));
    assert(zt_factor(a,b,10,0)==5);
    assert(zt_factor(a,a,10,1)==1);
    assert(zt_factor(a,b,0.01,1)==64);
    for (unsigned i=0; i<=n; ++i) {
        double u=(double)i/n, v=(double)(n-i)/n;
        zt_vertex p,s;
        assert(zt_pn(q,(zt_vec){u,v,0},&p));
        assert(zt_pn(&r,(zt_vec){0,v,u},&s));
        near3(p.p,s.p);
        near3(p.n,s.n);
    }
    double bias=0.125;
    zt_triangle second[100];
    assert(zt_emit(q,(zt_factors){n,4,2},height,&bias,mesh,4096));
    assert(zt_emit(&r,(zt_factors){3,n,9},height,&bias,second,100));
    unsigned seen=0;
    for (size_t i=0; i<zt_count((zt_factors){n,4,2}); ++i) {
        zt_vec p=mesh[i].v[0].p, end=mesh[i].v[1].p;
        if (p.z!=0 || end.z!=0) continue;
        unsigned matches=0;
        for (size_t j=0; j<zt_count((zt_factors){3,n,9}); ++j) {
            zt_vec s=second[j].v[1].p;
            if (s.x==p.x && s.y==p.y && s.z==p.z) {
                near3(end,second[j].v[0].p);
                ++matches;
            }
        }
        assert(matches==1);
        ++seen;
    }
    assert(seen==n);
}

static double error(zt_vec p)
{
    return fabs(1-sqrt(p.x*p.x+p.y*p.y+p.z*p.z));
}

static void sphere(void)
{
    for (int i=0; i<8; ++i) {
        zt_vec a={i&1 ? -1:1,0,0}, b={0,i&2 ? -1:1,0}, c={0,0,i&4 ? -1:1};
        zt_triangle t = {{{a,a},{b,b},{c,c}}};
        zt_vertex flat, curved;
        zt_vec w={0.25,0.25,0.5};
        assert(zt_phong(&t,w,0,&flat));
        assert(zt_phong(&t,w,0.5,&curved));
        near3(curved.p,(zt_vec){a.x*0.34375,b.y*0.34375,c.z*0.625});
        assert(error(curved.p)<error(flat.p));
    }
}

static void guards(zt_triangle t, const zt_patch *q)
{
    zt_patch r;
    zt_vertex v;
    assert(!zt_build(NULL,&r));
    assert(!zt_build(&t,NULL));
    assert(!zt_pn(NULL,x,&v));
    assert(!zt_pn(q,x,NULL));
    assert(!zt_pn(q,(zt_vec){NAN,0,0},&v));
    assert(!zt_pn(q,(zt_vec){1,-1,1},&v));
    assert(!zt_phong(&t,x,NAN,&v));
    assert(!zt_phong(&t,x,1,&t.v[1]));
    assert(!zt_phong(NULL,x,0,&v));
    t.v[0].n=(zt_vec){0};
    assert(!zt_build(&t,&r));
    t.v[0]=t.v[1];
    assert(!zt_build(&t,&r));
    t.v[0].p.x=NAN;
    assert(!zt_build(&t,&r));
    t.v[0].p.x=DBL_MAX;
    assert(!zt_build(&t,&r));
}

static void bounds(const zt_patch *q)
{
    zt_factors f={3,4,5};
    assert(zt_count((zt_factors){0,1,1})==0);
    assert(zt_count((zt_factors){1,1,65})==0);
    assert(!zt_emit(q,f,NULL,NULL,mesh,zt_count(f)-1));
    assert(!zt_emit(q,f,NULL,NULL,NULL,SIZE_MAX));
    assert(!zt_emit(NULL,f,NULL,NULL,mesh,4096));
    union { zt_patch p; zt_triangle tris[64]; } u = {.p=*q};
    assert(!zt_emit(&u.p,f,NULL,NULL,u.tris,64));
    assert(!zt_pn(&u.p,x,&u.tris[0].v[0]));
    assert(!zt_build(u.tris,&u.p));
    double bad=NAN;
    assert(!zt_emit(q,f,height,&bad,mesh,4096));
    zt_screen a={DBL_MAX,0,x}, b={-DBL_MAX,0,y};
    assert(!zt_factor(a,b,1,1));
    assert(!zt_factor(a,a,NAN,0));
}

int main(void)
{
    zt_triangle t = {{{x,x},{y,y},{z,z}}};
    zt_patch q;
    assert(zt_build(&t,&q));
    corners(&t,&q);
    planar();
    boundary(&q);
    sphere();
    guards(t,&q);
    bounds(&q);
    assert(digest == UINT64_C(0x016e9d173df61331));
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
