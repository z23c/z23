/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zneohook/zneohook.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <float.h>
#include <stdio.h>

static const zn_nodes rest={{{0,0,0},{1,0,0},{0,1,0},{0,0,1}}};
static const zn_material passive={3,25,0,0,{0,0,0}};
static const zn_mat general={{{1.2,0.3,-0.2},{0.1,0.8,0.25},{-0.3,0.4,1.4}}};

static zn_response eval(zn_mat f)
{
    zn_response r;
    assert(zn_evaluate(&f,&passive,&r));
    return r;
}

static double *component(zn_vec *a, int i)
{
    return i==0 ? &a->x : i==1 ? &a->y : &a->z;
}

static void derivative(zn_mat f)
{
    zn_response r=eval(f);
    for (int i=0;i<3;++i) for (int j=0;j<3;++j) {
        zn_mat plus=f, minus=f;
        *component(&plus.c[i],j)+=1e-6;
        *component(&minus.c[i],j)-=1e-6;
        double d=(eval(plus).energy-eval(minus).energy)/2e-6;
        assert(fabs(d-*component(&r.stress.c[i],j))<1e-6);
    }
}

static zn_vec turn(zn_vec v)
{
    return (zn_vec){-v.y,v.x,v.z};
}

static void rotation(zn_mat f)
{
    zn_response a=eval(f);
    for (int i=0;i<3;++i) f.c[i]=turn(f.c[i]);
    zn_response b=eval(f);
    assert(fabs(a.energy-b.energy)<1e-10);
    for (int i=0;i<3;++i) {
        zn_vec v=turn(a.stress.c[i]);
        for (int j=0;j<3;++j)
            assert(fabs(*component(&v,j)-*component(&b.stress.c[i],j))<1e-10);
    }
}

static double inner(zn_vec a, zn_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static void proper(zn_mat a)
{
    assert(fabs(eval(a).jacobian-1)<1e-12);
    for (int i=0;i<3;++i) for (int j=0;j<3;++j)
        assert(fabs(inner(a.c[i],a.c[j])-(i==j))<1e-12);
}

static double entry(zn_mat a, int row, int col)
{
    return *component(&a.c[col],row);
}

static void factors(zn_mat f)
{
    zn_factors d;
    assert(zn_svd(&f,&d));
    proper(d.u);
    proper(d.v);
    proper(d.rotation);
    assert(d.sigma.x+1e-12>=d.sigma.y && d.sigma.y+1e-12>=fabs(d.sigma.z));
    if (eval(f).jacobian<0) assert(d.sigma.z<0);
    for (int i=0;i<3;++i) for (int j=0;j<3;++j) {
        double a=0,b=0;
        for (int k=0;k<3;++k) {
            a+=entry(d.u,i,k)* *component(&d.sigma,k)*entry(d.v,j,k);
            b+=entry(d.rotation,i,k)*entry(d.stretch,k,j);
        }
        assert(fabs(a-entry(f,i,j))<1e-12);
        assert(fabs(b-a)<1e-12);
    }
}

static void equilibrium(void)
{
    zn_nodes force;
    zn_mat f;
    assert(zn_gradient(&rest,&rest,&f));
    zn_response r=eval(f);
    assert(r.energy==0 && r.jacobian==1);
    assert(zn_forces(&rest,&rest,&passive,&force));
    for (int j=0;j<3;++j) {
        for (int i=0;i<3;++i) assert(entry(r.stress,j,i)==0);
        for (int i=0;i<4;++i) assert(*component(&force.v[i],j)==0);
    }
}

static double density(zn_nodes ref, zn_nodes x)
{
    zn_mat f;
    assert(zn_gradient(&ref,&x,&f));
    return eval(f).energy;
}

static void force_check(void)
{
    zn_nodes ref=rest,x=rest,force;
    ref.v[1].x=2;
    ref.v[2].x=0.5;
    x.v[0].z=0.2;
    assert(zn_forces(&ref,&x,&passive,&force));
    const double v0 = 1.0 / 3.0;
    for (int i=0;i<4;++i) for (int j=0;j<3;++j) {
        zn_nodes a=x,b=x;
        *component(&a.v[i],j)+=1e-6;
        *component(&b.v[i],j)-=1e-6;
        double gradient=v0*(density(ref,a)-density(ref,b))/(2e-6);
        assert(fabs(gradient+*component(&force.v[i],j))<1e-6);
    }
}

static void guards(void)
{
    zn_mat bad=general;
    zn_response r;
    zn_factors d;
    zn_nodes x=rest,zero={0};
    double w[]={0,1,1,1};
    assert(!zn_gradient(&zero,&x,&bad));
    assert(!zn_evaluate(NULL,&passive,&r));
    assert(!zn_svd(&bad,NULL));
    assert(!zn_project(&rest,NULL,&passive,w,1,1));
    assert(!zn_forces(&rest,&x,NULL,&x));
    bad.c[2].z=NAN;
    assert(!zn_evaluate(&bad,&passive,&r));
    assert(!zn_svd(&bad,&d));
    bad.c[2].z=DBL_MAX;
    assert(!zn_evaluate(&bad,&passive,&r));
    w[1]=NAN;
    assert(!zn_project(&rest,&x,&passive,w,1,1));
    assert(x.v[1].x==1);
    assert(zn_forces(&rest,&x,&passive,&x));
    assert(x.v[1].x==0);
}

static uint64_t mix(uint64_t h, double x)
{
    assert(isfinite(x) && fabs(x)<1e8);
    return (h^(uint64_t)(int64_t)(x*1e8))*UINT64_C(1099511628211);
}

static void stiff(void)
{
    zn_material m={1e12,1e14,0,0,{0,0,0}};
    zn_nodes x=rest;
    x.v[3].z=-0.5;
    double w[]={0,1,1,1};
    assert(zn_project(&rest,&x,&m,w,1,64));
    zn_mat f;
    assert(zn_gradient(&rest,&x,&f));
    double j=eval(f).jacobian;
    assert(j>0 && j<2);
}

int main(void)
{
    equilibrium();
    stiff();
    force_check();
    guards();
    zn_mat inverted=general;
    inverted.c[2].z=-1;
    assert(eval(inverted).jacobian<0 && eval(general).jacobian>0);
    derivative(general);
    derivative(inverted);
    rotation(general);
    rotation(inverted);
    factors(general);
    factors(inverted);
    factors((zn_mat){0});
    factors((zn_mat){{{1,2,3},{2,4,6},{0,0,0}}});
    zn_factors d;
    zn_mat wide={{{1e200,0,0},{0,0,1},{0,1,0}}};
    assert(zn_svd(&wide,&d) && d.sigma.y==1 && d.sigma.z==-1);
    zn_nodes x=rest;
    x.v[3].z=-0.5;
    zn_mat f;
    double w[]={0,1,1,1};
    assert(zn_project(&rest,&x,&passive,w,1,32));
    assert(zn_gradient(&rest,&x,&f));
    assert(eval(f).jacobian>0);
    uint64_t h=mix(UINT64_C(14695981039346656037),eval(f).jacobian);
    zn_material muscle={3,25,150,0.4,{2,0,0}};
    x=rest;
    assert(zn_project(&rest,&x,&muscle,w,0.5,32));
    assert(x.v[1].x>0 && x.v[1].x<0.8 && x.v[2].y>x.v[1].x);
    h=mix(h,x.v[1].x);
    h=mix(h,eval(inverted).energy);
    printf("%016" PRIx64 "\n",h);
    return 0;
}
