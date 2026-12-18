/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zelastic/zelastic.h"
#include <inttypes.h>
#include <stdio.h>
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>

static const ze_material sand = {ZE_SAND,1200,0.25,0.5235987755982988,0,0,0};
static const ze_material metal = {ZE_J2,1200,0.25,0,0,80,150};
static const ze_state fresh = { .fp={{{1,0,0},{0,1,0},{0,0,1}}} };

static ze_mat diagonal(double a, double b, double c)
{
    return (ze_mat){{{a,0,0},{0,b,0},{0,0,c}}};
}

static ze_result step(ze_material m, ze_mat f, ze_state old)
{
    ze_result r;
    assert(ze_step(&m,&f,&old,&r,1));
    assert(r.residual < 1e-10);
    return r;
}

static double trace(ze_mat t)
{
    return t.c[0].x+t.c[1].y+t.c[2].z;
}

static double norm(ze_mat t)
{
    double sum = 0;
    for (int i=0; i<3; ++i) {
        ze_vec a = t.c[i];
        sum += a.x*a.x+a.y*a.y+a.z*a.z;
    }
    return sqrt(sum);
}

static double dev(ze_mat t)
{
    double p = trace(t)/3;
    t.c[0].x -= p;
    t.c[1].y -= p;
    t.c[2].z -= p;
    return norm(t);
}

static double determinant(ze_mat f)
{
    ze_vec a=f.c[0], b=f.c[1], c=f.c[2];
    return a.x*(b.y*c.z-b.z*c.y) + a.y*(b.z*c.x-b.x*c.z)
         + a.z*(b.x*c.y-b.y*c.x);
}

static void granular(void)
{
    ze_result r = step(sand,diagonal(1.1,1.1,1.1),fresh);
    assert(r.branch == ZE_APEX && norm(r.tau) == 0);
    assert(r.state.accumulated > 0 && r.residual == 0);
    r = step(sand,diagonal(0.95,0.95,0.95),fresh);
    assert(r.branch == ZE_ELASTIC && r.state.accumulated == 0);
    assert(r.residual < 0 && fabs(r.tau.c[0].x-2400*log(0.95)) < 1e-10);
    ze_mat f = diagonal(0.9,0.9,0.9);
    f.c[1].x = 1.2;
    double alpha = sqrt(2.0/3)/2.5;
    r = step(sand,f,fresh);
    assert(r.branch == ZE_SHEAR && r.state.accumulated > 0);
    assert(fabs(trace(r.tau)-7200*log(0.9)) < 1e-10);
    assert(fabs(dev(r.tau)+alpha*trace(r.tau)) < 1e-10);
    ze_material soil = sand;
    soil.cohesion = 12;
    r = step(soil,f,fresh);
    double k = 3*alpha*12*sqrt(3);
    assert(fabs(dev(r.tau)+alpha*trace(r.tau)-k) < 1e-10);
    r = step(soil,diagonal(1.2,1.2,1.2),fresh);
    assert(r.branch == ZE_APEX && fabs(trace(r.tau)*alpha-k) < 1e-10);
}

static void ductile(void)
{
    ze_mat f = diagonal(exp(0.6),exp(-0.6),1);
    ze_result r = step(metal,f,fresh);
    double b = sqrt(2.0/3);
    double gamma = (960*sqrt(2)*0.6-b*80)/(960+100);
    assert(fabs(r.state.accumulated-b*gamma) < 1e-12);
    assert(fabs(r.fe.c[0].x*r.state.fp.c[0].x-f.c[0].x) < 1e-12);
    assert(fabs(determinant(r.state.fp)-1) < 1e-12);
    ze_material perfect = metal;
    perfect.hardening = 0;
    r = step(perfect,f,fresh);
    assert(fabs(dev(r.tau)-b*80) < 1e-10);
    assert(fabs(determinant(r.state.fp)-1) < 1e-12);
    f = ZE_IDENTITY;
    f.c[1].x = 1.5;
    ze_state old = fresh;
    for (int i=0; i<4; ++i) {
        r = step(metal,f,old);
        assert(r.branch == ZE_SHEAR && r.state.accumulated > old.accumulated);
        assert(r.strength == 80+150*r.state.accumulated);
        assert(r.strength > 80+150*old.accumulated);
        assert(fabs(dev(r.tau)-b*r.strength) < 1e-10);
        assert(fabs(determinant(r.state.fp)-1) < 1e-12);
        old = r.state;
    }
}

static void rotation(void)
{
    ze_mat q = {{{0.36,0.48,-0.8},{-0.8,0.6,0},{0.48,0.64,0.6}}};
    ze_result r = step(sand,q,fresh);
    assert(norm(r.tau) == 0 && r.state.accumulated == 0);
    r = step(metal,q,fresh);
    assert(norm(r.tau) == 0 && r.state.accumulated == 0);
    ze_result base = step(metal,diagonal(1.2,0.9,0.8),fresh);
    for (int i=0; i<3; ++i) {
        double s = (double[]){1.2,0.9,0.8}[i];
        q.c[i] = (ze_vec){q.c[i].x*s,q.c[i].y*s,q.c[i].z*s};
    }
    r = step(metal,q,fresh);
    double xy = 0.36*0.48*base.tau.c[0].x-0.8*0.6*base.tau.c[1].y
              + 0.48*0.64*base.tau.c[2].z;
    assert(fabs(r.tau.c[1].x-xy) < 1e-10);
}

static double component(ze_vec v, int i)
{
    return (double[]){v.x,v.y,v.z}[i];
}

static void decomposition(void)
{
    ze_mat f = {{{1.2,0.3,0.1},{0.5,0.8,-0.1},{0.3,0.2,-1.4}}};
    ze_factors a;
    assert(ze_svd(f,&a));
    assert(a.sigma[2] < 0);
    assert(fabs(determinant(a.u)-1) < 1e-12);
    assert(fabs(determinant(a.v)-1) < 1e-12);
    for (int i=0; i<3; ++i) for (int j=0; j<3; ++j) {
        double x = 0;
        for (int k=0; k<3; ++k)
            x += component(a.u.c[k],i)*a.sigma[k]*component(a.v.c[k],j);
        assert(fabs(x-component(f.c[j],i)) < 1e-12);
    }
}

static void collapse(void)
{
    ze_mat f = diagonal(1,0.8,-0.2);
    ze_factors a;
    assert(ze_svd(f,&a) && a.sigma[2] == -0.2);
    assert(determinant(a.u) > 0 && determinant(a.v) > 0);
    ze_result r = step(metal,f,fresh);
    assert(r.clamped && isfinite(norm(r.tau)));
    r = step(sand,diagonal(1,1,0),fresh);
    assert(r.clamped && isfinite(norm(r.tau)));
    r = step(sand,diagonal(0,0,0),fresh);
    assert(r.clamped && isfinite(norm(r.tau)));
    ze_material large = {.model=ZE_SAND,.young=1e308};
    double e = exp(1);
    assert(ze_step(&large,&(ze_mat){{{e,0,0},{0,e,0},{0,0,e}}},&fresh,&r,1));
    assert(isfinite(r.tau.c[0].x) && r.tau.c[0].x > 9e307);
}

static void guards(void)
{
    ze_mat f = ZE_IDENTITY;
    ze_result r = {.strength=17};
    assert(!ze_step(NULL,&f,&fresh,&r,1));
    assert(!ze_step(&sand,NULL,&fresh,&r,1));
    assert(!ze_step(&sand,&f,NULL,&r,1));
    assert(!ze_step(&sand,&f,&fresh,NULL,1));
    assert(!ze_step(&sand,&f,&fresh,&r,0));
    assert(!ze_step(&sand,&f,&fresh,&r,SIZE_MAX));
    r.fe = f;
    assert(!ze_step(&sand,&r.fe,&fresh,&r,1));
    ze_material bad = sand;
    bad.friction = 1.6;
    assert(!ze_step(&bad,&f,&fresh,&r,1));
    bad = metal;
    bad.poisson = 0.5;
    assert(!ze_step(&bad,&f,&fresh,&r,1));
    bad.poisson = -1;
    assert(!ze_step(&bad,&f,&fresh,&r,1));
    bad = metal;
    bad.young = DBL_MAX;
    assert(!ze_step(&bad,&f,&fresh,&r,1));
    f.c[1].x = NAN;
    assert(!ze_step(&sand,&f,&fresh,&r,1));
    f = diagonal(DBL_MAX,1,1);
    f.c[0].y = DBL_MAX;
    assert(!ze_step(&metal,&f,&fresh,&r,1));
    assert(r.strength == 17);
}

int main(void)
{
    granular();
    ductile();
    rotation();
    decomposition();
    collapse();
    guards();
    ze_mat f = diagonal(1.5,0.7,1);
    ze_result a = step(metal,f,fresh), b = step(metal,f,fresh);
    uint64_t digest = ze_digest(&a);
    assert(digest && digest == ze_digest(&b));
    b.state.accumulated += 1;
    assert(digest != ze_digest(&b));
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
