/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvolfog/zvolfog.h"
#include <inttypes.h>
#include <stdio.h>
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t bits = (uint64_t)llround(value * 1e8);
    for (unsigned i=0; i<8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void slab(void)
{
    zv_grid f = {1,1,128,0.125,100,1,1};
    zv_medium cells[128];
    zv_result field[128];
    double ratio = pow(800,1.0/128), last = 0;
    for (int i=0; i<128; ++i) {
        double z = f.near_z + i*(f.far_z-f.near_z)/127;
        assert(fabs(zv_depth(f,zv_slice(f,z))-z)<1e-12);
        double dz = zv_depth(f,i+1)-zv_depth(f,i);
        assert(dz>last);
        if (i) assert(fabs(dz/last-ratio)<1e-12);
        last = dz;
        cells[i] = (zv_medium){0.02,0.01,0.6};
    }
    assert(zv_integrate(f,cells,128,field,128));
    for (int i=0; i<128; ++i) {
        double t = exp(-0.03*(zv_depth(f,i+1)-f.near_z));
        assert(fabs(field[i].transmission-t)<1e-10);
        assert(fabs(field[i].radiance-20*(1-t))<1e-10);
        record(field[i].transmission);
        record(field[i].radiance);
    }
}

static void vacuum(void)
{
    zv_grid f = {2,2,2,1,4,1,1};
    zv_medium cells[8];
    zv_result field[8], r;
    for (int i=0; i<8; ++i) cells[i] = (zv_medium){0,0,1+i%4};
    assert(zv_step(cells[3],2.5,&r) && r.radiance==10 && r.transmission==1);
    assert(zv_step((zv_medium){DBL_TRUE_MIN,0,1},0.75,&r) && r.radiance==0.75);
    assert(zv_integrate(f,cells,8,field,8));
    for (int i=0; i<=12; ++i) {
        double z = 1+i*0.25;
        assert(zv_sample(f,field,8,(zv_vec){0.25,0.75,z},&r));
        assert(r.radiance==2.75*(z-1) && r.transmission==1);
        record(r.radiance);
    }
    zv_result low = {1,0.25}, high = {5,0.75}, current = {3,0.5};
    zv_vec p = {1,1,4};
    assert(zv_reproject(f,field,8,p,current,low,high,0.25,&r));
    assert(r.radiance==3.5 && r.transmission==0.5625);
    record(r.radiance);
    field[7] = (zv_result){0,0};
    assert(zv_reproject(f,field,8,p,current,low,high,1,&r));
    assert(r.radiance==1 && r.transmission==0.25);
    assert(!zv_reproject(f,field,8,p,current,low,high,NAN,&r));
    assert(!zv_reproject(f,field,8,p,current,low,high,1,field));
}

static void injection(void)
{
    zv_grid f = {1,1,2,1,4,1,1};
    zv_volume v[] = {
        {ZV_SPHERE,{0,0,1.5},{0.25,0,0},{1,2,3}},
        {ZV_BOX,{0,0,2},{1,1,1},{2,3,4}}
    };
    zv_light l[] = {
        {ZV_DIRECTIONAL,{0,0,0},{0,0,-2},1,0},
        {ZV_POINT,{0,0,3.5},{0,0,0},4,0},
        {ZV_SPOT,{0,0,3.5},{0,0,-1},4,0.8},
        {ZV_SPOT,{0,0,3.5},{0,0,1},100,0.8}
    };
    zv_scene s = {{1,1,1},0,0.5,v,2,l,4};
    zv_medium cells[2];
    double pi = acos(-1);
    assert(fabs(zv_phase(0.3,0)-1/(4*pi))<1e-15);
    assert(fabs(zv_phase(1,0.5)-6/(4*pi))<1e-15);
    assert(zv_inject(f,s,cells,2));
    assert(cells[0].scattering==4 && cells[0].absorption==6);
    assert(fabs(cells[0].source-(8+12*6/(4*pi)))<1e-12);
    assert(cells[1].scattering==3 && cells[1].absorption==4);
    record(cells[0].source);
    f.ny = 2;
    f.nz = 1;
    s = (zv_scene){.base={1,0,0},.falloff=0.8};
    assert(zv_inject(f,s,cells,2));
    assert(fabs(cells[0].scattering-exp(1))<1e-14);
    assert(fabs(cells[1].scattering-exp(-1))<1e-14);
}

static void guards(void)
{
    zv_grid f = {1,1,2,1,4,1,1};
    zv_medium m[2] = {};
    zv_result r[2] = {};
    zv_scene s = {};
    assert(!zv_inject(f,s,m,1));
    assert(!zv_inject(f,s,NULL,2));
    s.light_count = 1;
    assert(!zv_inject(f,s,m,2));
    s.lights = (const void *)m;
    assert(!zv_inject(f,s,m,2));
    assert(!zv_integrate(f,m,1,r,2));
    assert(!zv_integrate(f,m,2,r,1));
    assert(!zv_integrate(f,NULL,2,r,2));
    assert(!zv_integrate(f,m,2,NULL,2));
    assert(!zv_integrate(f,m,2,(void *)(m+1),2));
    assert(!zv_step((zv_medium){DBL_MAX,DBL_MAX,0},1,r));
    assert(!zv_step((zv_medium){0,0,DBL_MAX},2,r));
    assert(!zv_step((zv_medium){0,NAN,0},1,r));
    assert(!zv_sample(f,r,2,(zv_vec){0,0,2},r+1));
    assert(!zv_sample(f,r,2,(zv_vec){0,0,NAN},&(zv_result){}));
    assert(isnan(zv_phase(1,1)) && isnan(zv_slice(f,0)));
    f.nx = SIZE_MAX;
    assert(!zv_integrate(f,m,SIZE_MAX,r,SIZE_MAX));
    f.ny = 2;
    assert(isnan(zv_depth(f,1)));
}

int main(void)
{
    slab();
    vacuum();
    injection();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
