/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspectralbrdf/zspectralbrdf.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t n = (uint64_t)llround(x*1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (n & 255))*UINT64_C(1099511628211);
        n >>= 8;
    }
}

static void close3(zsb_vec a, zsb_vec b, double eps)
{
    assert(fabs(a.x-b.x) < eps);
    assert(fabs(a.y-b.y) < eps);
    assert(fabs(a.z-b.z) < eps);
    record(a.x);
    record(a.y);
    record(a.z);
}

static void thermal(void)
{
    assert(fabs(zsb_planck(500,5500)-20474.4) < 0.1);
    for (int t = 2000; t <= 10000; t += 250) {
        int peak = 200;
        for (int nm = 201; nm <= 1600; ++nm)
            if (zsb_planck(nm,t) > zsb_planck(peak,t)) peak = nm;
        assert(fabs(peak*t/2.89777e6-1) < 0.005);
        record(peak);
    }
    double last_x = 1, last_z = 0;
    for (int t = 2000; t <= 12000; t += 500) {
        double power[ZSB_COUNT];
        for (int i = 0; i < ZSB_COUNT; ++i) power[i] = zsb_planck(i+380,t);
        zsb_vec v;
        assert(zsb_xyz(power,ZSB_COUNT,&v));
        double total = v.x+v.y+v.z;
        double x = v.x/total, z = v.z/total;
        assert(x < last_x && z > last_z);
        if (t == 2000) assert(x > 0.52 && z < 0.08);
        if (t == 6500) assert(fabs(x-0.3135)<0.001 && fabs(v.y/total-0.324)<0.001);
        if (t == 12000) assert(x < 0.28 && z > 0.43);
        last_x = x;
        last_z = z;
        record(x);
    }
}

static void color(void)
{
    zsb_vec v;
    assert(zsb_observer(380,&v));
    close3(v,(zsb_vec){0.001368,0.000039,0.006450001},1e-14);
    assert(zsb_observer(555,&v) && v.y == 1);
    assert(zsb_observer(780,&v) && v.z == 0);
    close3(zsb_rec2020((zsb_vec){0.6369580483,0.262700212,0}),
           (zsb_vec){1,0,0},1e-8);
    const zsb_vec cases[] = {
        {1,0,0},{0,1,0},{0,0,1},{1,1,0},{1,0,1},{0,1,1},
        {0.85,0.7,1},{0.7,1,0.81},{1,0.73,0.75},{0.5,0.5,0.5},{1,1,1},{0,0,0},{0.99999,1,1}
    };
    for (size_t k = 0; k < sizeof cases/sizeof cases[0]; ++k) {
        zsb_curve curve;
        assert(zsb_fit(cases[k],&curve));
        double power[ZSB_COUNT];
        for (int i = 0; i <= 4000; ++i) {
            double nm = 380+i/10.0;
            double s = zsb_eval(curve,nm);
            assert(s >= 0 && s <= 1);
            if (i%10 == 0) power[i/10] = s*zsb_d65(nm);
        }
        assert(zsb_xyz(power,ZSB_COUNT,&v));
        close3(zsb_srgb(v),cases[k],1e-3);
        if (k == 10) {
            assert(fabs(v.y-1) < 1e-14);
            close3(zsb_rec2020(v),cases[k],1e-3);
        }
    }
}

static void sampling(const double pdf[4])
{
    double power[ZSB_COUNT];
    for (int i = 0; i < ZSB_COUNT; ++i) power[i] = zsb_d65(i+380);
    zsb_vec ref, mean = {0};
    assert(zsb_xyz(power,ZSB_COUNT,&ref));
    zsb_packet p;
    assert(zsb_hero(0.875,pdf,&p));
    assert(p.nm[0] == 730 && p.nm[1] == 430 && p.nm[2] == 530 && p.nm[3] == 630);
    unsigned state = 17;
    enum { trials = 8192 };
    for (int i = 0; i < trials; ++i) {
        state = (1664525u*state + 1013904223u) & 0xffffffffu;
        assert(zsb_hero((i+state*0x1p-32)/trials,pdf,&p));
        double lane[4], albedo = 0;
        for (int j = 0; j < 4; ++j) {
            lane[j] = zsb_d65(p.nm[j]);
            albedo += p.weight[j]*zsb_eval((zsb_curve){0,0,1e10},p.nm[j]);
        }
        assert(albedo == 1);
        zsb_vec v;
        assert(zsb_estimate(&p,lane,&v));
        mean.x += v.x/trials;
        mean.y += v.y/trials;
        mean.z += v.z/trials;
    }
    close3(mean,ref,1e-3);
    assert(zsb_hero(0,(double[]){0,1,2,5},&p));
    assert(p.weight[0] == 0 && p.weight[1] == 0.125 && p.weight[3] == 0.625);
    for (int i = 0; i < 4; ++i) p.weight[i] = DBL_MAX;
    assert(zsb_hero(0,p.weight,&p));
    assert(p.weight[0] == 0.25 && p.weight[3] == 0.25);
}

static void guards(void)
{
    double power[ZSB_COUNT] = {0};
    zsb_vec v = {1,2,3};
    zsb_curve c;
    zsb_packet p;
    assert(!zsb_observer(NAN,&v) && !zsb_observer(400,NULL));
    assert(isnan(zsb_d65(781)) && isnan(zsb_planck(0,1)));
    assert(isnan(zsb_planck(500,NAN)) && isnan(zsb_planck(1,DBL_MAX)));
    assert(!zsb_xyz(NULL,ZSB_COUNT,&v) && !zsb_xyz(power,400,&v));
    assert(!zsb_xyz(power,ZSB_COUNT,NULL));
    power[42] = NAN;
    assert(!zsb_xyz(power,ZSB_COUNT,&v));
    for (int i = 0; i < ZSB_COUNT; ++i) power[i] = DBL_MAX;
    assert(!zsb_xyz(power,ZSB_COUNT,&v) && v.x == 1);
    assert(!zsb_fit((zsb_vec){NAN,0,0},&c) && !zsb_fit(v,NULL));
    assert(!zsb_fit(v,&c) && isnan(zsb_eval((zsb_curve){DBL_MAX,0,0},780)));
    assert(!zsb_hero(1,power,&p) && !zsb_hero(NAN,power,&p));
    assert(!zsb_hero(0,NULL,&p) && !zsb_hero(0,power,NULL));
    assert(!zsb_hero(0,(double[4]){0},&p));
    assert(!zsb_hero(0,(double[4]){1,NAN,1,1},&p));
    assert(zsb_hero(0,power,&p));
    assert(!zsb_estimate(&p,power,&v) && !zsb_estimate(NULL,power,&v));
}

int main(void)
{
    thermal();
    color();
    sampling((double[]){1,1,1,1});
    sampling((double[]){1,2,3,2});
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
