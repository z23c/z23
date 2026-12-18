/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclouds/zclouds.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static void phase_test(void)
{
    zclouds_phase phase = zclouds_default().scatter.phase;
    double peak = zclouds_hg(1,phase), sum = 0;
    const int n = 200000;
    assert(peak > zclouds_hg(-1,phase));
    assert(isfinite(zclouds_hg(1,(zclouds_phase){nextafter(1,0),0,1})));
    assert(isnan(zclouds_hg(1,(zclouds_phase){1,0,1})));
    assert(isnan(zclouds_hg(0,(zclouds_phase){0,NAN,0})));
    for (int i = 0; i < n; ++i) {
        double p = zclouds_hg((2.0*i+1)/n-1,phase);
        assert(p > 0 && p < peak);
        sum += p;
    }
    assert(fabs(sum*4*acos(-1.0)/n-1) < 1e-5);
    assert(fabs(zclouds_hg(0,(zclouds_phase){0,0,0.5})*4*acos(-1.0)-1) < 1e-15);
}

static void transport_test(void)
{
    zclouds_scatter s = zclouds_default().scatter;
    double phase = zclouds_hg(0.75,s.phase);
    double expected = 12*0.93*phase*(1-exp(-0.012*231));
    for (unsigned n = 1; n <= 4096; n *= 4) {
        zclouds_result r = zclouds_slab(231,0.012,0.93,12,phase,n);
        assert(fabs(r.radiance-expected) < 1e-10);
        assert(fabs(r.transmission-exp(-0.012*231)) < 1e-10);
    }
    assert(zclouds_slab(10,0,1,1,1,10).radiance == 0);
    assert(zclouds_slab(1,1e-18,1,1,1,1).radiance > 0);
    double multi = zclouds_multiple(0.75,10,s);
    s.octaves = 1;
    double single = zclouds_multiple(0.75,10,s);
    assert(fabs(single-exp(-10)*phase) < 1e-16);
    assert(isfinite(multi) && multi > single && multi < 1);
    s.octaves = 2;
    zclouds_phase second = {0.4,-0.15,0.85};
    assert(fabs(zclouds_multiple(0.75,10,s)-single-
                0.5*exp(-5)*zclouds_hg(0.75,second)) < 1e-15);
}

static void geometry_test(void)
{
    zclouds_shell shell = {10,12,15};
    zclouds_path p = zclouds_intersect(shell,(zclouds_ray){{0,10,0},{0,2,0}});
    assert(p.count == 1 && p.spans[0].start == 2 && p.spans[0].end == 5);
    zclouds_path scaled = zclouds_intersect(shell,(zclouds_ray){{0,10,0},{0,1,0}});
    assert(scaled.spans[0].start == p.spans[0].start && scaled.spans[0].end == p.spans[0].end);
    p = zclouds_intersect(shell,(zclouds_ray){{0,20,0},{0,1,0}});
    assert(p.count == 0 && !p.blocked);
    p = zclouds_intersect(shell,(zclouds_ray){{0,14,0},{0,-1,0}});
    assert(p.count == 1 && p.spans[0].start == 0 && p.spans[0].end == 2);
    p = zclouds_intersect(shell,(zclouds_ray){{0,20,0},{0,-1,0}});
    assert(p.count == 1 && p.blocked && p.spans[0].start == 5 && p.spans[0].end == 8);
    p = zclouds_intersect(shell,(zclouds_ray){{-20,11,0},{1,0,0}});
    assert(p.count == 2 && !p.blocked && p.spans[0].end < p.spans[1].start);
    p = zclouds_intersect(shell,(zclouds_ray){{0,15,0},{1,0,0}});
    assert(p.count == 0);
    p = zclouds_intersect(shell,(zclouds_ray){{0,10,0},{0,-1,0}});
    assert(p.count == 0 && p.blocked);
}

static void guards(void)
{
    zclouds_scene s = zclouds_default();
    zclouds_ray rays[2] = {{{0,s.shell.ground,0},{0,1,0}},{{0,0,0},{0,0,0}}};
    zclouds_result out[2] = {{-1,-1},{-1,-1}};
    assert(!zclouds_render(NULL,rays,1,out,2));
    assert(!zclouds_render(&s,NULL,1,out,2));
    assert(!zclouds_render(&s,rays,1,NULL,2));
    assert(!zclouds_render(&s,rays,1,out,0));
    assert(!zclouds_render(&s,rays,SIZE_MAX,out,SIZE_MAX));
    assert(!zclouds_render(&s,rays,1,(void *)&rays[0].direction,1));
    assert(!zclouds_render(&s,rays,1,(void *)&s,1));
    assert(!zclouds_render(&s,rays,2,out,2));
    rays[1] = rays[0];
    rays[1].direction.z = NAN;
    assert(!zclouds_render(&s,rays,2,out,2) && out[0].radiance == -1);
    rays[1].direction.z = DBL_MAX;
    assert(!zclouds_render(&s,rays,2,out,2));
    s.period = NAN;
    assert(!zclouds_render(&s,rays,1,out,2));
    assert(isnan(zclouds_slab(DBL_MAX,DBL_MAX,1,1,1,2).radiance));
    assert(isnan(zclouds_hg(NAN,s.scatter.phase)));
    assert(isnan(zclouds_multiple(0,NAN,s.scatter)));
    assert(isnan(zclouds_density((zclouds_vec){NAN,0,0},0.3,ZC_ANVIL,1,1,0)));
}

static uint64_t digest(uint64_t hash, double x)
{
    assert(isfinite(x) && x >= 0 && x < 10000);
    uint64_t word = (uint64_t)round(x*1e9);
    for (int i = 0; i < 8; ++i) {
        hash = (hash ^ (uint8_t)word)*UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

static uint64_t field_test(void)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    zclouds_vec p = {0.125,0.25,0.375}, q = {-0.875,2.25,3.375};
    for (int i = 0; i < 3; ++i) {
        double d = zclouds_density(p,0.2,i,0.9,0.3,42);
        assert(d == zclouds_density(q,0.2,i,0.9,0.3,42));
        assert(d <= zclouds_density(p,0.2,i,0.9,0,42));
        hash = digest(hash,d);
    }
    assert(zclouds_density(p,0.7,ZC_STRATUS,1,0,42) == 0);
    assert(zclouds_density(p,0.8,ZC_ANVIL,1,0,42) > 0);
    zclouds_scene s = zclouds_default();
    zclouds_vec eye = {0,s.shell.ground,0};
    zclouds_ray rays[2] = {{eye,s.sun},{eye,{0,1,0}}};
    zclouds_result out[2];
    assert(zclouds_render(&s,rays,2,out,2));
    for (int i = 0; i < 2; ++i) {
        assert(out[i].transmission < 1 && out[i].radiance > 0);
        hash = digest(digest(hash,out[i].radiance),out[i].transmission);
    }
    double t = zclouds_sun(&s,eye);
    assert(t > 0 && t < 1);
    s.cone = 0;
    assert(zclouds_sun(&s,eye) != t);
    s.sun.y = -1;
    assert(zclouds_sun(&s,eye) == 0);
    return digest(hash,t);
}

int main(void)
{
    phase_test();
    transport_test();
    geometry_test();
    guards();
    printf("%016" PRIx64 "\n",field_test());
    return 0;
}
