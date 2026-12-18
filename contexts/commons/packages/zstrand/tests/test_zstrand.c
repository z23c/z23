// SPDX-License-Identifier: Apache-2.0
#include "zstrand/zstrand.h"
#include <assert.h>
#include <math.h>
#include <float.h>
#include <stdio.h>

typedef struct {
    zstr_particle p[17];
    zstr_frame f[16];
} storage;

static zstr_rod straight(storage *m)
{
    *m = (storage){0};
    for (int i=0; i<=16; ++i) {
        m->p[i].pos.z = i*0.1;
        m->p[i].inv_mass = 1;
        if (i<16)
            m->f[i] = (zstr_frame){.length=0.1,.inv_inertia=100,.q.w=1};
    }
    return (zstr_rod){.count=17,.particles=m->p,.frames=m->f,.radius=0.004};
}

static zstr_scene scene(void)
{
    return (zstr_scene){.attach=true,.orientation.w=1,.dt=1.0/60,
                        .substeps=4,.iterations=128};
}

static double distance(zstr_vec a, zstr_vec b)
{
    return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z);
}

static double cantilever(double compliance)
{
    storage m;
    zstr_rod r = straight(&m);
    zstr_scene s = scene();
    r.alpha_bend = compliance;
    s.gravity.y = -9.81;
    double worst = 0;
    for (int k=0; k<20; ++k) {
        assert(zstr_step(&r,&s));
        for (int i=0; i<16; ++i) {
            double length = distance(m.p[i].pos,m.p[i+1].pos);
            worst = fmax(worst,fabs(length-0.1));
        }
    }
    printf("cantilever compliance %g sag %g max error %g\n",compliance,-m.p[16].pos.y,worst);
    assert(worst < 1e-4);
    return -m.p[16].pos.y;
}

static void curl(double twist)
{
    storage m;
    zstr_rod r = straight(&m);
    zstr_scene s = scene();
    r.count = 7;
    s.normal_drag = s.tangent_drag = 50;
    for (int i=0; i<5; ++i)
        m.f[i].rest = (zstr_vec){0,0.25,twist};
    for (int k=0; k<20; ++k)
        assert(zstr_step(&r,&s));
    for (int i=0; i<5; ++i) {
        zstr_quat a = m.f[i].q, b = m.f[i+1].q;
        zstr_vec omega = {
            2*(a.w*b.v.x-b.w*a.v.x-a.v.y*b.v.z+a.v.z*b.v.y),
            2*(a.w*b.v.y-b.w*a.v.y-a.v.z*b.v.x+a.v.x*b.v.z),
            2*(a.w*b.v.z-b.w*a.v.z-a.v.x*b.v.y+a.v.y*b.v.x)
        };
        assert(distance(omega,m.f[i].rest) < 1e-5);
    }
    assert(m.p[6].pos.x > 0.2);
}

static void drape(void)
{
    zstr_capsule obstacles[] = {
        {.radius=0.35,.friction=0.2},
        {.a={-0.8,-0.6,0.1},.b={0,-0.5,0.1},.radius=0.18,.friction=0.1},
        {.a={0,-0.5,0.1},.b={0.8,-0.6,0.1},.radius=0.18,.friction=0.1}
    };
    zstr_scene s = scene();
    s.capsules = obstacles;
    s.capsule_count = 3;
    s.gravity.y = -9.81;
    s.normal_drag = 3;
    s.iterations = 12;
    s.substeps = 2;
    double gap[3] = {1,1,1};
    for (int k=0; k<32; ++k) {
        storage m;
        zstr_rod r = straight(&m);
        r.alpha_bend = 0.1;
        s.root = (zstr_vec){(k-15.5)*0.022,0.36,-0.32};
        for (int i=0; i<17; ++i)
            m.p[i].pos = (zstr_vec){s.root.x,s.root.y,s.root.z+i*0.1};
        for (int j=0; j<75; ++j)
            assert(zstr_step(&r,&s));
        for (int i=0; i<17; ++i) {
            for (int j=0; j<3; ++j) {
                double d = zstr_clearance(m.p[i].pos,r.radius,&obstacles[j]);
                assert(d >= -1e-6);
                gap[j] = fmin(gap[j],d);
            }
            if (i<16) {
                zstr_quat q = m.f[i].q;
                assert(fabs(hypot(q.w,distance(q.v,(zstr_vec){0}))-1) <= 1e-6);
            }
        }
    }
    printf("minimum gaps %g %g %g\n",gap[0],gap[1],gap[2]);
    for (int i=0; i<3; ++i)
        assert(gap[i] < 1e-5);
}

static uint64_t wind(void)
{
    storage m;
    zstr_rod r = straight(&m);
    zstr_scene s = scene();
    zstr_vec offsets[17] = {{0}};
    offsets[16].x = 1;
    s.wind_offsets = offsets;
    s.wind.z = 1;
    s.normal_drag = 10;
    s.tangent_drag = 1;
    s.attach = false;
    r.alpha_stretch = 1;
    assert(zstr_step(&r,&s));
    assert(m.p[16].vel.x > m.p[16].vel.z && m.p[16].vel.z > 0);
    s.attach = true;
    s.root.x = 0.02;
    s.orientation = (zstr_quat){.w=0.8,.v.y=0.6};
    assert(zstr_step(&r,&s));
    assert(m.p[0].pos.x == s.root.x && m.f[0].q.v.y == 0.6);
    return zstr_digest(&r);
}

static void invalid(void)
{
    storage m;
    zstr_rod r = straight(&m);
    zstr_scene s = scene();
    uint64_t before = zstr_digest(&r);
    s.dt = -1;
    assert(!zstr_step(&r,&s));
    s = scene();
    s.wind.x = INFINITY;
    assert(!zstr_step(&r,&s));
    s = scene();
    r.alpha_twist = -1;
    assert(!zstr_step(&r,&s));
    r.alpha_twist = 0;
    r.radius = -1;
    assert(!zstr_step(&r,&s));
    r.radius = 0.004;
    m.f[15].q.w = NAN;
    assert(!zstr_step(&r,&s));
    m.f[15].q.w = 1;
    r.count = 1;
    assert(!zstr_step(&r,&s));
    r.count = 17;
    assert(before == zstr_digest(&r));
}

static void digest_reference(void)
{
    storage m;
    zstr_rod r = straight(&m);
    r.count = 2;
    r.radius = 0;
    m.p[1].pos.z = m.f[0].length = m.f[0].inv_inertia = 1;
    assert(zstr_digest(&r) == UINT64_C(0x79f8a0438b4c0880));
    zstr_scene s = scene();
    s.dt = 1;
    s.substeps = s.iterations = 1;
    m.p[1].vel.x = s.gravity.x = DBL_MAX;
    uint64_t before = zstr_digest(&r);
    assert(!zstr_step(&r,&s));
    assert(zstr_digest(&r) == before);
}

static void moving_contact(void)
{
    storage m;
    zstr_rod r = straight(&m);
    r.count = 2;
    r.alpha_stretch = 1;
    zstr_capsule c = {.a={-1,0,0},.b={1,0,0},.radius=0.2,
                      .velocity_a.x=1,.velocity_b.x=1,.friction=1};
    zstr_scene s = scene();
    s.capsules = &c;
    s.capsule_count = 1;
    s.substeps = s.iterations = 1;
    uint64_t before = zstr_digest(&r);
    assert(!zstr_step(&r,&s));
    assert(zstr_digest(&r) == before);
    s.attach = false;
    assert(zstr_step(&r,&s));
    assert(fabs(m.p[1].vel.x-1) < 1e-10);
    assert(m.p[1].pos.z >= 0.204);
    assert(zstr_clearance(m.p[0].pos,r.radius,&c) >= -1e-9);
}

static void compliant_reference(void)
{
    storage m;
    zstr_rod r = straight(&m);
    zstr_scene s = scene();
    s.substeps = 1;
    s.dt = 0.5;
    r.count = 2;
    r.alpha_stretch = 25;
    m.p[1].pos = (zstr_vec){0.2,0,0.3};
    // Pinned frame, unit mass. alpha/h^2 = 1/l^2 = 100.
    // Accumulated multipliers preserve half the initial residual.
    assert(zstr_step(&r,&s));
    assert(distance(m.p[1].pos,(zstr_vec){0.1,0,0.2}) < 1e-12);
    r = straight(&m);
    r.count = 3;
    m.f[1].q.w = -1;
    m.f[0].rest.z = 0.4;
    s.iterations = 1;
    r.alpha_twist = 25;
    assert(zstr_step(&r,&s));
    assert(fabs(m.f[1].q.v.z/m.f[1].q.w-0.1) < 1e-12);
}

int main(void)
{
    double stiff = cantilever(0), soft = cantilever(0.02);
    assert(stiff >= 0 && stiff < soft);
    curl(0);
    curl(0.15);
    drape();
    invalid();
    moving_contact();
    digest_reference();
    compliant_reference();
    uint64_t a = wind();
    assert(a && a == wind());
    puts("zstrand passed");
    return 0;
}
