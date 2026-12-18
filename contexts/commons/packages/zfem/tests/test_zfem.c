// SPDX-License-Identifier: Apache-2.0
#include "zfem/zfem.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zfem_vec unit[4] = {{0,0,0},{1,0,0},{0,1,0},{0,0,1}};
static const size_t ids[4] = {0,1,2,3};
static const zfem_material rubber = {20000,0.45};

static void rigid(void)
{
    double w = 1/sqrt(30), x = 2*w, y = 3*w, z = 4*w;
    zfem_vec q[] = {
        {1,2,3},
        {2-2*(y*y+z*z),2+2*(x*y+w*z),3+2*(x*z-w*y)},
        {1+2*(x*y-w*z),3-2*(x*x+z*z),3+2*(y*z+w*x)},
        {1+2*(x*z+w*y),2+2*(y*z-w*x),4-2*(x*x+y*y)}
    };
    zfem_tet t;
    zfem_response r;
    assert(zfem_prepare(&t,unit,4,ids));
    assert(zfem_evaluate(&r,&t,q,(zfem_material){100,0.3}));
    assert(fabs(r.J-1) < 1e-12 && fabs(r.energy) < 1e-12);
    for (int i = 0; i < 4; ++i) {
        assert(fabs(r.force[i].x) < 1e-12);
        assert(fabs(r.force[i].y) < 1e-12);
        assert(fabs(r.force[i].z) < 1e-12);
    }
}

static void cube(zfem_tet t[6], zfem_node n[8])
{
    const size_t ring[] = {1,3,2,6,4,5,1};
    zfem_vec rest[8];
    for (int i = 0; i < 8; ++i) {
        rest[i] = (zfem_vec){i&1,(i>>1)&1,i>>2};
        n[i] = (zfem_node){.position = rest[i], .mass = 0.125};
    }
    for (int i = 0; i < 6; ++i) {
        size_t index[] = {0,ring[i],ring[i+1],7};
        assert(zfem_prepare(&t[i],rest,8,index));
        assert(t[i].volume == 1.0/6);
    }
}

static zfem_response response(const zfem_tet *t, const zfem_node *n)
{
    zfem_vec local[4];
    for (int i = 0; i < 4; ++i)
        local[i] = n[t->id[i]].position;
    zfem_response r;
    assert(zfem_evaluate(&r,t,local,rubber));
    return r;
}

static void stretch(void)
{
    zfem_tet t[6];
    zfem_node n[8];
    cube(t,n);
    for (int i = 0; i < 8; ++i)
        n[i].position.x *= 1.2;
    double expected = 0.2*20000*0.55/(1.45*0.1);
    for (int e = 0; e < 6; ++e) {
        zfem_response r = response(&t[e],n);
        assert(fabs(r.J-1.2) < 1e-12);
        assert(fabs(r.P.col[0].x-expected) < 1e-10);
        double h = 1e-5;
        size_t i = t[e].id[1];
        n[i].position.x += h;
        double plus = response(&t[e],n).energy;
        n[i].position.x -= 2*h;
        double minus = response(&t[e],n).energy;
        n[i].position.x += h;
        assert(fabs(r.force[1].x+t[e].volume*(plus-minus)/(2*h)) < 1e-7);
    }
}

static zfem_options options(void)
{
    return (zfem_options){.dt=0.001,.floor_z=-5,.iterations=8,.material=rubber};
}

static void recovery(double z)
{
    zfem_tet t;
    zfem_node n[4];
    zfem_work w[4];
    zfem_pair p;
    assert(zfem_prepare(&t,unit,4,ids));
    for (int i = 0; i < 4; ++i)
        n[i] = (zfem_node){.position=unit[i],.mass=i+1};
    n[3].position.z = z;
    assert(response(&t,n).J == z);
    for (int pass = 0; pass < 20; ++pass) {
        assert(zfem_step(n,4,&t,1,options(),w,&p));
        assert(p.repairs == (pass == 0 ? options().iterations : 0));
        assert(response(&t,n).J > 0.95);
        for (int i = 0; i < 4; ++i)
            assert(fabs(n[i].velocity.z) < 1e-8);
    }
}

static uint64_t drop(void)
{
    zfem_tet t[6];
    zfem_node n[8];
    zfem_work w[8];
    zfem_pair p[6];
    cube(t,n);
    zfem_options o = options();
    o.gravity.z = -9.81;
    o.floor_z = 0;
    o.friction = 0.35;
    o.damping = 0.1;
    for (int i = 0; i < 8; ++i)
        n[i].position.z += 0.5;
    bool hit = false;
    double peak = 0, rebound = 0;
    for (int pass = 0; pass < 700; ++pass) {
        assert(zfem_step(n,8,t,6,o,w,p));
        double volume = 0, low = INFINITY;
        for (int e = 0; e < 6; ++e)
            volume += t[e].volume*response(&t[e],n).J;
        peak = fmax(peak,fabs(volume-1));
        for (int i = 0; i < 8; ++i)
            low = fmin(low,n[i].position.z);
        assert(low >= 0);
        hit |= low == 0;
        if (hit)
            rebound = fmax(rebound,low);
    }
    printf("peak volume error %.8g rebound %.8g\n",peak,rebound);
    assert(hit && rebound > 0.01 && peak < 0.03);
    return zfem_digest(n,8);
}

static void invalid(void)
{
    zfem_tet t;
    zfem_response r;
    zfem_vec x[4] = {unit[0],unit[1],unit[2],unit[3]};
    assert(!zfem_prepare(&t,x,4,(size_t[]){0,1,3,2}));
    assert(!zfem_prepare(&t,x,4,(size_t[]){0,1,2,2}));
    assert(!zfem_prepare(&t,x,3,ids));
    assert(zfem_prepare(&t,x,4,ids));
    double bad[] = {-0.01,0.499,0.5,NAN,INFINITY};
    for (int i = 0; i < 5; ++i)
        assert(!zfem_evaluate(&r,&t,x,(zfem_material){1,bad[i]}));
    assert(!zfem_evaluate(&r,&t,x,(zfem_material){0,0}));
    assert(!zfem_evaluate(&r,&t,x,(zfem_material){-1,0}));
    x[0].x = INFINITY;
    assert(!zfem_prepare(&t,x,4,ids));
    x[0].x = NAN;
    assert(!zfem_evaluate(&r,&t,x,rubber));
}

static void step_checks(void)
{
    zfem_tet t;
    zfem_node n[4];
    zfem_work w[4];
    zfem_pair p;
    zfem_options o = options();
    assert(zfem_prepare(&t,unit,4,ids));
    for (int i = 0; i < 4; ++i)
        n[i] = (zfem_node){.position=unit[i],.mass=1};
    o.material = (zfem_material){1e9,0};
    assert(zfem_step(n,4,&t,1,o,w,&p));
    assert(fabs(response(&t,n).J-1) < 1e-12);
    uint64_t before = zfem_digest(n,4);
    assert(before == UINT64_C(0x58b145c5c95ec2d8));
    printf("digest %016" PRIx64 "\n",before);
    o.dt = 0;
    assert(!zfem_step(n,4,&t,1,o,w,&p));
    o.dt = -1;
    assert(!zfem_step(n,4,&t,1,o,w,&p));
    assert(before == zfem_digest(n,4));
    n[3].mass = 0;
    assert(!zfem_step(n,4,&t,1,options(),w,&p));
    n[3].mass = -1;
    assert(!zfem_step(n,4,&t,1,options(),w,&p));
    n[3].mass = 1;
    n[3].velocity.z = NAN;
    assert(!zfem_step(n,4,&t,1,options(),w,&p));
}

static void exact_rest(double poisson)
{
    zfem_tet t;
    zfem_node n[4];
    zfem_work w[4];
    zfem_pair p;
    zfem_options o = options();
    o.material = (zfem_material){2e11,poisson};
    assert(zfem_prepare(&t,unit,4,ids));
    for (int i = 0; i < 4; ++i)
        n[i] = (zfem_node){.position=unit[i],.mass=1};
    for (int pass = 0; pass < 20; ++pass) {
        assert(zfem_step(n,4,&t,1,o,w,&p));
        assert(p.repairs == 0);
        for (int i = 0; i < 4; ++i) {
            zfem_vec x = n[i].position, v = n[i].velocity;
            assert(x.x == unit[i].x && x.y == unit[i].y && x.z == unit[i].z);
            assert(v.x == 0 && v.y == 0 && v.z == 0);
        }
    }
}

static void stiff(void)
{
    zfem_tet t;
    zfem_node n[4];
    zfem_work w[4];
    zfem_pair p;
    zfem_options o = options();
    o.material = (zfem_material){2e11,0.498};
    assert(zfem_prepare(&t,unit,4,ids));
    for (int i = 0; i < 4; ++i)
        n[i] = (zfem_node){.position=unit[i],.mass=1};
    n[1].position.x = 1.01;
    for (int i = 0; i < 50; ++i) {
        assert(zfem_step(n,4,&t,1,o,w,&p));
        assert(p.repairs == 0);
        assert(fabs(response(&t,n).J-1) < 0.03);
        if (i == 0)
            assert(fabs(response(&t,n).J-1) < 1e-4);
    }
}

static void sliding(void)
{
    zfem_tet t;
    zfem_node n[4];
    zfem_work w[4];
    zfem_pair p;
    zfem_options o = options();
    o.floor_z = 0;
    o.friction = 0.25;
    o.iterations = 1;
    assert(zfem_prepare(&t,unit,4,ids));
    for (int i = 0; i < 4; ++i)
        n[i] = (zfem_node){unit[i],{2,0,-1},1};
    assert(zfem_step(n,4,&t,1,o,w,&p));
    assert(fabs(n[0].velocity.x-1.75) < 1e-12);
    assert(n[0].velocity.z == 0);
}

int main(void)
{
    rigid();
    stretch();
    recovery(-1);
    recovery(0);
    invalid();
    step_checks();
    sliding();
    exact_rest(0.498);
    exact_rest(0.3);
    stiff();
    uint64_t a = drop();
    assert(a == drop());
    printf("zfem %016" PRIx64 "\n",a);
    return 0;
}
