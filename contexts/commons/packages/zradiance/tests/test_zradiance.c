/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zradiance/zradiance.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zr_ray rays[100000];
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t n = (uint64_t)llround(value*1000000);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)n)*UINT64_C(1099511628211);
        n >>= 8;
    }
}

static zr_sample medium(zr_vec p, zr_vec d, void *ctx)
{
    (void)p;
    (void)d;
    (void)ctx;
    return (zr_sample){1,2,0.25};
}

static zr_sample varying(zr_vec p, zr_vec d, void *ctx)
{
    (void)d;
    (void)ctx;
    return (zr_sample){0.8+0.1*p.x,1+p.x,0.25};
}

static void split_interval(zr_field field)
{
    zr_scene s = {2,1,8,8,1,1,1,1,1,0,{0,0,0},field,NULL};
    zr_vec d = {1,0,0};
    zr_ray full, near, far;
    assert(zr_trace(&s,s.origin,d,0,3.7,&full));
    assert(zr_trace(&s,s.origin,d,0,1.37,&near));
    assert(zr_trace(&s,s.origin,d,1.37,3.7,&far));
    assert(fabs(near.light+near.transmission*far.light-full.light)<1e-12);
    assert(fabs(near.transmission*far.transmission-full.transmission)<1e-12);
    if (field == medium) {
        assert(fabs(full.transmission-pow(0.75,3.7))<1e-12);
        assert(fabs(full.light-2*(1-pow(0.75,3.7)))<1e-12);
    }
}

static double read_probe(const zr_scene *s, unsigned c, size_t i, zr_vec n)
{
    double v;
    assert(zr_integrate(s,rays,100000,c,i,n,&v));
    record(v);
    return v;
}

static void furnace(unsigned dim)
{
    zr_scene s = {dim,3,8,32,5,4,dim==3?3:1,0.5,1,2,{0,0,0},medium,NULL};
    zr_level l;
    assert(zr_layout(&s,2,&l));
    assert(l.start==5 && l.end==21 && l.spacing==2);
    assert(l.nx==2 && l.ny==1 && l.nz==1);
    assert(l.directions==(dim==2?128:512));
    zr_ray interval;
    assert(zr_trace(&s,s.origin,(zr_vec){1,0,0},1,5,&interval));
    assert(interval.transmission==0.31640625 && interval.light==1.3671875);
    size_t count = zr_capacity(&s);
    assert(count<=100000 && zr_solve(&s,rays,count));
    for (unsigned c = 0; c < s.levels; ++c) {
        assert(zr_layout(&s,c,&l));
        for (size_t i = 0; i < l.probes; ++i) {
            zr_vec normal = dim==3 ? (zr_vec){0,0,1} : (zr_vec){0};
            assert(fabs(read_probe(&s,c,i,normal)-2)<1e-6);
        }
        for (size_t i = 0; i < l.probes*l.directions; ++i) {
            zr_ray r = rays[l.offset+i];
            assert(fabs(r.light-2)<1e-12);
            assert(fabs(r.transmission-pow(0.75,21-l.start))<1e-12);
        }
    }
}

enum mode { CLEAR, WALL, SMOOTH };
static zr_sample polar(zr_vec p, zr_vec d, void *ctx)
{
    (void)ctx;
    double x = round(p.x/10), y = round(p.y/10), z = round(p.z/10);
    if (p.x==10*x && p.y==10*y && p.z==10*z)
        return (zr_sample){1,2,0.5};
    return (zr_sample){4,x+2*y+4*z+(d.z>0 ? 8 : 0),1};
}

static void volume(void)
{
    zr_scene s = {3,2,8,1,3,3,3,10,1,0,{0,0,0},polar,NULL};
    assert(zr_solve(&s,rays,100000));
    for (size_t i = 0; i < 27; ++i) {
        double base = 1+0.5*((i%3)+2*(i/3%3)+4*(i/9));
        double up = read_probe(&s,0,i,(zr_vec){0,0,1});
        double down = read_probe(&s,0,i,(zr_vec){0,0,-1});
        assert(fabs(up-base-4)<1e-12);
        assert(fabs(down-base)<1e-12);
    }
}


static zr_sample planes(zr_vec p, zr_vec d, void *ctx)
{
    enum mode mode = *(enum mode *)ctx;
    zr_sample air = {100,0,0};
    if (d.x <= 0) return air;
    if (mode==WALL && p.x < 2-1e-10)
        return (zr_sample){(2-p.x)/d.x,0,0};
    if (mode==WALL && fabs(p.x-2)<1e-10 && p.y<=0)
        return (zr_sample){1,0,1};
    if (p.x < 6-1e-10) return (zr_sample){(6-p.x)/d.x,0,0};
    if (fabs(p.x-6)>1e-10) return air;
    double power = mode==SMOOTH ? fmax(0,1-p.y*p.y/16) : fabs(p.y)<=1;
    return (zr_sample){1,power,1};
}

static void profile(enum mode mode, unsigned levels, double out[41])
{
    zr_scene s = {2,levels,768,8,1,41,1,0.05,levels==1?17.5:3.5,
                  0,{0,-1,0},planes,&mode};
    assert(zr_solve(&s,rays,100000));
    for (size_t i = 0; i < 41; ++i)
        out[i] = read_probe(&s,0,i,(zr_vec){1,0,0});
}

static void shadow(void)
{
    double open[41], wall[41];
    profile(CLEAR,2,open);
    profile(WALL,2,wall);
    double last = 0;
    for (unsigned i = 0; i <= 40; ++i) {
        assert(open[i]>0.14);
        if (i <= 8) assert(wall[i]==0);
        if (i >= 32) assert(wall[i]==open[i]);
        double ratio = wall[i]/open[i];
        assert(ratio>=last && ratio<=1 && ratio-last<0.09);
        last = ratio;
    }
    assert(fabs(wall[20]/open[20]-0.5)<1e-6);
}

static void comparison(void)
{
    double one[41], two[41];
    profile(SMOOTH,1,one);
    profile(SMOOTH,2,two);
    for (unsigned i = 0; i <= 40; ++i) {
        assert(one[i]>0.3 && fabs(one[i]-two[i])<0.0002);
        if (i && i<=20) assert(two[i]>=two[i-1]);
    }
}

static zr_sample invalid(zr_vec p, zr_vec d, void *ctx)
{
    (void)p;
    (void)d;
    (void)ctx;
    return (zr_sample){NAN,0,0};
}

static void guards(void)
{
    zr_scene s = {2,2,8,8,2,2,1,1,1,0,{0,0,0},medium,NULL};
    size_t n = zr_capacity(&s);
    assert(n==64);
    assert(!zr_solve(NULL,rays,n));
    assert(!zr_solve(&s,NULL,n));
    assert(!zr_solve(&s,rays,n-1));
    assert(!zr_solve(&s,rays,SIZE_MAX));
    assert(!zr_solve(&s,(zr_ray *)(void *)&s,n));
    assert(!zr_integrate(&s,rays,n,0,0,s.origin,&rays[0].light));
    assert(!zr_layout(&s,0,NULL));
    assert(!zr_trace(&s,s.origin,(zr_vec){1,0,0},NAN,1,rays));
    s.steps = 1;
    assert(!zr_solve(&s,rays,n));
    s.field = invalid;
    assert(!zr_solve(&s,rays,n));
    s.nx = SIZE_MAX;
    assert(!zr_capacity(&s));
    s.nx = 2;
    s.length = NAN;
    assert(!zr_capacity(&s));
}

int main(void)
{
    split_interval(medium);
    split_interval(varying);
    furnace(2);
    furnace(3);
    volume();
    shadow();
    comparison();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
