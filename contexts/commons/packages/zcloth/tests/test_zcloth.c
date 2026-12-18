/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcloth/zcloth.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct zcl_vec3 Vec;
enum { cols = 8, rows = 9, n = cols*rows, cap = 6*n };
static Vec p[n], old[n], v[n];
static float w[n];
static struct zcl_dist_constraint links[cap];
static struct zcl_cloth c;

static bool grid(uint32_t capacity, float spacing)
{
    return zcl_cloth_init_grid(&c, cols, rows, spacing, 1, 1e-7f, 0.001f,
                               p, old, v, w, links, capacity);
}

static double distance(Vec a, Vec b)
{
    double x = (double)a.x-b.x, y = (double)a.y-b.y, z = (double)a.z-b.z;
    return sqrt(x*x+y*y+z*z);
}

static uint64_t digest(uint64_t h, float value)
{
    uint32_t bits;
    static_assert(sizeof(bits) == sizeof(value));
    memcpy(&bits, &value, sizeof(bits));
    for (unsigned j = 0; j < 4; ++j) {
        h ^= bits & 255u;
        h *= UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

static void check_flag(void)
{
    Vec lo, hi;
    assert(zcl_cloth_compute_bounds(&c, &lo, &hi));
    assert(lo.y > -1.65 && hi.y < 0.01 && hi.x < 3.1);
    for (unsigned i = 0; i < cols; ++i)
        assert(p[i].z == i*0.2f && p[i].y == 0 && p[i].x == 0);
    for (unsigned i = 0; i < n; ++i) {
        assert(isfinite(distance(v[i], (Vec){0})));
        if (i%cols)
            assert(fabs(distance(p[i],p[i-1])-0.2) < 0.003);
        if (i >= cols)
            assert(fabs(distance(p[i],p[i-cols])-0.2) < 0.003);
    }
}

static uint64_t flag(bool advanced)
{
    assert(grid(cap, 0.2f));
    assert(c.constraint_count == 63+64+112+54+56);
    /* Turn the flag face toward the X axis. */
    for (unsigned i = 0; i < n; ++i)
        p[i] = old[i] = (Vec){0, p[i].y, p[i].x};
    for (unsigned i = 0; i < cols; ++i)
        assert(zcl_cloth_pin(&c, i, true, 0));
    for (int i = 0; i < 60; ++i) {
        assert(zcl_cloth_step(&c, NULL, 0, 1.0f/60, 4, 8));
        check_flag();
    }
    assert(p[n-cols].y < -1.59f && fabs(p[n-cols].x) < 0.01);
    c.wind[0] = 10;
    uint64_t h = UINT64_C(14695981039346656037);
    for (int frame = 0; frame < 120; ++frame) {
        const struct zcl_cloth_advanced off = {0};
        assert(advanced ? zcl_cloth_step_advanced(&c, &off, NULL, 0, 1.0f/60, 4, 8)
                        : zcl_cloth_step(&c, NULL, 0, 1.0f/60, 4, 8));
        check_flag();
        for (unsigned i = 0; i < n; ++i)
            h = digest(digest(digest(h, p[i].x), p[i].y), p[i].z);
    }
    printf("wind displacement %g\n", p[n-cols].x);
    assert(p[n-cols].x > 0.5f);
    return h;
}

static void sphere(void)
{
    assert(grid(cap, 0.2f));
    struct zcl_collider s = {.kind=ZCL_COL_SPHERE, .a={0.7f,-1,0.1f}, .radius=0.55f};
    for (int frame = 0; frame < 30; ++frame) {
        assert(zcl_cloth_step(&c, &s, 1, 0.01f, 4, 8));
        for (unsigned i = 0; i < n; ++i)
            assert(distance(p[i], s.a) >= s.radius-1e-6);
    }
}

static void particles(unsigned count)
{
    c = (struct zcl_cloth){.pos=p, .vel=v, .prev_pos=old, .inv_mass=w, .vert_count=count};
    for (unsigned i = 0; i < count; ++i) {
        w[i] = 1;
        p[i] = old[i] = v[i] = (Vec){0};
    }
}

static void contacts(void)
{
    particles(1);
    struct zcl_collider s = {.kind=ZCL_COL_CAPSULE, .a={0,-1,0}, .b={0,1,0}, .radius=1};
    assert(zcl_cloth_step(&c, &s, 1, 0.1f, 1, 1));
    assert(hypot(p[0].x,p[0].z) == 1);
    particles(1);
    p[0].y = 1.25f;
    assert(zcl_cloth_step(&c, &s, 1, 0.1f, 1, 1));
    assert(p[0].y == 2);
    particles(1);
    s = (struct zcl_collider){.kind=ZCL_COL_PLANE, .b={0,2,0}, .friction=1};
    v[0] = (Vec){5,-1,0};
    assert(zcl_cloth_step(&c, &s, 1, 0.1f, 1, 1));
    assert(p[0].y == 0 && p[0].x == 0);
}

static void volume(float sign)
{
    particles(4);
    struct zcl_tet_constraint t = {.v={0,1,2,3}, .rest_vol=sign/6};
    c.tets = &t;
    c.tet_count = 1;
    p[1].x = p[2].y = 1;
    p[3].z = sign*0.25f;
    for (unsigned i = 0; i < 3; ++i)
        assert(zcl_cloth_pin(&c,i,true,0));
    for (int frame = 0; frame < 80; ++frame) {
        c.gravity[2] = frame < 40 ? -sign*20 : 0;
        assert(zcl_cloth_step(&c,NULL,0,0.01f,2,4));
        assert(fabs(p[3].z/6.0-t.rest_vol) < 1e-7);
    }
    t.v[3] = 4;
    assert(!zcl_cloth_step(&c,NULL,0,1,1,1));
}

static void compliance(void)
{
    particles(2);
    struct zcl_dist_constraint d = {.a=0, .b=1, .rest_len=1, .compliance=0.25f};
    c.constraints = &d;
    c.constraint_count = 1;
    p[1].x = 2;
    assert(zcl_cloth_pin(&c,0,true,0));
    assert(zcl_cloth_step(&c,NULL,0,0.5f,1,10));
    assert(p[1].x == 1.5f);
    assert(zcl_cloth_pin(&c,0,false,2) && w[0] == 2);
    d.b = 2;
    assert(!zcl_cloth_step(&c,NULL,0,1,1,1));
}

static void invalid(void)
{
    assert(grid(cap, 1));
    p[0].x = 37;
    links[0].rest_len = 42;
    assert(!grid(348, 1));
    assert(!grid(cap, NAN));
    assert(!grid(cap, FLT_MAX));
    assert(!zcl_cloth_init_grid(&c, UINT32_MAX, UINT32_MAX, 1,1,0,0,
                                p,old,v,w,links,UINT32_MAX));
    assert(p[0].x == 37 && links[0].rest_len == 42);
    assert(!zcl_cloth_pin(&c,n,true,0));
    assert(!zcl_cloth_pin(&c,0,false,0));
    assert(!zcl_cloth_step(&c,NULL,0,0,1,1));
    assert(!zcl_cloth_step(&c,NULL,0,NAN,1,1));
    assert(!zcl_cloth_step(&c,NULL,0,1,0,1));
    assert(!zcl_cloth_step(&c,NULL,0,1,1,0));
    assert(!zcl_cloth_step(&c,NULL,1,1,1,1));
    struct zcl_collider s = {.kind=ZCL_COL_PLANE};
    assert(!zcl_cloth_step(&c,&s,1,1,1,1));
    s.b.y = 1;
    s.friction = NAN;
    assert(!zcl_cloth_step(&c,&s,1,1,1,1));
    c.wind[0] = INFINITY;
    assert(!zcl_cloth_step(&c,NULL,0,1,1,1));
    p[0].y = NAN;
    Vec lo, hi;
    assert(!zcl_cloth_compute_bounds(&c,&lo,&hi));
}

#include "zcloth_advanced_checks.h"

int main(void)
{
    invalid();
    contacts();
    compliance();
    volume(1);
    volume(-1);
    sphere();
    uint64_t hash = flag(false);
    assert(flag(true) == hash);
    assert(hash == UINT64_C(0xb3e8b0b12ebfda0e));
    self_collision();
    billow();
    tearing();
    tearing_while_stepping();
    selfcol_overflow();
    standalone();
    neo_hookean();
    printf("zcloth FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
