/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadowmap/zshadowmap.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double v)
{
    digest = (digest ^ (uint64_t)llround(v*1000000)) * UINT64_C(1099511628211);
}

static void splits(void)
{
    double e[5];
    assert(zsm_splits(1,257,0,4,e,5));
    for (int i = 0; i <= 4; ++i) assert(e[i] == 1 + 64*i);
    assert(zsm_splits(1,256,1,4,e,5));
    for (int i = 0; i <= 4; ++i) assert(e[i] == (1 << (2*i)));
    assert(zsm_splits(1,256,0.5,4,e,5));
    assert(e[0] == 1 && e[4] == 256 && e[2] == 72.25);
    for (int i = 1; i <= 4; ++i) {
        assert(e[i] > e[i-1]);
        record(e[i]);
    }
    assert(!zsm_splits(1,2,0,4,e,4));
    assert(!zsm_splits(1,2,0,4,NULL,5));
    assert(!zsm_splits(1,2,NAN,4,e,5));
    assert(!zsm_splits(1,2,0,UINT32_MAX,e,SIZE_MAX));
    assert(!zsm_splits(1,nextafter(1,2),0,4,e,5));
    assert(e[2] == 72.25);
}

static double project(zsm_vec v, zsm_vec u)
{
    return v.x*u.x + v.y*u.y + v.z*u.z;
}

static void corners(zsm_slice s, zsm_ortho o)
{
    for (int i = 0; i < 8; ++i) {
        double d = i & 1 ? s.near_z : s.far_z;
        double h = d*s.tan_half_y;
        zsm_vec p = {s.eye.x + (i & 2 ? h : -h)*s.aspect,
                     s.eye.y + (i & 4 ? h : -h), s.eye.z + d};
        double x = project(p,o.x), y = project(p,o.y), z = project(p,o.z);
        assert(o.min.x <= x && x <= o.max.x);
        assert(o.min.y <= y && y <= o.max.y);
        assert(o.min.z <= z && z <= o.max.z);
        double r = hypot(hypot(p.x-o.center.x,p.y-o.center.y),p.z-o.center.z);
        assert(r <= o.radius + 1e-12);
    }
}

static zsm_slice camera(void)
{
    return (zsm_slice){.forward = {0,0,1}, .light = {0,0,1}, .light_up = {0,1,0},
                       .near_z = 2, .far_z = 10, .tan_half_y = 0.25,
                       .aspect = 1, .resolution = 1024};
}

static void stable(void)
{
    zsm_slice s = camera();
    zsm_ortho a, b;
    assert(zsm_fit(&s,&a));
    assert(a.center.z == 6.75 && fabs(a.radius - sqrt(23.0625)) < 1e-12);
    record(a.radius);
    for (int i = -16; i <= 16; ++i) {
        s.eye.x = i * a.texel / 8;
        s.eye.y = -0.3 * a.texel;
        assert(zsm_fit(&s,&b));
        corners(s,b);
        assert(a.texel == b.texel && a.min.y == b.min.y && a.max.y == b.max.y);
        double shift = round(i/8.0);
        assert(b.min.x == (shift-512)*a.texel && b.max.x == (shift+512)*a.texel);
    }
    s.light = (zsm_vec){3,-4,2};
    assert(zsm_fit(&s,&b));
    corners(s,b);
    s.forward = (zsm_vec){1,0,0};
    assert(zsm_fit(&s,&b) && a.texel == b.texel);
    s.forward = camera().forward;
    s.tan_half_y = 1;
    assert(zsm_fit(&s,&b) && b.center.z == s.far_z);
    corners(s,b);
}

static void bad_fit(void)
{
    zsm_slice s = camera();
    zsm_ortho o;
    assert(!zsm_fit(NULL,&o) && !zsm_fit(&s,NULL));
    union { zsm_slice s; zsm_ortho o; } alias = {.s = s};
    assert(!zsm_fit(&alias.s,&alias.o));
    s.near_z = s.far_z;
    assert(!zsm_fit(&s,&o));
    s = camera();
    s.light_up = s.light;
    assert(!zsm_fit(&s,&o));
    s = camera();
    s.aspect = NAN;
    assert(!zsm_fit(&s,&o));
    s.aspect = DBL_MAX;
    assert(!zsm_fit(&s,&o));
    s = camera();
    s.resolution = 1;
    assert(!zsm_fit(&s,&o));
}

static zsm_query query(double *map)
{
    for (int i = 0; i < 64; ++i) map[i] = i < 32 ? 2 : 16;
    return (zsm_query){.depth = map, .width = 64, .height = 1, .capacity = 64,
                       .receiver = 6, .light_width = 4, .texel = 1, .x = 8,
                       .rotation = 0.7, .search = 8, .samples = 256};
}

static void soft(void)
{
    double map[64];
    zsm_query q = query(map);
    zsm_result r;
    assert(zsm_pcss(&q,&r) && r.blockers == 256 && r.blocker_depth == 2);
    assert(r.visibility == 0 && r.penumbra == 8);
    q.receiver = 10;
    assert(zsm_pcss(&q,&r) && r.penumbra == 16);
    q.receiver = 6;
    double last = 0;
    for (int i = 0; i <= 160; ++i) {
        q.x = 26.5 + i/16.0;
        assert(zsm_pcss(&q,&r));
        assert(r.visibility >= last && r.visibility - last < 0.02);
        if (i == 80) assert(fabs(r.visibility - 0.5) < 0.02);
        last = r.visibility;
        record(last);
    }
    assert(last == 1);
    q.x = 55;
    assert(zsm_pcss(&q,&r) && r.blockers == 0 && r.visibility == 1 && r.penumbra == 0);
    q.x = 8;
    q.directional = true;
    q.light_width = 0.25;
    assert(zsm_pcss(&q,&r) && r.penumbra == 1);
    q.samples = 2;
    q.rotation = 0;
    q.search = 2;
    map[9] = 4;
    assert(zsm_pcss(&q,&r) && r.blocker_depth == 3);
}

static void bad_query(void)
{
    double map[64];
    zsm_query q = query(map);
    zsm_result r = {.visibility = 42};
    assert(!zsm_pcss(NULL,&r) && !zsm_pcss(&q,NULL));
    union { zsm_query q; zsm_result r; } alias = {.q = q};
    assert(!zsm_pcss(&alias.q,&alias.r));
    assert(!zsm_pcss(&q,(zsm_result *)(void *)map));
    q.capacity--;
    assert(!zsm_pcss(&q,&r));
    q.width = q.height = UINT32_MAX;
    q.capacity = SIZE_MAX;
    assert(!zsm_pcss(&q,&r));
    q = query(map);
    q.light_width = DBL_MAX;
    assert(!zsm_pcss(&q,&r));
    q = query(map);
    q.search = 0;
    map[8] = NAN;
    assert(!zsm_pcss(&q,&r));
    q.depth = NULL;
    assert(!zsm_pcss(&q,&r) && r.visibility == 42);
}

static void bias_blend(void)
{
    zsm_bias b;
    zsm_vec n = {0,0,1};
    assert(zsm_offset(n,n,1,1,1,&b) && b.depth == 0 && b.offset.z == 0);
    assert(zsm_offset(n,(zsm_vec){3,0,4},1,1,2,&b));
    assert(fabs(b.depth-0.75) < 1e-12 && fabs(b.offset.z-0.6) < 1e-12);
    assert(zsm_offset(n,(zsm_vec){1,0,0},1,0.25,0.5,&b) && b.depth == 0.25);
    assert(!zsm_offset(n,n,NAN,1,1,&b));
    double t;
    assert(zsm_blend(1,2,6,&t) && t == 0);
    assert(zsm_blend(3,2,6,&t) && t == 0.15625);
    assert(zsm_blend(4,2,6,&t) && t == 0.5);
    assert(zsm_blend(7,2,6,&t) && t == 1);
    assert(!zsm_blend(1,1,1,&t));
}

int main(void)
{
    splits();
    stable();
    bad_fit();
    soft();
    bad_query();
    bias_blend();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
