/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsplinecam/zsplinecam.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zsc_pose origin = {{0,0,0}, {1,0,0,0}};
static uint64_t digest = UINT64_C(14695981039346656037);

static void check(double actual, double expected)
{
    assert(fabs(actual - expected) < 1e-10);
    uint64_t value = (uint64_t)llround(actual * 1e6);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void springs(void)
{
    zsc_pose goal = {{3,-6,9}, {0.5,0.5,-0.5,0.5}};
    zsc_rig a = {.pose = origin}, b = a;
    assert(zsc_step(&a, goal, 10, 0.1));
    for (int i = 0; i < 10; ++i) assert(zsc_step(&b, goal, 10, 0.01));
    double f = 1 - 2*exp(-1);
    check(a.pose.position.x, 3*f);
    check(a.velocity.z, 90*exp(-1));
    check(a.pose.rotation.w, cos(acos(0.5)*f));
    check(a.pose.rotation.x, sin(acos(0.5)*f)/sqrt(3));
    check(a.pose.position.x, b.pose.position.x);
    check(a.pose.position.y, b.pose.position.y);
    check(a.pose.position.z, b.pose.position.z);
    check(a.pose.rotation.w, b.pose.rotation.w);
    check(a.pose.rotation.x, b.pose.rotation.x);
    check(a.pose.rotation.y, b.pose.rotation.y);
    check(a.pose.rotation.z, b.pose.rotation.z);
    check(a.velocity.y, b.velocity.y);
    check(a.angular.z, b.angular.z);
    for (int i = 0; i < 200; ++i) {
        double x = a.pose.position.x, w = a.pose.rotation.w;
        assert(zsc_step(&a, goal, 10, 0.03));
        assert(a.pose.position.x >= x && a.pose.position.x <= 3);
        assert(a.pose.rotation.w <= w + 1e-14 && a.pose.rotation.w >= 0.5 - 1e-14);
    }
    goal.rotation = (zsc_quat){-1,0,0,0};
    assert(zsc_step(&b, goal, 10, DBL_MAX));
    check(fabs(b.pose.rotation.w), 1);
    check(b.pose.position.z, 9);
    b.velocity.x = -100;
    assert(zsc_step(&b, origin, 2, 1));
    check(b.pose.position.x, 0);
    check(b.velocity.x, 0);
}

static void framing(void)
{
    zsc_sphere pair[] = {{{-3,1,0},1}, {{3,1,0},1}};
    zsc_frame f;
    for (int i = 0; i < 2; ++i) {
        double aspect = i ? 0.6 : 1.8;
        double v = 0.55, h = atan(tan(v)*aspect);
        assert(zsc_fit(&f, pair, 2, 2*v, aspect, 0.1));
        check(f.bounds.center.x, 0);
        check(f.bounds.radius, 4);
        assert(f.distance*sin(v) > 4 && f.distance*sin(h) > 4);
        check(f.distance*sin(atan(0.9*tan(fmin(v,h)))), 4);
        assert(zsc_fit(&f, &f.bounds, 1, 2*v, aspect, 0));
        check(f.distance, 4/sin(fmin(v,h)));
    }
}

static void collision(void)
{
    zsc_arm arm = {8, 2};
    assert(zsc_extend(&arm, 8, 2, 5, 0.01));
    check(arm.length, 2);
    check(arm.velocity, 0);
    assert(zsc_extend(&arm, 8, 10, 5, 0.2));
    check(arm.length, 8 - 12*exp(-1));
    for (int i = 0; i < 100; ++i) {
        double before = arm.length;
        assert(zsc_extend(&arm, 8, 10, 5, 0.08));
        assert(arm.length >= before && arm.length <= 8);
    }
    check(arm.length, 8);
    assert(zsc_extend(&arm, 8, 0, 5, 0.01));
    check(arm.length, 0);
}

static void effects(void)
{
    zsc_pose base = origin, p;
    assert(zsc_lead(&base, base, (zsc_vec){2,-1,3}, 0.5, 0.4));
    check(base.position.z, 1.5);
    check(base.rotation.z, -sin(0.2));
    zsc_shake s = {1,0};
    for (int i = 1; i <= 10; ++i) {
        double before = s.trauma;
        assert(zsc_sample(&s, &p, base, 2, 1, 1, 0.125));
        assert(s.trauma <= before);
        check(s.trauma, fmax(0,1-i*0.125));
        check(p.position.x, 1+2*s.trauma*s.trauma*sin(31*i*0.125));
        check(p.rotation.z, -sin(0.2+0.5*s.trauma*s.trauma*sin(37*i*0.125)));
    }
    check(s.trauma, 0);
}

static void matrices(void)
{
    zsc_pose p = {{2,3,4},{1,0,1,0}};
    zsc_matrix m;
    assert(zsc_view(&m, p));
    check(m.m[12], 4);
    check(m.m[13], -3);
    check(m.m[14], -2);
    check(m.m[2], 1);
    assert(zsc_projection(&m, 1, 2, 0.1, 500));
    check(m.m[0], 0.5/tan(0.5));
    check(m.m[5], 1/tan(0.5));
    check(m.m[11], -1);
    check((m.m[14]-0.1*m.m[10])/0.1, 1);
    check((m.m[14]-500*m.m[10])/500, 0);
}

static void guards(void)
{
    zsc_rig r = {.pose = origin};
    zsc_matrix m;
    zsc_frame f;
    zsc_arm arm = {1,0};
    zsc_shake s = {1,0};
    assert(!zsc_step(NULL, origin, 1, 1));
    assert(!zsc_step(&r, origin, NAN, 1));
    assert(!zsc_step(&r, (zsc_pose){0}, 1, 1));
    assert(!zsc_view(NULL, origin));
    assert(!zsc_projection(&m, 1, 1, 1, 1));
    assert(!zsc_projection(&m, 1, 1, DBL_MAX*0.9, DBL_MAX));
    assert(!zsc_fit(&f, NULL, 1, 1, 1, 0));
    assert(!zsc_fit(&f, &f.bounds, SIZE_MAX, 1, 1, 0));
    assert(!zsc_extend(&arm, 4, NAN, 1, 1));
    union { zsc_pose pose; zsc_shake shake; } shared = {.shake = s};
    assert(!zsc_sample(&shared.shake, &shared.pose, origin, 1, 1, 1, 0.1));
    check(shared.shake.trauma, 1);
    assert(!zsc_sample(&s, &r.pose, origin, 1, 1, 1, DBL_MAX));
    assert(!zsc_lead(&r.pose, origin, (zsc_vec){DBL_MAX,0,0}, 2, 0));
    check(r.pose.position.x, 0);
    check(arm.length, 1);
    check(s.trauma, 1);
}

int main(void)
{
    springs();
    framing();
    collision();
    effects();
    matrices();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
