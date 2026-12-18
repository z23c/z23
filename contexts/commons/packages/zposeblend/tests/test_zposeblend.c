/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zposeblend/zposeblend.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t v = (uint64_t)llround(x * 1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static void close_to(double x, double y)
{
    assert(fabs(x - y) < 1e-11);
    record(x);
}

static void space_test(zp_space mode)
{
    const zp_point s[] = {{0,0},{0,1},{0,2},{-1,0},{1.2,-0.3},{-0.7,-1.1},{0.1,0.5}};
    enum { N = sizeof(s) / sizeof(*s) };
    double w[N];
    for (size_t i = 0; i < N; ++i) {
        assert(zp_weights(s, N, s[i], mode, w, N));
        for (size_t j = 0; j < N; ++j) assert(w[j] == (i == j));
    }
    for (int i = -32; i <= 32; ++i) {
        for (int j = -32; j <= 32; ++j) {
            assert(zp_weights(s, N, (zp_point){i/8.0,j/8.0}, mode, w, N));
            double sum = 0;
            for (size_t k = 0; k < N; ++k) {
                assert(w[k] >= 0 && w[k] <= 1);
                sum += w[k];
                record(w[k]);
            }
            assert(fabs(sum - 1) < 1e-12);
        }
    }
    assert(zp_weights(s, 2, (zp_point){0,0.25}, mode, w, N));
    close_to(w[1], 0.15625);
    assert(zp_weights(s, 2, (zp_point){1,0}, mode, w, N));
    close_to(w[1], mode == ZP_POLAR ? 0.5 : 0);
}

static void transition_test(void)
{
    zp_motion s = {1,-2,4}, q;
    double last = 1, damped = 1;
    for (int i = 0; i <= 128; ++i) {
        double t = i / 128.0;
        assert(zp_quintic(s, 1, t, &q));
        close_to(q.x, 1+t*(-2+t*(2+t*(-4+t*(5-2*t)))));
        close_to(q.v, -2+t*(4+t*(-12+t*(20-10*t))));
        close_to(q.a, 4+t*(-24+t*(60-40*t)));
        assert(q.x >= 0 && q.x <= last && q.v <= 0);
        last = q.x;
        assert(zp_damper(1, 0, 3, t, &q));
        close_to(q.x, (1+3*t)*exp(-3*t));
        close_to(q.v, -9*t*exp(-3*t));
        close_to(q.a, (27*t-9)*exp(-3*t));
        assert(q.x >= 0 && q.x <= damped);
        damped = q.x;
    }
    assert(zp_quintic(s, 2, 0, &q));
    assert(q.x == s.x && q.v == s.v && q.a == s.a);
    assert(zp_quintic(s, 2, 2, &q));
    assert(q.x == 0 && q.v == 0 && q.a == 0);
    assert(zp_quintic((zp_motion){2,0,0}, 2, 1, &q));
    close_to(q.x, 1);
    close_to(q.v, -1.875);
    close_to(q.a, 0);
}

static void same_joint(zp_joint a, zp_joint b)
{
    close_to(a.x, b.x);
    close_to(a.y, b.y);
    close_to(a.z, b.z);
    zp_quat p = a.rotation, q = b.rotation;
    close_to(p.x*p.x + p.y*p.y + p.z*p.z + p.w*p.w, 1);
    double sign = p.x*q.x + p.y*q.y + p.z*q.z + p.w*q.w < 0 ? -1 : 1;
    close_to(p.x, sign*q.x);
    close_to(p.y, sign*q.y);
    close_to(p.z, sign*q.z);
    close_to(p.w, sign*q.w);
}

static const zp_joint base = {1,2,-3,{0.6,0,0,0.8}};
static const zp_joint target = {-2,4,5,{0,-0.8,0,-0.6}};

static void rotation_test(void)
{
    zp_joint other = base, q;
    other.rotation = (zp_quat){-0.6,0,0,-0.8};
    for (int i = 0; i <= 32; ++i) {
        double t = i/32.0;
        assert(zp_pose(&base, &other, 1, ZP_NLERP, t, NULL, &q, 1));
        same_joint(q, base);
        assert(zp_pose(&base, &other, 1, ZP_SLERP, t, NULL, &q, 1));
        same_joint(q, base);
    }
    assert(zp_pose(&base, &target, 1, ZP_EXTRACT, 1, NULL, &q, 1));
    zp_joint partial, direct;
    assert(zp_pose(&base, &q, 1, ZP_APPLY, 0.3, NULL, &partial, 1));
    assert(zp_pose(&base, &target, 1, ZP_SLERP, 0.3, NULL, &direct, 1));
    same_joint(partial, direct);
    assert(zp_pose(&base, &q, 1, ZP_APPLY, 1, NULL, &q, 1));
    same_joint(q, target);
}

static void layer_test(void)
{
    zp_bone bones[] = {{SIZE_MAX,1},{0,0},{0,0.5},{2,0.5}};
    double m[4];
    assert(zp_mask(bones, 4, m, 4));
    assert(m[0] == 1 && m[1] == 0 && m[2] == 0.5 && m[3] == 0.25);
    zp_joint a[4], b[4];
    for (size_t i = 0; i < 4; ++i) {
        a[i] = (zp_joint){0,0,0,{0,0,0,1}};
        b[i] = (zp_joint){4,0,0,{0,0,1,0}};
    }
    zp_joint q;
    assert(zp_pose(a, b, 1, ZP_NLERP, 0.25, NULL, &q, 1));
    same_joint(q, (zp_joint){1,0,0,{0,0,1/sqrt(10),3/sqrt(10)}});
    assert(zp_pose(a, b, 4, ZP_SLERP, 1, m, a, 4));
    for (size_t i = 0; i < 4; ++i) {
        double angle = acos(0) * m[i];
        same_joint(a[i], (zp_joint){4*m[i],0,0,{0,0,sin(angle),cos(angle)}});
    }
    bones[2].parent = 3;
    assert(!zp_mask(bones, 4, m, 4));
    assert(!zp_mask(bones, 4, m, 3));
    assert(!zp_mask(NULL, 4, m, 4));
}

static void space_errors(void)
{
    zp_point s[] = {{0,0},{0,0}};
    double w[2] = {9,9};
    assert(!zp_weights(s, 2, s[0], ZP_POLAR, w, 2));
    assert(!zp_weights(NULL, 1, s[0], ZP_POLAR, w, 2));
    assert(!zp_weights(s, 0, s[0], ZP_POLAR, w, 2));
    assert(!zp_weights(s, 2, s[0], ZP_POLAR, w, 1));
    assert(!zp_weights(s, SIZE_MAX, s[0], ZP_POLAR, w, SIZE_MAX));
    assert(!zp_weights(s, 1, s[0], ZP_POLAR, &s[0].x, 1));
    s[1].y = NAN;
    assert(!zp_weights(s, 2, s[0], ZP_CARTESIAN, w, 2));
    s[1].y = DBL_MAX;
    s[0].y = -DBL_MAX;
    assert(!zp_weights(s, 2, s[0], ZP_CARTESIAN, w, 2));
    assert(w[0] == 9 && w[1] == 9);
    assert(zp_weights(s, 1, s[1], ZP_CARTESIAN, w, 1) && w[0] == 1);
}

static void pose_errors(void)
{
    zp_joint a[] = {base,base,base}, b[] = {target,target};
    assert(!zp_pose(a, b, 2, ZP_APPLY, 1, NULL, a+1, 2));
    assert(!zp_pose(a, b, 2, ZP_APPLY, 1, NULL, a, 1));
    assert(!zp_pose(a, b, 2, ZP_APPLY, NAN, NULL, a, 2));
    assert(!zp_pose(a, b, 2, ZP_APPLY, 1, &a[0].x, a, 2));
    assert(!zp_pose(a, b, 2, ZP_APPLY, 1, NULL, NULL, 2));
    b[1].rotation = (zp_quat){0};
    assert(!zp_pose(a, b, 2, ZP_NLERP, 1, NULL, a, 2));
    same_joint(a[0], base);
    b[1] = target;
    b[1].x = a[1].x = DBL_MAX;
    assert(!zp_pose(a, b, 2, ZP_APPLY, 1, NULL, a, 2));
    same_joint(a[0], base);
}

int main(void)
{
    space_test(ZP_CARTESIAN);
    space_test(ZP_POLAR);
    transition_test();
    rotation_test();
    layer_test();
    space_errors();
    pose_errors();
    zp_motion s = {1,2,3};
    assert(!zp_quintic(s, 0, 0, &s));
    assert(!zp_quintic(s, 1, NAN, &s));
    assert(!zp_quintic(s, 1, 0, NULL));
    assert(!zp_quintic(s, DBL_MAX, 1, &s));
    assert(!zp_damper(1, 0, 0, 0, &s));
    assert(!zp_damper(1, NAN, 1, 1, &s));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
