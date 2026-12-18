/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionmatch/zmotionmatch.h"

#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ZMM_TEST_PI 3.14159265358979323846f
#define ZMM_EXPECTED_DIGEST UINT64_C(0xdb043c44741eb43f)
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #condition); \
        return 0; \
    } \
} while (0)

#include "qualification.h"

static int test_fold(void)
{
    zmm_chain chain = {.joint_count = 3, .bone_lengths = {1, 1, 1},
        .joints = {{0, 0, 0}, {1, 0, 0}, {2, 0, 0}, {3, 0, 0}}};
    zmm_vec3 target = {1, 0, 0};
    CHECK(zmm_fabrik_solve(&chain, 1, &target, 1e-6f, 32));
    CHECK(test_chain_valid(&chain));
    CHECK(test_distance(chain.joints[2], target) == 0);
    zmm_chain outside = chain;
    target.x = 2.00005f;
    CHECK(!zmm_fabrik_solve(&outside, 1, &target, 1e-6f, 32));
    CHECK(outside.joint_count == 0);
    target.x = 0;
    CHECK(zmm_fabrik_solve(&chain, 1, &target, 1e-6f, 32));
    CHECK(test_chain_valid(&chain));
    CHECK(test_distance(chain.joints[2], target) == 0);
    chain.joint_count = 4;
    chain.joints[1] = (zmm_vec3){1, 0, 0};
    chain.joints[2] = (zmm_vec3){2, 0, 0};
    CHECK(zmm_fabrik_solve(&chain, 1, &target, 1e-6f, 32));
    CHECK(test_chain_valid(&chain));
    CHECK(test_distance(chain.joints[3], target) == 0);
    chain.bone_lengths[0] = 3;
    CHECK(!zmm_fabrik_solve(&chain, 1, &target, 1e-6f, 32));
    CHECK(chain.joint_count == 0);
    return 1;
}

static int test_boundaries(void)
{
    zmm_features poses[2] = {{{0}}, {{1}}};
    float weights[ZMM_FEATURE_COUNT] = {1};
    size_t best = 9;
    double cost = 9;
    zmm_inertializer spring = {{1, 0, 0}, {0, 0, 0}};
    zmm_vec3 foot = {1, 2, 3};
    zmm_foot_lock_state lock = {0};

    CHECK(zmm_search_pose(poses, 2, poses, weights, 1, 1, &best, &cost));
    CHECK(best == 0 && cost == 0);
    cost = 9;
    CHECK(!zmm_search_pose(poses, 2, poses, weights, 1, 1, NULL, &cost));
    CHECK(cost == 0);
    poses[1].v[23] = NAN;
    CHECK(!zmm_search_pose(poses, 2, poses, weights, 0, 2, &best, &cost));
    CHECK(best == 0 && cost == 0);
    CHECK(zmm_inertialize_step(&spring, 1, 1e30f));
    CHECK(spring.offset.x == 0 && spring.velocity.x == 0);
    CHECK(!zmm_inertialize_step(&spring, 1, INFINITY));
    CHECK(!zmm_foot_lock(&lock, 2, 0, &foot, 1, 1, &foot));
    CHECK(foot.x == 0 && lock.active == 0);
    return 1;
}

static double distance3(zmm_vector a, zmm_vector b)
{
    return hypot(hypot(a.x-b.x, a.y-b.y), a.z-b.z);
}

static int unit(zmm_quat q)
{
    return fabs(hypot(hypot(q.x, q.y), hypot(q.z, q.w))-1) <= 1e-6;
}

static zmm_vector speed(zmm_quat a, zmm_quat b, double dt)
{
    zmm_vector r = zmm_quat_log(zmm_quat_mul(b, zmm_quat_conj(a)));
    return (zmm_vector){r.x/dt, r.y/dt, r.z/dt};
}

static int test_squad(void)
{
    zmm_quat q[] = {{.w = 1}, zmm_quat_exp((zmm_vector){0, 2.8, 0}),
        {.w = -1}, zmm_quat_exp((zmm_vector){1, 0, -1.5}),
        zmm_quat_exp((zmm_vector){0, -0.9, 1})};
    zmm_quat t[5] = {q[0], q[1], q[2], q[3], q[4]};
    for (int i = 1; i < 4; ++i)
        t[i] = zmm_squad_tangent(q[i-1], q[i], q[i+1]);
    for (int i = 0; i < 4; ++i) {
        zmm_quat prev = q[i];
        for (int j = 0; j <= 1000; ++j) {
            zmm_quat cur = zmm_squad_eval(q[i], q[i+1], t[i], t[i+1], j/1000.0);
            CHECK(unit(cur));
            CHECK(distance3(speed(prev, cur, 1), (zmm_vector){0}) < 0.02);
            prev = cur;
        }
        CHECK(distance3(speed(prev, q[i+1], 1), (zmm_vector){0}) < 1e-12);
    }
    const double h = 1e-6;
    for (int i = 1; i < 4; ++i) {
        zmm_quat l = zmm_squad_eval(q[i-1], q[i], t[i-1], t[i], 1-h);
        zmm_quat r = zmm_squad_eval(q[i], q[i+1], t[i], t[i+1], h);
        CHECK(distance3(speed(l, q[i], h), speed(q[i], r, h)) < 1e-3);
    }
    CHECK(fabs(zmm_quat_log(zmm_slerp(q[2], q[1], 0.25)).y-0.7) < 1e-12);
    CHECK(unit(zmm_slerp(q[0], q[2], 0.5)));
    return 1;
}

static int test_cut(void)
{
    const double half_pi = acos(0);
    zmm_pose old = {{1, 0, 0}, zmm_quat_exp((zmm_vector){0, half_pi, 0})};
    zmm_pose next = {.rotation.w = 1};
    zmm_velocity zero = {0};
    zmm_transition cut = zmm_inertialize_begin(old, zero, next, zero, 0.4);
    double angle = half_pi, x = 1;
    for (int i = 0; i <= 400; ++i) {
        zmm_pose p = zmm_inertialize_eval(cut, next, i/1000.0);
        double a = zmm_quat_log(p.rotation).y;
        CHECK(unit(p.rotation));
        CHECK(a >= 0 && a <= angle + 1e-14);
        CHECK(p.position.x >= 0 && p.position.x <= x);
        CHECK(fabs(a-half_pi*p.position.x) < 1e-12);
        angle = a;
        x = p.position.x;
    }
    CHECK(angle < 1e-4 && x < 1e-4);
    CHECK(zmm_inertialize_eval(cut, next, 0).position.x == 1);
    CHECK(fabs(zmm_inertialize_eval(cut, next, 0.2).position.x-0.5) < 1e-12);
    return 1;
}

static int test_moving_cut(void)
{
    zmm_pose old = {{1, 0, 0}, zmm_quat_exp((zmm_vector){0, 1, 0})};
    zmm_pose next = {.rotation.w = 1};
    zmm_velocity a = {{2, 0, 0}, {1, 0, 0}};
    zmm_velocity b = {{-1, 0, 0}, {0, 0, 1}};
    zmm_transition cut = zmm_inertialize_begin(old, a, next, b, 0.25);
    double h = 1e-6;
    next.position.x = -h;
    next.rotation = zmm_quat_exp((zmm_vector){0, 0, h});
    zmm_pose p = zmm_inertialize_eval(cut, next, h);
    CHECK(fabs((p.position.x-1)/h-2) < 1e-5);
    CHECK(distance3(speed(old.rotation, p.rotation, h), a.angular) < 1e-5);
    CHECK(zmm_inertialize_eval(cut, next, 1).position.x == -h);
    return 1;
}

static int test_warp(void)
{
    zmm_root end = {{0, 0, 2}, 0.2}, target = {{1, 0.4, 3}, 1.1};
    zmm_vector plant = {0.2, 0, 1};
    for (int i = 0; i <= 100; ++i) {
        double u = i/100.0;
        zmm_root clip = {{0, 0, 2*u}, 0.2*u};
        zmm_root w = zmm_warp_root(clip, end, target, 2, 3, 2+u);
        zmm_vector f = zmm_contact_local(w, plant);
        double c = cos(w.yaw), s = sin(w.yaw);
        zmm_vector world = {w.position.x+c*f.x+s*f.z, w.position.y+f.y,
            w.position.z-s*f.x+c*f.z};
        CHECK(distance3(world, plant) < 1e-10);
        if (i == 0) CHECK(distance3(w.position, clip.position) == 0);
        if (i == 50) CHECK(fabs(w.yaw-0.55) < 1e-12);
        if (i == 100) {
            CHECK(distance3(w.position, target.position) < 1e-5);
            CHECK(fabs(w.yaw-target.yaw) < 1e-5);
        }
    }
    end.yaw = 3;
    target.yaw = -3;
    CHECK(fabs(zmm_warp_root(end, end, target, 0, 1, 0.5).yaw-acos(-1)) < 1e-12);
    return 1;
}

static int test_retarget(void)
{
    const double ratio = 1.05/1.80;
    zmm_vector scaled;
    for (int i = 0; i <= 120; ++i) {
        double u = i/120.0, swing = sin(2*acos(-1)*u);
        zmm_vector root = {0, 1.80, 1.2*u};
        zmm_quat joints[] = {{.w = 2}, zmm_quat_exp((zmm_vector){swing, 0, 0}),
            zmm_quat_exp((zmm_vector){-swing, 0, 0})};
        CHECK(zmm_retarget(1.80, 1.05, root, joints, 3, &scaled, joints));
        CHECK(fabs(scaled.z-root.z*ratio) < 1e-12);
        CHECK(fabs(scaled.y-1.05) < 1e-12);
        for (int j = 0; j < 3; ++j) CHECK(unit(joints[j]));
        CHECK(fabs(zmm_quat_log(joints[1]).x-swing) < 1e-12);
        double lift = fmax(0, 0.1*swing);
        zmm_vector foot = zmm_retarget_foot((zmm_vector){0, 0.2+lift, u}, ratio, 0.2, 0.3);
        CHECK(fabs(foot.y-0.3-lift) < 1e-12);
        CHECK(fabs(foot.z-u*ratio) < 1e-12);
    }
    CHECK(!zmm_retarget(0, 1, scaled, NULL, 0, &scaled, NULL));
    return 1;
}

int main(void)
{
    uint64_t digest;
    if (!test_squad() || !test_cut() || !test_moving_cut()) return 1;
    if (!test_warp() || !test_retarget()) return 1;

    if (!test_fold() || !test_boundaries()) return 1;
    if (!test_search() || !test_spring() || !test_fabrik() || !test_lock() ||
        !test_qualification(&digest)) return 1;
    printf("%016" PRIx64 "\n", digest);
    if (digest != ZMM_EXPECTED_DIGEST) {
        fprintf(stderr, "digest mismatch: got %016" PRIx64
            ", expected %016" PRIx64 "\n", digest, ZMM_EXPECTED_DIGEST);
        return 1;
    }
    return 0;
}
