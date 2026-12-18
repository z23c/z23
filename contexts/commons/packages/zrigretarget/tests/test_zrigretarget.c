/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <zrigretarget/zrigretarget.h>

static double distance(zrr_vec a, zrr_vec b) {
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

static const zrr_quat identity = {0, 0, 0, 1};
static const zrr_vec zero = {0, 0, 0};

static void retarget(void) {
    double s = sqrt(0.5);
    zrr_quat twist = {0, 0, s, s};
    zrr_joint j[] = {{identity, identity, identity, 0, {0, 0, 0}, 0},
                     {twist, twist, twist, 0, {0, 1, 0}, 0.9},
                     {identity, identity, identity, 1, {1, 0, 0}, 0.9}};
    zrr_pose p[3];
    zrr_vec root = {0.6, 0, 0};
    assert(zrr_retarget(j, 3, root, 0.9, 0.9, p));
    for (int i = 0; i < 3; i++)
        assert(distance(p[i].position, (zrr_vec){0.6, i * 0.9, 0}) < 1e-5);
    j[1].dst_bone_length = j[2].dst_bone_length = 0.6;
    assert(zrr_retarget(j, 3, root, 0.9, 0.6, p));
    for (int i = 0; i < 3; i++)
        assert(distance(p[i].position, (zrr_vec){0.4, i * 0.6, 0}) < 1e-5);
    /* Source delta is 90 degrees around x after undoing the z bind. */
    j[1].src_pose_world = (zrr_quat){0.5, 0.5, 0.5, 0.5};
    j[1].dst_bind_world = (zrr_quat){0, s, 0, s};
    j[2].dst_local_axis = (zrr_vec){0, 1, 0};
    assert(zrr_retarget(j, 3, zero, 1, 1, p));
    assert(distance(p[2].position, (zrr_vec){0.6, 0.6, 0}) < 1e-12);
    assert(zrr_retarget(j, 1, (zrr_vec){1e308, 0, 0}, 1e308, 1e-308, p));
    assert(p[0].position.x == 1e-308);
}

static void lengths(zrr_chain c, zrr_solution r) {
    assert(fabs(distance(c.hip, r.knee) - c.upper) < 1e-12);
    assert(fabs(distance(r.knee, r.ankle) - c.lower) < 1e-12);
    assert(r.bend_rad >= c.min_bend_rad);
    assert(r.bend_rad <= c.max_bend_rad);
}

static void poses(void) {
    zrr_chain c = {{1, 2, 3}, zero, {0, 0, 1}, 0.53, 0.41, 0, acos(-1)};
    zrr_solution r;
    for (int i = 0; i < 200; i++) {
        double angle = i * 0.17, d = 0.13 + i * 0.004;
        c.target = (zrr_vec){1 + d * cos(angle), 2 + d * sin(angle), 3};
        assert(zrr_ik(&c, &r));
        assert(distance(r.ankle, c.target) < 1e-5);
        assert(r.knee.z > c.hip.z);
        lengths(c, r);
    }
    c.target = (zrr_vec){3, 2, 3};
    assert(zrr_ik(&c, &r));
    assert(fabs(distance(c.hip, r.ankle) - 0.94) < 1e-12);
    lengths(c, r);
    c.min_bend_rad = 0.3;
    assert(zrr_ik(&c, &r));
    assert(r.bend_rad == 0.3);
    lengths(c, r);
    c.max_bend_rad = 2.1;
    c.target = c.hip;
    assert(zrr_ik(&c, &r));
    assert(r.bend_rad == 2.1);
    lengths(c, r);
}

static void singular(void) {
    zrr_chain c = {zero, zero, {0, 1, 0}, 1, 1, 0, acos(-1)};
    zrr_solution r;
    assert(zrr_ik(&c, &r));
    lengths(c, r);
    c.target.x = 1e-8;
    assert(zrr_ik(&c, &r));
    assert(distance(r.ankle, c.target) < 1e-15);
    assert(fabs(r.knee.x - 5e-9) < 1e-14);
    lengths(c, r);
    c.target = (zrr_vec){DBL_TRUE_MIN, DBL_TRUE_MIN, 0};
    c.max_bend_rad = 0;
    assert(zrr_ik(&c, &r));
    lengths(c, r);
    c.target = (zrr_vec){1, 0, 0};
    c.lower = DBL_MAX;
    assert(zrr_ik(&c, &r));
    assert(r.ankle.x == DBL_MAX);
}

static double trajectory(double t) {
    zrr_vec v;
    assert(zrr_warp((zrr_vec){t, 0, 0}, (zrr_vec){2, 0, 0}, (zrr_vec){5, 1, 2}, t, 1, 2, &v));
    return v.x;
}

static void walk(void) {
    zrr_vec contact = {0.3, 0, 0}, v;
    zrr_chain c = {zero, zero, {0, 0, 1}, 0.5, 0.5, 0, 3};
    zrr_solution r;
    for (int i = 0; i < 60; i++) {
        double phase = i / 59.0;
        c.hip = (zrr_vec){0.6 * phase, 0.8, 0};
        assert(zrr_foot_lock((zrr_vec){phase, 0.1, 0}, contact, 1, &c.target));
        assert(zrr_ik(&c, &r));
        lengths(c, r);
        assert(distance(r.ankle, contact) < 1e-4);
    }
    assert(zrr_foot_lock(zero, contact, 0.25, &v));
    assert(fabs(v.x - 0.3 * 0.15625) < 1e-12);
    assert(zrr_warp(contact, contact, (zrr_vec){5, 1, 2}, 2, 1, 2, &v));
    assert(distance(v, (zrr_vec){5, 1, 2}) < 1e-5);
    double h = 1e-6;
    for (int t = 1; t <= 2; t++) {
        assert(fabs((trajectory(t + h) - trajectory(t)) / h - 1) < 1e-5);
        assert(fabs((trajectory(t) - trajectory(t - h)) / h - 1) < 1e-5);
    }
}

static void invalid(void) {
    zrr_joint j[2] = {{identity, identity, identity, 0, zero, 0},
                      {identity, identity, identity, 0, {0, 1, 0}, 0}};
    zrr_pose p[2] = {{{1, 2, 3}, identity}, {{4, 5, 6}, identity}};
    assert(!zrr_retarget(j, 1, (zrr_vec){INFINITY, 0, 0}, 1, 1, p));
    assert(!zrr_retarget(j, 2, zero, 1, 1, p));
    assert(p[0].position.x == 1);
    assert(!zrr_retarget(j, 1, zero, 1, 1, (zrr_pose *)(void *)j));
    j[0].src_pose_world.w = 2;
    assert(!zrr_retarget(j, 1, zero, 1, 1, p));
    zrr_chain c = {zero, zero, {0, 1, 0}, 1, 1, 0, 3};
    zrr_solution r;
    assert(!zrr_ik(&c, (zrr_solution *)(void *)&c));
    c.upper = 0;
    assert(!zrr_ik(&c, &r));
    c.upper = INFINITY;
    assert(!zrr_ik(&c, &r));
    zrr_vec v = {1, 2, 3};
    assert(!zrr_warp(zero, zero, zero, NAN, 0, 1, &v));
    assert(!zrr_warp(zero, zero, zero, 1, 1, 1, &v));
    assert(!zrr_foot_lock(zero, zero, 1.1, &v));
    assert(v.x == 1);
    assert(zrr_digest(p, 1) == UINT64_C(3278298848814122765));
    p[0].position.z = NAN;
    assert(zrr_digest(p, 1) == 0);
}

int main(void) {
    retarget();
    poses();
    singular();
    walk();
    invalid();
    puts("PASS retarget, 200 IK poses, clamp and fold, 60 stance frames, warp, validation, digest");
    return 0;
}
