/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpbrik/zpbrik.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static void record(double x)
{
    assert(isfinite(x) && fabs(x) < 1e6);
    digest = (digest ^ (uint64_t)llround(x * 1e6)) * UINT64_C(1099511628211);
}
static double dist(zp_vec a, zp_vec b) { return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z); }
static zp_rig chain(int n)
{
    zp_rig r = {.count = n};
    for (int i = 0; i < n; i++)
        r.bone[i] =
            (zp_bone){.parent = i - 1, .mass = 1, .offset = {i ? 1 : 0, 0, 0}, .local = {1, 0, 0, 0}};
    assert(zp_update(&r));
    return r;
}
static void lengths(const zp_rig *r)
{
    for (int i = 1; i < r->count; i++) {
        int p = r->bone[i].parent;
        assert(fabs(dist(r->world[i].position, r->world[p].position) - 1) < 1e-9);
    }
}
static void analytical(void)
{
    zp_vec target = {1.2, 0.8, 0};
    double elbow = acos((1.2 * 1.2 + 0.8 * 0.8 - 2) / 2);
    for (int i = 0; i < 2; i++) {
        zp_rig r = chain(3);
        zp_goal goal = {.tip = 2, .target = target};
        if (i)
            assert(zp_fabrik(&r, 0, 2, target, 128));
        else
            assert(zp_solve(&r, &goal, 1, NULL, 128));
        assert(dist(target, r.world[2].position) < 1e-5);
        double angle = 2 * acos(fabs(r.bone[1].local.w));
        assert(fabs(angle - elbow) < 1e-5);
        lengths(&r);
        record(angle);
    }
}
static void multiple(void)
{
    zp_rig r = chain(6);
    r.bone[4].parent = 1;
    r.bone[4].offset = (zp_vec){0, 1, 0};
    zp_goal g[] = {{3, {2, 1, 0}, false}, {5, {1, 1, 1}, false}};
    assert(zp_solve(&r, g, 2, NULL, 200));
    for (int i = 0; i < 2; i++) {
        zp_vec v = r.world[g[i].tip].position;
        assert(dist(v, g[i].target) < 1e-4);
        record(v.z);
    }
    lengths(&r);
}
static void unreachable(void)
{
    zp_goal goal = {.tip = 2, .target = {0, 10, 0}};
    zp_rig r = chain(3);
    double last = dist(r.world[2].position, goal.target);
    for (int i = 0; i < 80; i++) {
        assert(zp_solve(&r, &goal, 1, NULL, 8));
        double error = dist(r.world[2].position, goal.target);
        assert(isfinite(error) && error <= last + 1e-10);
        lengths(&r);
        last = error;
    }
    assert(last < 8.0001);
    record(last);
    assert(zp_fabrik(&r, 0, 2, goal.target, 10));
    assert(dist(r.world[2].position, (zp_vec){0, 2, 0}) < 1e-9);
    lengths(&r);
}
static void limits(void)
{
    zp_rig r = chain(3);
    r.bone[0].kind = ZP_HINGE;
    r.bone[0].axis = (zp_vec){0, 0, 1};
    r.bone[0].low = -0.2;
    r.bone[0].high = 0.2;
    r.bone[1].kind = ZP_CONE;
    r.bone[1].axis = (zp_vec){1, 0, 0};
    r.bone[1].low = -0.1;
    r.bone[1].high = 0.1;
    r.bone[1].swing = 0.3;
    r.bone[1].local = (zp_quat){0.5, 0.5, 0.5, 0.5};
    zp_goal goal = {.tip = 2, .target = {0, 2, 1}};
    for (int i = 0; i < 40; i++) {
        if (i % 2)
            assert(zp_fabrik(&r, 0, 2, goal.target, 1));
        else
            assert(zp_solve(&r, &goal, 1, NULL, 1));
        zp_quat h = r.bone[0].local, c = r.bone[1].local;
        assert(hypot(h.x, h.y) < 1e-12 && fabs(2 * atan2(h.z, h.w)) <= 0.2 + 1e-6);
        assert(fabs(2 * atan2(c.x, c.w)) <= 0.1 + 1e-6);
        assert(2 * asin(hypot(c.y, c.z)) <= 0.3 + 1e-6);
        lengths(&r);
    }
    record(r.world[2].position.y);
}
static void balance(void)
{
    zp_rig r = chain(6);
    zp_support s = {4, {{-1, 0, -1}, {1, 0, -1}, {1, 0, 1}, {-1, 0, 1}}};
    r.bone[0].offset.z = 3;
    assert(zp_update(&r) && r.com.x > 1 && r.com.z > 1);
    assert(zp_solve(&r, NULL, 0, &s, 100));
    assert(fabs(r.com.x) <= 1 + 1e-9 && fabs(r.com.z) <= 1 + 1e-9);
    lengths(&r);
    record(r.com.x);
    record(r.com.z);
}
static void motion(void)
{
    zp_pose keys[4], out;
    for (int i = 0; i < 4; i++)
        keys[i] = (zp_pose){{i, i * i, 0}, {cos(i * 0.2), 0, 0, sin(i * 0.2)}};
    assert(zp_warp(&out, keys, 0.5));
    assert(fabs(out.position.y - 2.25) < 1e-12 && fabs(out.rotation.z - sin(0.3)) < 1e-12);
    record(out.position.y);
    assert(!zp_warp(keys, keys, 0.5) && !zp_warp(&out, keys, NAN));
    for (int i = -1; i <= 1; i++) {
        assert(zp_foot(&out, (zp_vec){2, 0, 1}, 0, 0.2, 0.5, 0.3 * i));
        double dy = out.rotation.w * out.rotation.z;
        if (i >= 0)
            assert(fabs(out.position.y - dy) < 1e-12);
        if (i <= 0)
            assert(fabs(out.position.y + dy - 0.2) < 1e-12);
        record(out.position.y);
    }
}
static void guards(void)
{
    zp_rig r = chain(64);
    zp_goal g = {.tip = 63, .target = {NAN, 0, 0}};
    assert(!zp_update(NULL) && !zp_solve(&r, NULL, 1, NULL, 8));
    assert(!zp_solve(&r, &g, 1, NULL, 8));
    assert(!zp_solve(&r, (const zp_goal *)&r, 1, NULL, 8));
    assert(!zp_fabrik(&r, 0, 63, (zp_vec){DBL_MAX, 0, 0}, 10));
    assert(!zp_foot(NULL, (zp_vec){0}, 0, 0, 1, 0));
    r.bone[63].parent = 63;
    assert(!zp_update(&r));
    r.count = 65;
    assert(!zp_update(&r));
}
static void singular(void)
{
    zp_rig r = chain(3);
    zp_goal goal = {.tip = 2, .target = {1, 0, 0}};
    assert(zp_solve(&r, &goal, 1, NULL, 80));
    assert(dist(goal.target, r.world[2].position) < 1e-6);
    lengths(&r);
    r = chain(1);
    goal = (zp_goal){0, {0, 0, -1}, true};
    assert(zp_solve(&r, &goal, 1, NULL, 80));
    zp_quat q = r.world[0].rotation;
    assert(fabs(2 * (q.x * q.x + q.y * q.y) - 2) < 1e-9);
    record(q.x * q.x + q.y * q.y);
}
static void serial(void)
{
    zp_rig r = chain(6);
    zp_goal g[] = {{2, {1, 1, 0}, false}, {5, {2, 2, 1}, false}};
    assert(zp_solve(&r, g, 2, NULL, 200));
    for (int i = 0; i < 2; i++)
        assert(dist(r.world[g[i].tip].position, g[i].target) < 1e-4);
    lengths(&r);
    record(r.world[4].position.x);
}
static void planted(void)
{
    zp_rig r = chain(3);
    zp_support s = {4, {{-0.5, 0, -0.5}, {-0.5, 0, 0.5}, {0.5, 0, 0.5}, {0.5, 0, -0.5}}};
    zp_goal g = {2, {0, -1, 0}, false};
    assert(zp_solve(&r, &g, 1, &s, 128));
    assert(dist(g.target, r.world[2].position) < 1e-5);
    assert(fabs(r.com.x) <= 0.5 + 1e-9 && fabs(r.com.z) <= 0.5 + 1e-9);
    lengths(&r);
    record(r.com.x);
    s.point[1] = s.point[0];
    assert(!zp_solve(&r, &g, 1, &s, 4));
}
static void squad(void)
{
    zp_pose keys[4] = {0}, p;
    for (int i = 0; i < 4; i++) {
        double a = i * i * 0.05, sign = i == 2 ? -1 : 1;
        keys[i].rotation = (zp_quat){sign * cos(a), 0, sign * sin(a), 0};
    }
    assert(zp_warp(&p, keys, 0.5));
    assert(fabs(p.rotation.y - sin(2.25 * 0.05)) < 1e-10);
    record(p.rotation.y);
}
int main(void)
{
    analytical();
    singular();
    serial();
    multiple();
    unreachable();
    limits();
    balance();
    planted();
    squad();
    motion();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
