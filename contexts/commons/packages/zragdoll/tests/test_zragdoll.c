/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#include "zragdoll/zragdoll.h"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    exit(1); } } while (0)

typedef struct zrg_vec3 V;

static V sub(V a, V b) { return (V){a.x - b.x, a.y - b.y, a.z - b.z}; }
static double dot(V a, V b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static double norm(V a) { return sqrt(dot(a, a)); }
static V cross(V a, V b)
{
    return (V){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
               a.x * b.y - a.y * b.x};
}

static double worst_bone(const struct zrg_ragdoll *r)
{
    double worst = 0;
    for (int i = 0; i < ZRG_BONE_COUNT; ++i) {
        V d = sub(r->pos[zrg_bones[i].child], r->pos[zrg_bones[i].parent]);
        worst = fmax(worst, fabs(norm(d) - r->bone_len[i]));
    }
    return worst;
}

/* Signed flexion, computed here independently of the solver: positive about
 * flex_sign times the hinge axis is the anatomical bend. */
static double flexion(const struct zrg_ragdoll *r, int i)
{
    const struct zrg_hinge *h = &zrg_hinges[i];
    V upper = sub(r->pos[h->mid], r->pos[h->root]);
    V lower = sub(r->pos[h->end], r->pos[h->mid]);
    V c = cross(upper, lower);
    V axis = r->hinge_axis[i];
    double side = dot(c, axis) * h->flex_sign;
    return atan2(copysign(norm(c), side), dot(upper, lower));
}

static void check_hinges(const struct zrg_ragdoll *r, double *low, double *high)
{
    for (int i = 0; i < ZRG_HINGE_COUNT; ++i) {
        double f = flexion(r, i);
        *low = fmin(*low, f);
        *high = fmax(*high, f - zrg_hinges[i].max_flex);
    }
}

static void test_blast(void)
{
    const V centres[] = {{-0.6, 0.8, -0.3}, {0.0, 0.2, 0.5}, {0.5, 1.6, -0.4},
                         {0.0, -0.3, 0.0}};
    double worst = 0, low = 0, high = 0;
    for (int k = 0; k < 4; ++k) {
        struct zrg_ragdoll r;
        CHECK(zrg_init(&r, 0, 0, 0));
        CHECK(zrg_blast(&r, centres[k], 2.0, 60) > 0);
        for (int i = 0; i < 240; ++i) {
            CHECK(zrg_step(&r, 1.0 / 60));
            worst = fmax(worst, worst_bone(&r));
            check_hinges(&r, &low, &high);
            for (int n = 0; n < ZRG_NODE_COUNT; ++n)
                CHECK(r.pos[n].y >= r.radius[n] - 0.002);
        }
    }
    printf("blast: bone %.6f m, flex low %.4f rad, over %.4f rad\n", worst,
           low, high);
    CHECK(worst < 0.002);
    CHECK(low > -0.03);
    CHECK(high < 0.03);
}

/* Signed bend measured against the body's own left-pointing line. */
static double bend_about_body(const struct zrg_ragdoll *r, int hinge)
{
    const struct zrg_hinge *h = &zrg_hinges[hinge];
    int l = hinge < 2 ? ZRG_L_UPPER_ARM : ZRG_L_THIGH;
    int rt = hinge < 2 ? ZRG_R_UPPER_ARM : ZRG_R_THIGH;
    V upper = sub(r->pos[h->mid], r->pos[h->root]);
    V lower = sub(r->pos[h->end], r->pos[h->mid]);
    V left = sub(r->pos[l], r->pos[rt]);
    return dot(cross(upper, lower), left) * h->flex_sign
        / (norm(upper) * norm(lower) * norm(left));
}

/* Place every hinge 0.8 rad past straight, keeping bone lengths exact. */
static void test_hyperextension(void)
{
    struct zrg_ragdoll r;
    CHECK(zrg_init(&r, 0, 5, 0));
    r.floor_y = 0;
    for (int i = 0; i < ZRG_HINGE_COUNT; ++i) {
        const struct zrg_hinge *h = &zrg_hinges[i];
        V mid = r.pos[h->mid];
        double len = norm(sub(r.pos[h->end], mid));
        r.pos[h->end] = (V){mid.x, mid.y - len * cos(0.8),
                            mid.z + len * sin(0.8) * h->flex_sign};
        CHECK(bend_about_body(&r, i) < -0.6);
    }
    CHECK(zrg_step(&r, 1.0 / 60));
    for (int i = 0; i < ZRG_HINGE_COUNT; ++i)
        CHECK(bend_about_body(&r, i) > -0.03);
}

static void test_balance(void)
{
    struct zrg_ragdoll up, limp;
    CHECK(zrg_init(&up, 0, 0, 0) && zrg_init(&limp, 0, 0, 0));
    up.active_strength = 1;
    CHECK(zrg_blast(&up, (V){0, 1.3, -0.5}, 1.0, 4) > 0);
    for (int i = 0; i < 360; ++i) {
        CHECK(zrg_step(&up, 1.0 / 60));
        CHECK(zrg_step(&limp, 1.0 / 60));
    }
    printf("balance: driven head %.3f m, limp head %.3f m\n",
           up.pos[ZRG_HEAD].y, limp.pos[ZRG_HEAD].y);
    CHECK(up.pos[ZRG_HEAD].y > 1.45);
    CHECK(limp.pos[ZRG_HEAD].y < 0.6);
}

static void test_box(void)
{
    static const struct zrg_aabb box = {{-1, 0, -1}, {1, 0.5, 1}};
    struct zrg_ragdoll r;
    CHECK(zrg_init(&r, 0, 0.7, 0));
    r.floor_y = 0;
    r.boxes = &box;
    r.box_count = 1;
    for (int i = 0; i < 90; ++i)
        CHECK(zrg_step(&r, 1.0 / 60));
    CHECK(r.pos[ZRG_L_FOOT].y >= 0.57);
}

static void test_two_bone(void)
{
    const V targets[] = {{0.1, 0.25, 0.28}, {0.3, 0.3, 0.1}, {0, 0.1, 0}};
    for (int i = 0; i < 3; ++i) {
        V root = {0.1, 0.92, 0}, pole = {0.1, 0.5, 1}, mid, end;
        CHECK(zrg_ik_two_bone(root, targets[i], pole, 0.42, 0.45, &mid, &end));
        CHECK(fabs(norm(sub(mid, root)) - 0.42) < 1e-4);
        CHECK(fabs(norm(sub(end, mid)) - 0.45) < 1e-4);
        CHECK(norm(sub(end, targets[i])) < 1e-4);
        CHECK(mid.z > root.z); /* bends toward the pole */
    }
    V mid, end;
    CHECK(zrg_ik_two_bone((V){0}, (V){5, 0, 0}, (V){0, 1, 0}, 1, 1, &mid, &end));
    CHECK(fabs(end.x - 2) < 1e-4);
    CHECK(!zrg_ik_two_bone((V){0}, (V){1, 0, 0}, (V){0}, 0, 1, &mid, &end));
}

static void run_chain(uint32_t bones, double max_bend, V target)
{
    V p[ZRG_MAX_CHAIN + 1];
    double len[ZRG_MAX_CHAIN], error = 1;
    for (uint32_t i = 0; i <= bones; ++i)
        p[i] = (V){0, 0.25 * i, 0};
    for (uint32_t i = 0; i < bones; ++i)
        len[i] = 0.25;
    const struct zrg_chain c = {p, len, bones, max_bend};
    CHECK(zrg_ik_fabrik(&c, target, 200, 1e-5, &error));
    CHECK(error < 1e-3);
    CHECK(norm(sub(p[bones], target)) < 1e-3);
    CHECK(norm(p[0]) == 0);
    for (uint32_t i = 0; i < bones; ++i) {
        V a = sub(p[i + 1], p[i]);
        CHECK(fabs(norm(a) - 0.25) < 1e-6);
        if (i > 0) {
            V b = sub(p[i], p[i - 1]);
            CHECK(dot(a, b) / (norm(a) * norm(b)) >= cos(max_bend) - 1e-9);
        }
    }
}

static void test_fabrik(void)
{
    run_chain(6, 0.9, (V){0.7, 0.8, 0.3});
    run_chain(6, 3.1, (V){0, 0.6, 0}); /* collinear target */
    run_chain(16, 0.5, (V){1.5, 2.0, -0.5});
    V p[2] = {{0}, {0, 1, 0}};
    double len = 1, error = 0;
    struct zrg_chain c = {p, &len, ZRG_MAX_CHAIN + 1, 1};
    CHECK(!zrg_ik_fabrik(&c, (V){1, 0, 0}, 4, 0, &error));
}

static void test_tiny_step(void)
{
    struct zrg_ragdoll r;
    CHECK(zrg_init(&r, 0, 0, 0));
    uint64_t before = zrg_digest(&r);
    CHECK(!zrg_step(&r, 0x1p-1074) && !zrg_step(&r, 9e-7));
    CHECK(zrg_digest(&r) == before);
    CHECK(zrg_step(&r, 1e-6));
}

static void test_extreme_two_bone(void)
{
    V mid = {7, 7, 7}, end = {7, 7, 7};
    const V pole = {0, 1, 0}, near = {1, 0, 0}, far = {1e155, 0, 0};
    CHECK(!zrg_ik_two_bone((V){0}, near, pole, 1e155, 1e155, &mid, &end));
    CHECK(!zrg_ik_two_bone((V){0}, far, pole, 1, 1, &mid, &end));
    CHECK(!zrg_ik_two_bone(far, near, pole, 1, 1, &mid, &end));
    CHECK(!zrg_ik_two_bone((V){0}, near, far, 1, 1, &mid, &end));
    CHECK(mid.x == 7 && end.x == 7);
    CHECK(zrg_ik_two_bone((V){0}, near, pole, 1e6, 1e6, &mid, &end));
    CHECK(isfinite(mid.x) && isfinite(mid.y) && isfinite(mid.z));
}

static void test_solved_straight_chain(void)
{
    const double len[2] = {1, 1};
    for (uint32_t n = 0; n <= 200; n += 200) {
        V p[3] = {{0, 0, 0}, {1, 0, 0}, {2, 0, 0}};
        const struct zrg_chain c = {p, len, 2, 3.1415926535897932};
        double error = 1;
        CHECK(zrg_ik_fabrik(&c, (V){2, 0, 0}, n, 1e-6, &error));
        CHECK(error == 0);
        CHECK(p[1].x == 1 && p[1].y == 0 && p[1].z == 0);
        CHECK(p[2].x == 2 && p[2].y == 0 && p[2].z == 0);
    }
}

static void test_extreme_target(void)
{
    const V targets[] = {{1e200, 0, 0}, {-1e200, 1e200, 1e200}};
    const double len[2] = {1, 1};
    V p[3] = {{0, 0, 0}, {0, 1, 0}, {0, 2, 0}};
    const struct zrg_chain c = {p, len, 2, 3.1415926535897932};
    double error = 0;
    for (int i = 0; i < 2; ++i) {
        CHECK(zrg_ik_fabrik(&c, targets[i], 10, 1e-6, &error));
        CHECK(isfinite(error) && error > 1e199);
        CHECK(fabs(hypot(p[1].x, hypot(p[1].y, p[1].z)) - 1) < 1e-9);
        CHECK(fabs(hypot(p[2].x, hypot(p[2].y, p[2].z)) - 2) < 1e-9);
    }
    const V before = p[2];
    CHECK(!zrg_ik_fabrik(&c, (V){0x1.fp1023, 0x1.fp1023, 0}, 10, 0, &error));
    CHECK(p[2].x == before.x && p[2].y == before.y && p[2].z == before.z);
}

static uint64_t scenario(void)
{
    struct zrg_ragdoll r;
    CHECK(zrg_init(&r, 1, 0, -1));
    r.active_strength = 0.3;
    CHECK(zrg_blast(&r, (V){0.5, 0.5, -1}, 2.0, 40) > 0);
    for (int i = 0; i < 120; ++i)
        CHECK(zrg_step(&r, 1.0 / 60));
    return zrg_digest(&r);
}

static void test_determinism_and_rejects(void)
{
    uint64_t first = scenario();
    CHECK(first == scenario());
    struct zrg_ragdoll r;
    CHECK(zrg_init(&r, 0, 0, 0));
    uint64_t before = zrg_digest(&r);
    CHECK(!zrg_step(&r, 0) && !zrg_step(&r, 1) && !zrg_step(nullptr, 0.01));
    r.active_strength = 2;
    CHECK(!zrg_step(&r, 0.01));
    CHECK(zrg_digest(&r) == before);
    CHECK(zrg_blast(&r, (V){0}, -1, 1) == 0);
    printf("digest %016llx\n", (unsigned long long)first);
}

int main(void)
{
    test_blast();
    test_hyperextension();
    test_balance();
    test_box();
    test_two_bone();
    test_fabrik();
    test_determinism_and_rejects();
    test_tiny_step();
    test_extreme_two_bone();
    test_solved_straight_chain();
    test_extreme_target();
    puts("zragdoll: all tests passed");
    return 0;
}
