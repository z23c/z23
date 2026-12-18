/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zgrasp/zgrasp.h"

static const zg_request bottle = {
    .object_pose = {.quat_xyzw = {.w = 1}},
    .shape = {.kind = ZG_CYLINDER, .cylinder = {0.035, 0.11}},
    .hand_side = ZG_RIGHT, .approach_dir = {-1, 0, 0}, .mass_kg = 0.5,
    .hand_span_m = 0.20, .palm_thickness_m = 0.02,
    .max_single_hand_kg = 8, .max_two_hand_kg = 24, .max_carry_span_m = 0.75
};

static double dot(zg_vec3 a, zg_vec3 b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zg_vec3 blend(zg_vec3 a, zg_vec3 b, double t)
{
    return (zg_vec3){a.x + (b.x-a.x)*t, a.y + (b.y-a.y)*t, a.z + (b.z-a.z)*t};
}

static double distance(const zg_request *r, zg_vec3 p)
{
    double d;
    assert(zg_signed_distance(&r->object_pose, &r->shape, p, &d) == ZG_OK);
    return d;
}

static void clear_segment(const zg_request *r, zg_vec3 a, zg_vec3 b, double radius)
{
    for (unsigned i = 0; i <= 64; ++i)
        assert(distance(r, blend(a, b, i / 64.0)) >= radius - 1e-12);
}

static void check_digit(const zg_request *r, const zg_hand *h, const zg_digit *digit)
{
    assert(fabs(distance(r, digit->contact)) < 1e-12);
    assert(fabs(distance(r, digit->centers[1]) - h->pad_radius_m) < 1e-12);
    clear_segment(r, h->palm_center, digit->centers[0], h->pad_radius_m);
    clear_segment(r, digit->centers[0], digit->centers[1], h->pad_radius_m);
}

static void check_hand(const zg_request *r, const zg_hand *h)
{
    assert(distance(r, h->palm_center) >= r->palm_thickness_m - 1e-12);
    assert(fabs(distance(r, h->palm_contact)) < 1e-12);
    assert(h->finger_curl >= 0 && h->finger_curl <= 1 && h->pad_radius_m > 0);
    assert(fabs(dot(h->palm_normal, h->palm_normal) - 1) < 1e-12);
    zg_quat q = h->wrist.quat_xyzw;
    assert(fabs(q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w - 1) < 1e-12);
    zg_vec3 n = {2*(q.x*q.z + q.y*q.w), 2*(q.y*q.z - q.x*q.w), 1 - 2*(q.x*q.x + q.y*q.y)};
    assert(dot(n, h->palm_normal) > 1 - 1e-12);
    clear_segment(r, h->palm_center, h->wrist.pos, r->palm_thickness_m);
    check_digit(r, h, &h->fingers);
    check_digit(r, h, &h->thumb);
}

static void digest_word(struct zcontract_digest *d, uint64_t v)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i) bytes[i] = (uint8_t)(v >> (i*8));
    assert(zcontract_digest_update(d, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void digest_real(struct zcontract_digest *d, double v)
{
    digest_word(d, (uint64_t)llround(v * 1e6));
}

static void digest_vec(struct zcontract_digest *d, zg_vec3 v)
{
    digest_real(d, v.x);
    digest_real(d, v.y);
    digest_real(d, v.z);
}

static void digest_grasp(struct zcontract_digest *d, const zg_grasp *g)
{
    digest_word(d, g->kind);
    digest_word(d, g->hand_count);
    for (unsigned i = 0; i < g->hand_count; ++i) {
        const zg_hand *h = &g->hands[i];
        digest_word(d, h->side);
        digest_vec(d, h->wrist.pos);
        zg_quat q = h->wrist.quat_xyzw;
        digest_vec(d, (zg_vec3){q.x, q.y, q.z});
        digest_real(d, q.w);
        digest_vec(d, h->palm_contact);
        digest_vec(d, h->palm_center);
        digest_vec(d, h->palm_normal);
        digest_real(d, h->finger_curl);
        digest_real(d, h->pad_radius_m);
        const zg_digit *digits[] = {&h->fingers, &h->thumb};
        for (unsigned j = 0; j < 2; ++j) {
            digest_vec(d, digits[j]->contact);
            digest_vec(d, digits[j]->centers[0]);
            digest_vec(d, digits[j]->centers[1]);
        }
    }
}

static void cylinder_and_crate(struct zcontract_digest *d)
{
    zg_grasp g;
    assert(zg_solve_grasp(&bottle, &g) == ZG_OK);
    assert(g.kind == ZG_POWER_CYLINDER && g.hand_count == 1);
    assert(distance(&bottle, g.hands[0].palm_center) >= bottle.palm_thickness_m);
    check_hand(&bottle, &g.hands[0]);
    digest_grasp(d, &g);

    zg_request r = bottle;
    r.shape = (zg_shape){.kind = ZG_BOX, .box_half_extents_m = {0.225, 0.175, 0.20}};
    r.object_pose.pos = (zg_vec3){2, 0.7, -1};
    r.object_pose.quat_xyzw = (zg_quat){0, 0.5, 0, sqrt(0.75)};
    r.mass_kg = 18;
    assert(zg_solve_grasp(&r, &g) == ZG_OK);
    assert(g.kind == ZG_TWO_HAND_CARRY && g.hand_count == 2);
    assert(g.hands[0].side == ZG_LEFT && g.hands[1].side == ZG_RIGHT);
    assert(dot(g.hands[0].palm_normal, g.hands[1].palm_normal) < -0.95);
    zg_vec3 mid = blend(g.hands[0].wrist.pos, g.hands[1].wrist.pos, 0.5);
    assert(fabs(mid.x-2) + fabs(mid.y-0.7) + fabs(mid.z+1) < 1e-12);
    check_hand(&r, &g.hands[0]);
    check_hand(&r, &g.hands[1]);
    digest_grasp(d, &g);
    r.max_carry_span_m = 0.40;
    assert(zg_solve_grasp(&r, &g) == ZG_UNREACHABLE);
    r.max_carry_span_m = bottle.max_carry_span_m;
    r.mass_kg = 0.5;
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.hand_count == 2);
    r.shape = bottle.shape;
    r.mass_kg = 18;
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.hand_count == 2);
}

static void other_shapes(struct zcontract_digest *d)
{
    zg_request r = bottle;
    zg_grasp g;
    r.hand_side = ZG_LEFT;
    r.approach_dir = (zg_vec3){1, -2, 3};
    r.shape = (zg_shape){.kind = ZG_SPHERE, .sphere_radius_m = 0.047};
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.kind == ZG_SPHERICAL_PALM);
    check_hand(&r, &g.hands[0]);
    digest_grasp(d, &g);

    r.shape = (zg_shape){.kind = ZG_TORUS_HANDLE, .torus = {0.06, 0.008}};
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.kind == ZG_PRECISION_PINCH);
    check_hand(&r, &g.hands[0]);
    assert(distance(&r, (zg_vec3){0, 0, 0}) > 0); /* Open center of the ring. */
    digest_grasp(d, &g);

    r.shape = (zg_shape){.kind = ZG_BOX, .box_half_extents_m = {0.034, 0.006, 0.024}};
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.kind == ZG_LATERAL_KEY);
    check_hand(&r, &g.hands[0]);
    digest_grasp(d, &g);
}

static void obstacle_approach(struct zcontract_digest *d)
{
    zg_request r = bottle;
    zg_grasp g;
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.hands[0].palm_normal.x == 1);
    unsigned char before[sizeof g];
    memcpy(before, &g, sizeof g);

    /* The wall is ahead of the final grip and spans the approach corridor. */
    zg_aabb wall = {{0.10, -0.23, -0.22}, {0.12, 0.23, 0.22}};
    r.approach_dir.x = -2;
    r.obstacles = &wall;
    r.obstacle_count = 1;
    assert(zg_solve_grasp(&r, &g) == ZG_OBSTRUCTED);
    assert(memcmp(before, &g, sizeof g) == 0);

    /* Clip the primary wrist's approach off to the side of the corridor. */
    wall = (zg_aabb){{0.15, -0.01, -0.070}, {0.16, 0.01, -0.066}};
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.hand_count == 1);
    const zg_hand *h = &g.hands[0];
    assert(dot(h->palm_normal, r.approach_dir) < 0 && h->palm_normal.x < 0.99);
    /* The sweep preserves z, so this separating plane clears every capsule. */
    assert(h->palm_center.z - r.palm_thickness_m > wall.max.z);
    assert(h->wrist.pos.z - r.palm_thickness_m > wall.max.z);
    const zg_digit *digits[] = {&h->fingers, &h->thumb};
    for (unsigned i = 0; i < 2; ++i) {
        assert(digits[i]->centers[0].z - h->pad_radius_m > wall.max.z);
        assert(digits[i]->centers[1].z - h->pad_radius_m > wall.max.z);
    }
    check_hand(&r, h);
    digest_grasp(d, &g);

    /* With a length-two input vector this obstacle is still beyond the sweep. */
    wall.min.x = 0.21;
    wall.max.x = 0.22;
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.hands[0].palm_normal.x == 1);
}

static void carry_approach(void)
{
    zg_request r = bottle;
    r.shape = (zg_shape){.kind = ZG_BOX, .box_half_extents_m = {0.034, 0.025, 0.06}};
    r.mass_kg = 18;
    zg_grasp g;
    assert(zg_solve_grasp(&r, &g) == ZG_OK && g.hand_count == 2);
    assert(g.hands[0].palm_normal.x == -1 && g.hands[1].palm_normal.x == 1);
    unsigned char before[sizeof g];
    memcpy(before, &g, sizeof g);
    /* Only the opposing hand's wrist reaches this obstacle during approach. */
    const zg_aabb obstacle = {{0.005, 0.058, -0.01}, {0.015, 0.062, 0.01}};
    r.obstacles = &obstacle;
    r.obstacle_count = 1;
    assert(zg_solve_grasp(&r, &g) == ZG_OBSTRUCTED);
    assert(memcmp(before, &g, sizeof g) == 0);
}

static void check_slip(struct zcontract_digest *d)
{
    zg_hold_request lift = {0.5, 0.7, 1, {28}, {0, 2*9.80665, 0}};
    zg_hold hld;
    assert(zg_check_hold(&lift, &hld) == ZG_OK && hld.stable && !hld.slipping);
    assert(fabs(hld.required_tangential_n - 0.5*3*9.80665) < 1e-12);
    digest_real(d, hld.safety_margin);
    lift.mu = 0.05;
    assert(zg_check_hold(&lift, &hld) == ZG_OK && !hld.stable && hld.slipping);
    digest_real(d, hld.safety_margin);
    lift.hand_count = 2;
    lift.grip_normal_force_n[1] = 300;
    assert(zg_check_hold(&lift, &hld) == ZG_OK && hld.stable);
    digest_real(d, hld.safety_margin);
}

static void invalid_grasp(void)
{
    const zg_aabb inverted = {{1,0,0}, {0,1,1}};
    zg_request bad[16];
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i) bad[i] = bottle;
    bad[0].object_pose.pos.x = NAN;
    bad[1].object_pose.quat_xyzw.w = 2;
    bad[2].object_pose.quat_xyzw.x = INFINITY;
    bad[3].shape.cylinder.radius_m = -0.01;
    bad[4].shape.cylinder.half_height_m = INFINITY;
    bad[5].mass_kg = -1;
    bad[6].mass_kg = NAN;
    bad[7].hand_span_m = 0;
    bad[8].hand_side = (zg_hand_side)4;
    bad[9].shape.kind = (zg_shape_kind)7;
    bad[10].approach_dir = (zg_vec3){0, 0, 0};
    bad[11].obstacle_count = 1;
    bad[12].obstacle_count = 1;
    bad[12].obstacles = &inverted;
    bad[13].shape = (zg_shape){.kind = ZG_TORUS_HANDLE, .torus = {0.01, 0.02}};
    bad[14].shape = (zg_shape){.kind = ZG_BOX, .box_half_extents_m = {DBL_TRUE_MIN, 0.03, 0.04}};
    bad[15].shape = (zg_shape){.kind = ZG_BOX,
        .box_half_extents_m = {5*DBL_TRUE_MIN, 20*DBL_TRUE_MIN, 20*DBL_TRUE_MIN}};
    bad[15].hand_span_m = 200*DBL_TRUE_MIN;
    bad[15].palm_thickness_m = 128*DBL_TRUE_MIN;
    zg_grasp g;
    unsigned char before[sizeof g];
    memset(&g, 0xa5, sizeof g);
    memcpy(before, &g, sizeof g);
    assert(zg_solve_grasp(&bottle, NULL) == ZG_INVALID);
    assert(zg_solve_grasp(NULL, &g) == ZG_INVALID);
    assert(memcmp(before, &g, sizeof g) == 0);
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i) {
        assert(zg_solve_grasp(&bad[i], &g) == ZG_INVALID);
        assert(memcmp(before, &g, sizeof g) == 0);
    }
}

static void invalid_hold_and_distance(void)
{
    const zg_hold_request bad[] = {
        {.mass_kg = NAN, .mu = 1, .hand_count = 1, .grip_normal_force_n = {1}},
        {.mass_kg = 1, .mu = NAN, .hand_count = 1, .grip_normal_force_n = {1}},
        {.mass_kg = 1, .mu = 1, .hand_count = 1, .grip_normal_force_n = {INFINITY}},
        {.mass_kg = 1, .mu = 1, .hand_count = 1, .grip_normal_force_n = {-1}},
        {.mass_kg = 1, .mu = 1, .hand_count = 2, .grip_normal_force_n = {1, NAN}},
        {.mass_kg = 1, .mu = 1, .hand_count = 1, .a_world = {0, INFINITY, 0}},
        {.mass_kg = 1, .mu = 1, .hand_count = 3}
    };
    zg_hold h;
    unsigned char before[sizeof h];
    memset(&h, 0xa5, sizeof h);
    memcpy(before, &h, sizeof h);
    assert(zg_check_hold(&bad[0], NULL) == ZG_INVALID);
    assert(zg_check_hold(NULL, &h) == ZG_INVALID);
    assert(memcmp(before, &h, sizeof h) == 0);
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i) {
        assert(zg_check_hold(&bad[i], &h) == ZG_INVALID);
        assert(memcmp(before, &h, sizeof h) == 0);
    }
    double unchanged = 123;
    zg_vec3 p = {0, 0, 0};
    assert(zg_signed_distance(NULL, &bottle.shape, p, &unchanged) == ZG_INVALID);
    assert(zg_signed_distance(&bottle.object_pose, NULL, p, &unchanged) == ZG_INVALID);
    assert(zg_signed_distance(&bottle.object_pose, &bottle.shape, p, NULL) == ZG_INVALID);
    assert(unchanged == 123);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    cylinder_and_crate(&digest);
    other_shapes(&digest);
    obstacle_approach(&digest);
    carry_approach();
    check_slip(&digest);
    invalid_grasp();
    invalid_hold_and_distance();
    uint64_t got = zcontract_digest_finish(&digest);
    assert(got == UINT64_C(0x1c776ba6ba7e7a3a));
    printf("%016" PRIx64 "\n", got);
    return 0;
}
