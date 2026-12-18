/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenarios.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zdq_vec diff(zdq_vec a, zdq_vec b)
{
    return (zdq_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

static double norm(zdq_vec a) { return hypot(hypot(a.x, a.y), a.z); }

static double cylinder_gap(const struct zhandik_request *r, zdq_vec point, unsigned i)
{
    zdq_vec p = diff(point, r->target.center);
    assert(fabs(p.x) < r->target.half_length_m);
    return hypot(p.y, p.z) - r->target.radius_m - r->fingers[i].tip_radius_m;
}

static double box_gap(const struct zhandik_request *r, zdq_vec point, unsigned i)
{
    zdq_vec p = diff(point, r->target.center), h = r->target.half_extents_m;
    return norm((zdq_vec){fmax(0, fabs(p.x) - h.x), fmax(0, fabs(p.y) - h.y),
                          fmax(0, fabs(p.z) - h.z)}) - r->fingers[i].tip_radius_m;
}

static void digest_scalar(struct zcontract_digest *digest, double scalar)
{
    uint64_t fixed = (uint64_t)llround(scalar * 1000000);
    unsigned char le[8];
    for (unsigned i = 0; i < 8; ++i) le[i] = (unsigned char)(fixed >> (i * 8));
    assert(zcontract_digest_update(digest, le, sizeof(le)) == ZCONTRACT_OK);
}

static void digest_pose(struct zcontract_digest *digest, const struct zhandik_result *out)
{
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        zdq_vec p = out->tip_world[i];
        digest_scalar(digest, p.x);
        digest_scalar(digest, p.y);
        digest_scalar(digest, p.z);
        digest_scalar(digest, out->tip_clearance_m[i]);
        digest_scalar(digest, out->abduction_rad[i]);
        for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j)
            digest_scalar(digest, out->flexion_rad[i][j]);
    }
    digest_scalar(digest, out->wrist.y);
    digest_scalar(digest, out->max_gap_m);
    digest_scalar(digest, out->min_clearance_m);
    digest_scalar(digest, out->reach_saturated);
}

static void pinch_side(unsigned digit, zdq_pose joint, double radius)
{
    zdq_vec point;
    assert(zdq_point(joint, (zdq_vec){0}, &point));
    if (digit == ZHANDIK_THUMB) assert(point.x + radius < -.030);
    if (digit == ZHANDIK_INDEX) assert(point.x - radius > -.030);
}

static void check_articulation(const struct zhandik_request *r,
                               const struct zhandik_result *out)
{
    static const double limit[] = {1.5707963268, 1.9198621772, 1.5707963268};
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        zdq_vec base = r->fingers[i].base;
        if (r->side == ZHANDIK_LEFT) base.x = -base.x;
        zdq_pose joint, local;
        assert(zdq_make((zdq_quat){1,0,0,0}, base, &local));
        assert(zdq_mul(out->palm, local, &joint));
        for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j) {
            if (r->grasp == ZHANDIK_PRECISION_PINCH)
                pinch_side(i, joint, r->fingers[i].bone_radius_m);
            assert(out->flexion_rad[i][j] >= 0 && out->flexion_rad[i][j] <= limit[j]);
            zanim_quat q = out->local[i][j];
            assert(zdq_make((zdq_quat){q.w,q.x,q.y,q.z}, (zdq_vec){0}, &local));
            assert(zdq_mul(joint, local, &joint));
            assert(zdq_make((zdq_quat){1,0,0,0},
                            (zdq_vec){0,0,-r->fingers[i].length_m[j]}, &local));
            assert(zdq_mul(joint, local, &joint));
        }
        zdq_vec tip;
        assert(zdq_point(joint, (zdq_vec){0}, &tip));
        assert(norm(diff(tip, out->tip_world[i])) < 1e-7);
        if (r->grasp == ZHANDIK_PRECISION_PINCH)
            pinch_side(i, joint, r->fingers[i].tip_radius_m);
        if (i != ZHANDIK_THUMB)
            assert(fabs(out->flexion_rad[i][2] - .67 * out->flexion_rad[i][1]) < 1e-12);
    }
}

static void check_mirror(const struct zhandik_result *right, const struct zhandik_result *left)
{
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        zdq_vec a = right->tip_world[i], b = left->tip_world[i];
        assert(a.x == -b.x && a.y == b.y && a.z == b.z);
        assert(right->tip_clearance_m[i] == left->tip_clearance_m[i]);
        for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j) {
            zanim_quat q = right->local[i][j], p = left->local[i][j];
            assert(q.x == p.x && q.y == -p.y && q.z == -p.z && q.w == p.w);
        }
    }
}

static void check_cylinder(struct zcontract_digest *digest)
{
    struct zhandik_request r = scenario(ZHANDIK_POWER_CYLINDER);
    struct zhandik_result right, left, previous;
    for (unsigned frame = 0; frame <= 32; ++frame) {
        r.weight = (double)frame / 32;
        r.side = ZHANDIK_RIGHT;
        assert(zhandik_solve(&r, &right) == ZCONTRACT_OK);
        r.side = ZHANDIK_LEFT;
        assert(zhandik_solve(&r, &left) == ZCONTRACT_OK);
        check_mirror(&right, &left);
        for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
            double clearance = cylinder_gap(&r, left.tip_world[i], i);
            assert(clearance >= 0 && fabs(clearance - left.tip_clearance_m[i]) < 1e-12);
            if (frame) {
                assert(clearance <= previous.tip_clearance_m[i]);
                assert(norm(diff(left.tip_world[i], previous.tip_world[i])) < .003);
            }
        }
        previous = left;
    }
    assert(right.max_gap_m <= .002 && left.max_gap_m <= .002);
    check_articulation(&r, &left);
    r.side = ZHANDIK_RIGHT;
    check_articulation(&r, &right);
    digest_pose(digest, &right);
    digest_pose(digest, &left);
}

static void check_sphere(struct zcontract_digest *digest)
{
    struct zhandik_request r = scenario(ZHANDIK_SPHERICAL);
    struct zhandik_result out;
    assert(zhandik_solve(&r, &out) == ZCONTRACT_OK);
    assert(out.max_gap_m <= .002);
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        double gap = norm(diff(out.tip_world[i], r.target.center)) -
                     r.target.radius_m - r.fingers[i].tip_radius_m;
        assert(gap >= 0 && fabs(gap - out.tip_clearance_m[i]) < 1e-12);
    }
    check_articulation(&r, &out);
    digest_pose(digest, &out);
}

static void check_pinch(struct zcontract_digest *digest)
{
    struct zhandik_request r = scenario(ZHANDIK_PRECISION_PINCH);
    struct zhandik_result out;
    assert(zhandik_solve(&r, &out) == ZCONTRACT_OK);
    for (unsigned i = ZHANDIK_THUMB; i <= ZHANDIK_INDEX; ++i) {
        double gap = box_gap(&r, out.tip_world[i], i);
        assert(gap >= 0 && gap <= .002);
        assert(fabs(gap - out.tip_clearance_m[i]) < 1e-12);
    }
    double distance = out.tip_world[ZHANDIK_INDEX].x - out.tip_world[ZHANDIK_THUMB].x;
    double width = 2 * r.target.half_extents_m.x;
    assert(distance >= width + .010 && distance <= width + .014);
    assert(out.tip_world[ZHANDIK_THUMB].x < r.target.center.x - width/2);
    assert(out.tip_world[ZHANDIK_INDEX].x > r.target.center.x + width/2);
    for (unsigned i = ZHANDIK_MIDDLE; i < ZHANDIK_DIGITS; ++i)
        for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j)
            assert(fabs(out.flexion_rad[i][j]) < 1e-12);
    check_articulation(&r, &out);
    digest_pose(digest, &out);
}

static void check_arm(const struct zhandik_request *r, const struct zhandik_result *out)
{
    zdq_vec shoulder = {r->shoulder.x, r->shoulder.y, r->shoulder.z};
    assert(fabs(norm(diff(out->elbow, shoulder)) - r->upper_m) < 1e-12);
    assert(fabs(norm(diff(out->wrist, out->elbow)) - r->lower_m) < 1e-12);
    zdq_vec dorsal;
    assert(zdq_direction(out->palm, (zdq_vec){0,1,0}, &dorsal));
    assert(norm(diff(dorsal, r->surface_normal)) < 1e-12);
}

static void check_wall(struct zcontract_digest *digest)
{
    struct zhandik_request r = scenario(ZHANDIK_FLAT_PALM);
    struct zhandik_result out;
    assert(zhandik_solve(&r, &out) == ZCONTRACT_OK);
    assert(!out.reach_saturated && norm(diff(out.wrist, r.wrist_goal)) < 1e-12);
    assert(out.min_clearance_m >= 0 && out.min_clearance_m < 1e-6);
    check_articulation(&r, &out);
    check_arm(&r, &out);
    digest_pose(digest, &out);
    for (unsigned frame = 0; frame <= 200; ++frame) {
        double y = .48 + frame * .001;
        r.shoulder.y = y;
        struct zhandik_result next;
        assert(zhandik_solve(&r, &next) == ZCONTRACT_OK);
        assert(next.reach_saturated == (y > r.upper_m + r.lower_m));
        assert(next.wrist.y >= out.wrist.y && next.wrist.y - out.wrist.y < .001);
        check_arm(&r, &next);
        out = next;
    }
    assert(out.reach_saturated && out.wrist.y > 0);
    digest_pose(digest, &out);
}

static void check_rotated_wall(void)
{
    struct zhandik_request r = scenario(ZHANDIK_FLAT_PALM);
    r.wrist_goal = (zdq_vec){.6,.3,-.2};
    r.surface_normal = (zdq_vec){1,0,0};
    r.shoulder = (zik_vec){1,.3,-.2};
    r.pole = (zik_vec){.8,.6,-.2};
    struct zhandik_result out;
    assert(zhandik_solve(&r, &out) == ZCONTRACT_OK);
    check_arm(&r, &out);
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        double gap = out.tip_world[i].x - r.wrist_goal.x - r.target.center.y -
                     r.fingers[i].tip_radius_m;
        assert(gap >= 0 && fabs(gap - out.tip_clearance_m[i]) < 1e-12);
    }
}

static void reject(const struct zhandik_request *r, enum zcontract_err expected)
{
    struct zhandik_result out;
    unsigned char before[sizeof(out)];
    memset(&out, 0x6b, sizeof(out));
    memcpy(before, &out, sizeof(out));
    assert(zhandik_solve(r, &out) == expected);
    assert(memcmp(before, &out, sizeof(out)) == 0);
}

static void check_bad_target(void)
{
    struct zhandik_request r = scenario(ZHANDIK_POWER_CYLINDER);
    const double radii[] = {0, -.022, NAN, INFINITY};
    for (unsigned kind = ZHANDIK_CYLINDER; kind <= ZHANDIK_SPHERE; ++kind) {
        r.target.shape = kind;
        for (unsigned i = 0; i < sizeof(radii)/sizeof(radii[0]); ++i) {
            r.target.radius_m = radii[i];
            reject(&r, ZCONTRACT_INVALID_ARG);
        }
    }
    r = scenario(ZHANDIK_FLAT_PALM);
    r.target.center.y = -.011 + 5e-9;
    reject(&r, ZCONTRACT_DENIED);
    r.target.rotation.x = NAN;
    reject(&r, ZCONTRACT_INVALID_ARG);
}

static void check_bad_request(void)
{
    reject(NULL, ZCONTRACT_INVALID_ARG);
    struct zhandik_request r = scenario(ZHANDIK_POWER_CYLINDER);
    assert(zhandik_solve(&r, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zhandik_default_hand(NULL) == ZCONTRACT_INVALID_ARG);
    union { struct zhandik_request r; struct zhandik_result out; } aliased = {.r = r};
    unsigned char before[sizeof(aliased)];
    memcpy(before, &aliased, sizeof(aliased));
    assert(zhandik_solve(&aliased.r, &aliased.out) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, &aliased, sizeof(aliased)) == 0);
    const double weights[] = {-1, 1.01, NAN, INFINITY};
    for (unsigned i = 0; i < sizeof(weights)/sizeof(weights[0]); ++i) {
        r.weight = weights[i];
        reject(&r, ZCONTRACT_INVALID_ARG);
    }
    r.weight = 1;
    r.grasp = (enum zhandik_grasp)99;
    reject(&r, ZCONTRACT_INVALID_ARG);
    r.grasp = ZHANDIK_OPEN;
    r.side = (enum zhandik_side)9;
    reject(&r, ZCONTRACT_INVALID_ARG);
    r.side = ZHANDIK_RIGHT;
    r.wrist_goal.z = NAN;
    reject(&r, ZCONTRACT_INVALID_ARG);
    r.wrist_goal.z = 0;
    r.fingers[ZHANDIK_INDEX].length_m[1] = 0;
    reject(&r, ZCONTRACT_INVALID_ARG);
    r = scenario(ZHANDIK_FLAT_PALM);
    r.fingers[ZHANDIK_MIDDLE].base = r.fingers[ZHANDIK_INDEX].base;
    reject(&r, ZCONTRACT_DENIED);
    r = scenario(ZHANDIK_FLAT_PALM);
    r.shoulder = (zik_vec){1e16,1e16,1e16};
    r.wrist_goal = (zdq_vec){1e16,1e16,1e16};
    reject(&r, ZCONTRACT_INVALID_ARG);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    check_cylinder(&digest);
    check_sphere(&digest);
    check_pinch(&digest);
    check_wall(&digest);
    check_rotated_wall();
    check_bad_target();
    check_bad_request();
    uint64_t value = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", value);
    assert(value == UINT64_C(0x9c77256eacceb1f9));
    return 0;
}
