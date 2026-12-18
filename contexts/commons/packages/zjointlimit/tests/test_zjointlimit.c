/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"

#include <float.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
        return false; \
    } \
} while (0)

static const zdq_quat identity = {1, 0, 0, 0};

static zdq_quat product(zdq_quat a, zdq_quat b)
{
    return (zdq_quat){
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z,
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w
    };
}

static double rotation_error(zdq_quat a, zdq_quat b)
{
    zdq_quat d = product((zdq_quat){a.w, -a.x, -a.y, -a.z}, b);
    return 2.0 * atan2(hypot(hypot(d.x, d.y), d.z), fabs(d.w));
}

static bool decomposition(void)
{
    const zik_vec axis = {0, 0, 2};
    const zdq_quat q[] = {identity, {0.7071067811865476, 0.7071067811865476, 0, 0},
                          {0.5, 0.5, -0.5, 0.5}, {0, 1, 0, 0},
                          {1e-10, 1, 0, 1e-10}};
    for (unsigned i = 0; i < sizeof q / sizeof q[0]; ++i) {
        zdq_quat s, t, ns, nt;
        zdq_quat negative = {-q[i].w, -q[i].x, -q[i].y, -q[i].z};
        CHECK(zjl_decompose(q[i], axis, &s, &t) == ZCONTRACT_OK);
        CHECK(zjl_decompose(negative, axis, &ns, &nt) == ZCONTRACT_OK);
        CHECK(fabs(s.z) < 1e-14 && t.x == 0.0 && t.y == 0.0);
        CHECK(rotation_error(q[i], product(s, t)) < 1e-12);
        CHECK(s.x == ns.x && s.y == ns.y && s.z == ns.z && s.w == ns.w);
        CHECK(t.z == nt.z && t.w == nt.w);
        if (i == 3) CHECK(t.w == 1.0 && t.z == 0.0);
    }
    return true;
}

static bool ellipse_exact(void)
{
    zjl_limit l = {ZJL_SWING_TWIST_ELLIPTICAL, {0,0,1}, {1,0,0},
                   1.0, 0.45, -0.2, 0.5, 0.0};
    const double x = 1.35, y = 1.4;
    zdq_quat s, t, projected, twice;
    zdq_quat q = product(axis_angle(x, y, 0, hypot(x, y)), axis_angle(0, 0, 1, 0.9));
    CHECK(zjl_project_joint(&l, identity, q, &projected) == ZCONTRACT_OK);
    CHECK(zjl_project_joint(&l, identity, projected, &twice) == ZCONTRACT_OK);
    CHECK(rotation_error(projected, twice) <= 1e-5);
    CHECK(zjl_decompose(projected, l.axis, &s, &t) == ZCONTRACT_OK);
    CHECK(fabs(2 * atan2(t.z, t.w) - l.twist_max) < 1e-12);
    double n = hypot(s.x, s.y), theta = 2.0 * atan2(n, s.w);
    double px = theta * s.x / n, py = theta * s.y / n;
    CHECK(fabs(hypot(px / l.radius_x, py / l.radius_y) - 1.0) < 1e-9);
    double exact = hypot(px - x, py - y);
    /* Independent axis saturation needs a second, radial correction to
     * produce a feasible baseline for the distance comparison. */
    CHECK(exact < hypot(x - l.radius_x / sqrt(2.0), y - l.radius_y / sqrt(2.0)));
    /* The normal points toward the query, certifying the convex minimum. */
    double lambda_x = (x - px) / px * l.radius_x * l.radius_x;
    double lambda_y = (y - py) / py * l.radius_y * l.radius_y;
    CHECK(lambda_x > 0 && fabs(lambda_x - lambda_y) < 1e-9);
    l.radius_x = 0;
    CHECK(zjl_project_joint(&l, identity, q, &projected) == ZCONTRACT_OK);
    CHECK(zjl_decompose(projected, l.axis, &s, &t) == ZCONTRACT_OK);
    CHECK(fabs(s.x) < 1e-12 && fabs(2 * atan2(s.y, s.w) - l.radius_y) < 1e-12);
    return true;
}

static bool free_and_saddle(void)
{
    zjl_limit l;
    zdq_quat q = axis_angle(1, 1, 1, 1.9), p, s, t;
    CHECK(zjl_preset(ZJL_PELVIS, &l) == ZCONTRACT_OK);
    CHECK(zjl_project_joint(&l, identity, q, &p) == ZCONTRACT_OK);
    CHECK(rotation_error(q, p) < 1e-12);
    zjl_angles rate = {DBL_MAX, 0, 1};
    CHECK(zjl_limit_velocity(&l, identity, q, rate, 2, &rate) == ZCONTRACT_OK);
    CHECK(rate.sx == DBL_MAX && rate.twist == 1.0);
    CHECK(zjl_preset(ZJL_WRIST, &l) == ZCONTRACT_OK);
    q = product(axis_angle(1, -1, 0, 2.5), axis_angle(0, 0, 1, 0.7));
    CHECK(zjl_project_joint(&l, identity, q, &p) == ZCONTRACT_OK);
    CHECK(zjl_decompose(p, l.axis, &s, &t) == ZCONTRACT_OK);
    CHECK(fabs(t.z) < 1e-12);
    double n = hypot(s.x, s.y), factor = 2 * atan2(n, s.w) / n;
    CHECK(fabs(s.x * factor - l.radius_x) < 1e-12);
    CHECK(fabs(s.y * factor + l.radius_y) < 1e-12);
    return true;
}

static bool antipodal_and_frame(void)
{
    zjl_limit l = {ZJL_SWING_TWIST_ELLIPTICAL, {0,0,1}, {1,0,0},
                   ZJL_PI, 0, -1, 1, 0};
    zdq_quat p, q = {0, cos(0.5), -sin(0.5), 0};
    CHECK(zjl_project_joint(&l, identity, q, &p) == ZCONTRACT_OK);
    CHECK(rotation_error(q, p) < 1e-12);
    l.axis = (zik_vec){1.4892868318281445, 1.2128327521428584, 1.3115566748757717};
    l.swing_x = (zik_vec){1.4892868318281451, 1.2128327521428588, 1.311556674875767};
    l.radius_x = 1.0;
    l.radius_y = 0.6;
    q = axis_angle(3, -2, 1, 2.9);
    CHECK(zjl_project_joint(&l, identity, q, &p) == ZCONTRACT_INVALID_ARG);
    l.swing_x = (zik_vec){-1.2, 2.5, 0.4};
    CHECK(zjl_project_joint(&l, identity, q, &p) == ZCONTRACT_OK);
    double error;
    CHECK(zjl_measure_violation(&l, identity, p, &error) == ZCONTRACT_OK);
    CHECK(error < 1e-12);
    return true;
}

static bool hinges(void)
{
    zjl_anatomy anatomy[] = {ZJL_KNEE, ZJL_ELBOW};
    for (unsigned i = 0; i < 2; ++i) {
        zjl_limit l;
        CHECK(zjl_preset(anatomy[i], &l) == ZCONTRACT_OK);
        for (int degrees = -45; degrees <= 175; degrees += 5) {
            double a = degrees * ZJL_PI / 180.0;
            zdq_quat q = product(axis_angle(0, 0, 1, ZJL_PI / 6.0),
                                 axis_angle(1, 0, 0, a)), p;
            CHECK(zjl_project_joint(&l, identity, q, &p) == ZCONTRACT_OK);
            CHECK(fabs(p.y) < 1e-12 && fabs(p.z) < 1e-12);
            CHECK(fabs(2.0 * atan2(p.x, p.w) - fmin(fmax(0.0, a), l.twist_max)) < 1e-12);
        }
    }
    return true;
}

static bool soft_hinge(void)
{
    zjl_limit l;
    CHECK(zjl_preset(ZJL_KNEE, &l) == ZCONTRACT_OK);
    double previous = 1.0;
    for (unsigned i = 0; i <= 40; ++i) {
        double distance = l.margin_rad * (40 - i) / 40.0;
        zdq_quat q = axis_angle(1, 0, 0, l.twist_max - distance);
        zjl_angles d;
        CHECK(zjl_limit_velocity(&l, identity, q, (zjl_angles){1, 1, 1},
                                 0.0001, &d) == ZCONTRACT_OK);
        double x = distance / l.margin_rad;
        CHECK(d.sx == 0.0 && d.sy == 0.0 && d.twist <= previous + 1e-12);
        CHECK(fabs(d.twist - x*x*(3 - 2*x)) < 1e-12);
        previous = d.twist;
        CHECK(zjl_limit_delta(&l, identity, q, (zjl_angles){0, 0, -0.01},
                              &d) == ZCONTRACT_OK);
        CHECK(d.twist == -0.01);
    }
    return true;
}

static bool soft_cone(void)
{
    zjl_limit l;
    CHECK(zjl_preset(ZJL_SHOULDER, &l) == ZCONTRACT_OK);
    zjl_angles d;
    zdq_quat q = axis_angle(0, 1, 0, l.radius_y - 0.5*l.margin_rad);
    CHECK(zjl_limit_delta(&l, identity, q, (zjl_angles){0, 0.01, 0},
                          &d) == ZCONTRACT_OK);
    CHECK(fabs(d.sy - 0.005) < 1e-12);
    l.margin_rad = 0;
    CHECK(zjl_limit_delta(&l, identity, identity, (zjl_angles){2, 2, 0},
                          &d) == ZCONTRACT_OK);
    CHECK(fabs(d.sx - d.sy) < 1e-12);
    CHECK(fabs(hypot(d.sx/l.radius_x, d.sy/l.radius_y) - 1.0) < 1e-12);
    l.radius_x = 1e-16;
    CHECK(zjl_limit_delta(&l, identity, identity, (zjl_angles){5e-17, 0, 0},
                          &d) == ZCONTRACT_OK);
    CHECK(d.sx == 5e-17);
    l.radius_x = l.radius_y = l.margin_rad = 1.0;
    q = axis_angle(1, 0, 0, 0.99);
    CHECK(zjl_limit_delta(&l, identity, q, (zjl_angles){100, 0, 0},
                          &d) == ZCONTRACT_OK);
    CHECK(fabs(d.sx - 0.01) < 1e-12);
    return true;
}

static bool invalid_joint(void)
{
    zjl_limit l;
    CHECK(zjl_preset(ZJL_SHOULDER, &l) == ZCONTRACT_OK);
    zdq_quat out = {17, 19, 23, 29};
    CHECK(zjl_project_joint(NULL, identity, identity, &out) == ZCONTRACT_INVALID_ARG);
    CHECK(zjl_project_joint(&l, identity, identity, NULL) == ZCONTRACT_INVALID_ARG);
    CHECK(zjl_project_joint(&l, identity, (zdq_quat){NAN,0,0,0}, &out) == ZCONTRACT_INVALID_ARG);
    CHECK(zjl_project_joint(&l, identity, (zdq_quat){0}, &out) == ZCONTRACT_INVALID_ARG);
    CHECK(zjl_project_joint(&l, (zdq_quat){INFINITY,0,0,0}, identity, &out) == ZCONTRACT_INVALID_ARG);
    CHECK(zjl_decompose(identity, l.axis, &out, &out) == ZCONTRACT_INVALID_ARG);
    zjl_limit bad = l;
    bad.axis = (zik_vec){0};
    CHECK(zjl_project_joint(&bad, identity, identity, &out) == ZCONTRACT_INVALID_ARG);
    bad = l;
    bad.twist_min = 1.0;
    bad.twist_max = -1.0;
    CHECK(zjl_project_joint(&bad, identity, identity, &out) == ZCONTRACT_OUT_OF_RANGE);
    bad = l;
    bad.radius_x = -0.01;
    CHECK(zjl_project_joint(&bad, identity, identity, &out) == ZCONTRACT_OUT_OF_RANGE);
    bad.radius_x = ZJL_PI + 0.01;
    CHECK(zjl_project_joint(&bad, identity, identity, &out) == ZCONTRACT_OUT_OF_RANGE);
    CHECK(out.w == 17 && out.x == 19 && out.y == 23 && out.z == 29);
    return true;
}

static enum zcontract_err bad_update(void *context, const zanim_bone *bones,
    zanim_trs *pose, uint32_t count, unsigned pass)
{
    (void)context;
    (void)bones;
    (void)pass;
    pose[count - 1].r.w = NAN;
    return ZCONTRACT_OK;
}

static bool invalid_pose(void)
{
    zanim_bone bones[RIG_BONES];
    zjl_limit limits[RIG_BONES];
    zanim_trs pose[RIG_BONES], original[RIG_BONES], stage[RIG_BONES];
    zjl_pose_report r = {.passes = 99};
    CHECK(make_rig(bones, limits));
    perturb(pose, bones, 1);
    memcpy(original, pose, sizeof pose);
    CHECK(zjl_project_pose(bones, limits, pose, RIG_BONES, stage, 1, 1,
                           NULL, NULL, &r) == ZCONTRACT_CAPACITY);
    CHECK(zjl_project_pose(bones, limits, pose, ZJL_MAX_JOINTS + 1u, stage, RIG_BONES,
                           1, NULL, NULL, &r) == ZCONTRACT_OUT_OF_RANGE);
    CHECK(zjl_project_pose(bones, limits, pose, RIG_BONES - 1, pose + 1, RIG_BONES - 1,
                           1, NULL, NULL, &r) == ZCONTRACT_INVALID_ARG);
    CHECK(zjl_project_pose(bones, limits, pose, RIG_BONES, stage, RIG_BONES,
                           2, bad_update, NULL, &r) == ZCONTRACT_INVALID_ARG);
    CHECK(memcmp(pose, original, sizeof pose) == 0 && r.passes == 99);
    return true;
}

static bool humanoid(void)
{
    rig_result r;
    CHECK(run_rig(&r));
    CHECK(r.violation <= 1e-5 && r.delta > 0.0 && r.energy > 0.0);
    printf("%016" PRIx64 "\n", r.digest);
    CHECK(r.digest == UINT64_C(0x42b5c91b2e1b0aae));
    return true;
}

int main(void)
{
    return decomposition() && ellipse_exact() && antipodal_and_frame() && hinges() &&
           free_and_saddle() && soft_hinge() && soft_cone() && invalid_joint() && invalid_pose() &&
           humanoid() ? 0 : 1;
}
