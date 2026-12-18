/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAGBLEND_SCENARIO_H
#define ZRAGBLEND_SCENARIO_H

#include "zragblend/zragblend.h"
#include <math.h>
#include <stdio.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return false; \
} } while (0)

enum { NODES = ZRG_NODE_COUNT };
static const double step_seconds = 1.0 / 120;
static const struct zragblend_config settings = {0, 0.025, 0.2, 110, 20};

static void sample(zanim_trs *out, double x, double z, double pitch)
{
    struct zrg_ragdoll stand;
    (void)zrg_init(&stand, 0, 0, 0);
    double c = cos(pitch), s = sin(pitch);
    for (unsigned i = 0; i < NODES; ++i) {
        struct zrg_vec3 p = stand.pos[i];
        double y = p.y - 0.95;
        out[i] = (zanim_trs){
            {(float)(x+p.x), (float)(0.95+c*y-s*p.z), (float)(z+s*y+c*p.z)},
            {(float)sin(pitch/2), 0, 0, (float)cos(pitch/2)}, {1,1,1}
        };
    }
}

static double distance(zanim_vec3 a, zanim_vec3 b)
{
    return hypot(hypot((double)a.x-b.x, (double)a.y-b.y), (double)a.z-b.z);
}

static bool unit_poses(const zanim_trs *pose)
{
    for (unsigned i = 0; i < NODES; ++i) {
        zanim_quat q = pose[i].r;
        double n = q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w;
        CHECK(fabs(n-1) < 2e-6);
    }
    return true;
}

static void digest_value(struct zcontract_digest *digest, double value)
{
    /* Fixed-point little-endian samples suppress irrelevant libm roundoff. */
    uint64_t bits = (uint64_t)llround(value * 1000);
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i, bits >>= 8)
        bytes[i] = (uint8_t)bits;
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void digest_pose(struct zcontract_digest *digest, const zanim_trs *pose)
{
    for (unsigned i = 0; i < NODES; ++i) {
        zanim_vec3 p = pose[i].t;
        zanim_quat q = pose[i].r;
        digest_value(digest, p.x);
        digest_value(digest, p.y);
        digest_value(digest, p.z);
        digest_value(digest, q.x);
        digest_value(digest, q.y);
        digest_value(digest, q.z);
        digest_value(digest, q.w);
    }
}

static bool limited_hinges(const struct zrg_ragdoll *body)
{
    for (unsigned i = 0; i < ZRG_HINGE_COUNT; ++i) {
        const struct zrg_hinge *hinge = &zrg_hinges[i];
        struct zrg_vec3 root = body->pos[hinge->root];
        struct zrg_vec3 mid = body->pos[hinge->mid], end = body->pos[hinge->end];
        double ax = mid.x-root.x, ay = mid.y-root.y, az = mid.z-root.z;
        double bx = end.x-mid.x, by = end.y-mid.y, bz = end.z-mid.z;
        double cosine = (ax*bx + ay*by + az*bz)
                        / (hypot(hypot(ax, ay), az) * hypot(hypot(bx, by), bz));
        CHECK(cosine >= cos(hinge->max_flex + 0.05));
    }
    return true;
}

static bool settle(struct zragblend *s, const zanim_trs *pose, zanim_trs *out)
{
    for (unsigned i = 0; i < 1200 && !s->settled; ++i) {
        CHECK(zragblend_tick(s, pose, out, NODES, step_seconds) == ZCONTRACT_OK);
        CHECK(unit_poses(out));
        CHECK(limited_hinges(&s->body));
    }
    CHECK(s->settled && s->energy < settings.rest_energy);
    CHECK(s->body.pos[ZRG_PELVIS].y < 0.35);
    bool on_floor = false;
    for (unsigned i = 0; i < NODES; ++i) {
        double clearance = s->body.pos[i].y - s->body.radius[i];
        CHECK(clearance >= -1e-9);
        on_floor |= clearance < 1e-5;
    }
    CHECK(on_floor);
    return true;
}

static bool impact_run(struct zragblend *s, zanim_trs *pose, zanim_trs *out,
                       double pitch)
{
    const float weights[NODES] = {0};
    sample(pose, 0, 0, pitch);
    CHECK(zragblend_init(s, &settings, pose, NODES) == ZCONTRACT_OK);
    for (unsigned i = 1; i <= 15; ++i) {
        sample(pose, 0, 4*i*step_seconds, pitch);
        CHECK(zragblend_tick(s, pose, out, NODES, step_seconds) == ZCONTRACT_OK);
    }
    struct zragblend_impact impact = {ZRG_L_UPPER_ARM, {9,0,0}};
    CHECK(zragblend_trigger(s, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, &impact)
          == ZCONTRACT_OK);
    for (unsigned i = 0; i < NODES; ++i) {
        CHECK(fabs(s->body.vel[i].z - 4) < 1e-4);
        CHECK(s->body.vel[i].z == s->linear[i].z);
        CHECK(distance(s->physics[i].t, out[i].t) == 0);
    }
    CHECK(fabs(s->body.vel[impact.node].x - 3) < 1e-12);
    return settle(s, pose, out);
}

static void getup_clip(zanim_trs *pose, double t, bool supine)
{
    double pitch = (supine ? -1.0 : 1.0) * 1.5707963267948966 * (1-t);
    sample(pose, 12, -5, pitch);
    for (unsigned i = 0; i < NODES; ++i)
        pose[i].t.y -= (float)(0.81*(1-t));
}

static bool recover(struct zragblend *s, zanim_trs *out, enum zragblend_facing facing,
                    struct zcontract_digest *digest)
{
    zanim_trs up[NODES], down[NODES];
    getup_clip(up, 0, true);
    getup_clip(down, 0, false);
    zanim_quat q = out[ZRG_PELVIS].r;
    double face_up = 2 * ((double)q.y*q.z - (double)q.w*q.x);
    if ((face_up > 0) != (facing == ZRAGBLEND_SUPINE))
        fprintf(stderr, "Settled facing %.3f, expected %s\n", face_up,
                facing == ZRAGBLEND_SUPINE ? "supine" : "prone");
    CHECK((face_up > 0) == (facing == ZRAGBLEND_SUPINE));
    zanim_vec3 root = out[ZRG_PELVIS].t;
    CHECK(zragblend_getup(s, up, down, out, NODES, 1) == ZCONTRACT_OK);
    CHECK(s->facing == facing && s->weight == 1);
    CHECK(distance(root, out[ZRG_PELVIS].t) < 1e-4);
    zanim_trs *clip = facing == ZRAGBLEND_SUPINE ? up : down;
    for (unsigned i = 1; i <= 121; ++i) {
        double old_weight = s->weight;
        zanim_vec3 before[NODES];
        for (unsigned j = 0; j < NODES; ++j)
            before[j] = out[j].t;
        getup_clip(clip, fmin(i*step_seconds, 1), facing == ZRAGBLEND_SUPINE);
        CHECK(zragblend_tick(s, clip, out, NODES, step_seconds) == ZCONTRACT_OK);
        CHECK(s->weight <= old_weight && old_weight-s->weight < 0.017);
        CHECK(unit_poses(out));
        for (unsigned j = 0; j < NODES; ++j)
            CHECK(distance(before[j], out[j].t) < 0.06);
        if (i % 30 == 0)
            digest_pose(digest, out);
    }
    CHECK(s->mode == ZRAGBLEND_KINEMATIC && s->weight == 0);
    CHECK(hypot((double)out[0].t.x-root.x, (double)out[0].t.z-root.z) < 1e-4);
    CHECK(fabs(out[0].t.y - 0.95) < 1e-5);
    const float weights[NODES] = {0};
    struct zragblend_impact impact = {ZRG_PELVIS, {15,0,0}};
    CHECK(zragblend_trigger(s, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, &impact)
          == ZCONTRACT_OK);
    root = out[ZRG_PELVIS].t;
    CHECK(zragblend_tick(s, clip, out, NODES, step_seconds) == ZCONTRACT_OK);
    CHECK(!s->settled && distance(root, out[ZRG_PELVIS].t) > 1e-4);
    return true;
}

static bool full_scenario(struct zcontract_digest *digest, double pitch,
                          enum zragblend_facing facing)
{
    struct zragblend s;
    zanim_trs pose[NODES], out[NODES];
    CHECK(impact_run(&s, pose, out, pitch));
    digest_pose(digest, out);
    return recover(&s, out, facing, digest);
}

static bool partial_scenario(struct zcontract_digest *digest)
{
    struct zragblend s, reference;
    zanim_trs pose[NODES], out[NODES], idle[NODES];
    const float weights[NODES] = {
        [ZRG_L_UPPER_ARM] = 0.6f, [ZRG_L_FOREARM] = 0.6f, [ZRG_L_HAND] = 0.6f
    };
    sample(pose, 0, 0, 0);
    CHECK(zragblend_init(&s, &settings, pose, NODES) == ZCONTRACT_OK);
    struct zragblend_impact impact = {ZRG_L_FOREARM, {0,0,0.6}};
    reference = s;
    CHECK(zragblend_trigger(&s, ZRAGBLEND_PARTIAL_ACTIVE, weights, NODES, &impact)
          == ZCONTRACT_OK);
    impact.impulse.z = 0;
    CHECK(zragblend_trigger(&reference, ZRAGBLEND_PARTIAL_ACTIVE, weights, NODES,
                            &impact) == ZCONTRACT_OK);
    double peak = 0, displacement = 0;
    for (unsigned i = 0; i < 240; ++i) {
        CHECK(zragblend_tick(&s, pose, out, NODES, step_seconds) == ZCONTRACT_OK);
        CHECK(zragblend_tick(&reference, pose, idle, NODES, step_seconds) == ZCONTRACT_OK);
        CHECK(unit_poses(out));
        for (unsigned j = ZRG_L_THIGH; j < NODES; ++j)
            CHECK(distance(out[j].t, pose[j].t) == 0);
        displacement = distance(out[ZRG_L_FOREARM].t, idle[ZRG_L_FOREARM].t);
        peak = fmax(peak, displacement);
        if (i == 5 || i == 30 || i == 239)
            digest_pose(digest, out);
    }
    if (!(peak > 0.001 && displacement < peak * 0.15))
        fprintf(stderr, "Partial reaction peak %.6f m, remaining %.6f m\n", peak, displacement);
    CHECK(peak > 0.001 && displacement < peak * 0.15);
    CHECK(distance(out[ZRG_L_FOREARM].t, pose[ZRG_L_FOREARM].t) < 0.001);
    return true;
}

static bool run_scenarios(struct zcontract_digest *digest)
{
    return full_scenario(digest, 0.23, ZRAGBLEND_SUPINE)
        && full_scenario(digest, 1.20, ZRAGBLEND_PRONE)
        && partial_scenario(digest);
}

#endif
