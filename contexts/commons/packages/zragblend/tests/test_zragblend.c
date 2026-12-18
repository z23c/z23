/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include <inttypes.h>
#include <string.h>

static bool angular_handoff(void)
{
    struct zragblend moving, still;
    zanim_trs pose[NODES], out[NODES], control[NODES];
    const float weights[NODES] = {0};
    const struct zragblend_impact impact = {ZRG_PELVIS, {0,0,0}};
    sample(pose, 0, 0, 0);
    CHECK(zragblend_init(&moving, &settings, pose, NODES) == ZCONTRACT_OK);
    pose[ZRG_PELVIS].r = (zanim_quat){0.01f,0,0,1};
    pose[ZRG_L_FOREARM].r = (zanim_quat){0.01f,0,0,1};
    CHECK(zragblend_tick(&moving, pose, out, NODES, step_seconds) == ZCONTRACT_OK);
    CHECK(zragblend_init(&still, &settings, pose, NODES) == ZCONTRACT_OK);
    CHECK(zragblend_trigger(&moving, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, &impact)
          == ZCONTRACT_OK);
    CHECK(zragblend_trigger(&still, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, &impact)
          == ZCONTRACT_OK);
    double expected = 2 * atan(0.01) / step_seconds;
    CHECK(fabs(moving.spin[ZRG_PELVIS].x - expected) < 1e-6);
    CHECK(fabs(moving.spin[ZRG_L_FOREARM].x - expected) < 1e-6);
    CHECK(zragblend_tick(&moving, pose, out, NODES, step_seconds) == ZCONTRACT_OK);
    CHECK(zragblend_tick(&still, pose, control, NODES, step_seconds) == ZCONTRACT_OK);
    CHECK(out[ZRG_PELVIS].r.x - control[ZRG_PELVIS].r.x > 0.008);
    CHECK(out[ZRG_L_FOREARM].r.x - control[ZRG_L_FOREARM].r.x > 0.008);
    return true;
}

static bool active_twist(void)
{
    struct zragblend s;
    zanim_trs pose[NODES], out[NODES];
    unsigned i = ZRG_L_FOREARM;
    const float weights[NODES] = {[ZRG_L_FOREARM] = 0.6f};
    const struct zragblend_impact impact = {ZRG_L_FOREARM, {0,0,0}};
    sample(pose, 0, 0, 0);
    CHECK(zragblend_init(&s, &settings, pose, NODES) == ZCONTRACT_OK);
    CHECK(zragblend_trigger(&s, ZRAGBLEND_PARTIAL_ACTIVE, weights, NODES, &impact)
          == ZCONTRACT_OK);
    /* Change the axial target while leaving all particle targets unchanged. */
    pose[i].r = (zanim_quat){0,0.1f,0,1};
    for (unsigned tick = 0; tick < 120; ++tick)
        CHECK(zragblend_tick(&s, pose, out, NODES, step_seconds) == ZCONTRACT_OK);
    CHECK(fabs(s.physics[i].r.y - 0.0995) < 0.015);
    return true;
}

static bool invalid_tick(struct zragblend *s, zanim_trs *pose, zanim_trs *out)
{
    unsigned char before[sizeof *s], rendered[sizeof s->animation];
    memcpy(before, s, sizeof before);
    memcpy(rendered, out, sizeof rendered);
    CHECK(zragblend_tick(s, NULL, out, NODES, step_seconds) != ZCONTRACT_OK);
    CHECK(zragblend_tick(s, pose, NULL, NODES, step_seconds) != ZCONTRACT_OK);
    CHECK(zragblend_tick(s, pose, pose + 1, NODES, step_seconds) != ZCONTRACT_OK);
    CHECK(zragblend_tick(s, s->animation, out, NODES, step_seconds) != ZCONTRACT_OK);
    CHECK(zragblend_tick(s, pose, out, NODES+1, step_seconds) != ZCONTRACT_OK);
    const double times[] = {NAN, INFINITY, -step_seconds, 0};
    for (unsigned i = 0; i < sizeof times / sizeof *times; ++i)
        CHECK(zragblend_tick(s, pose, out, NODES, times[i]) != ZCONTRACT_OK);
    pose[1].r.x = NAN;
    CHECK(zragblend_tick(s, pose, out, NODES, step_seconds) != ZCONTRACT_OK);
    pose[1].r.x = 0;
    pose[1].t.z = INFINITY;
    CHECK(zragblend_tick(s, pose, out, NODES, step_seconds) != ZCONTRACT_OK);
    CHECK(memcmp(before, s, sizeof before) == 0);
    CHECK(memcmp(rendered, out, sizeof rendered) == 0);
    return true;
}

static bool invalid_trigger(struct zragblend *s)
{
    unsigned char before[sizeof *s];
    memcpy(before, s, sizeof before);
    float weights[NODES] = {0};
    struct zragblend_impact impact = {ZRG_CHEST, {0,0,0}};
    const float invalid[] = {NAN, INFINITY, -0.1f, 1.1f};
    for (unsigned i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
        weights[ZRG_CHEST] = invalid[i];
        CHECK(zragblend_trigger(s, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, &impact)
              != ZCONTRACT_OK);
    }
    weights[ZRG_CHEST] = 1;
    impact.impulse.x = NAN;
    CHECK(zragblend_trigger(s, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, &impact)
          != ZCONTRACT_OK);
    impact.impulse.x = INFINITY;
    CHECK(zragblend_trigger(s, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, &impact)
          != ZCONTRACT_OK);
    CHECK(zragblend_trigger(s, ZRAGBLEND_FULL_RAGDOLL, weights, NODES, NULL)
          != ZCONTRACT_OK);
    CHECK(memcmp(before, s, sizeof before) == 0);
    return true;
}

static bool invalid_getup(void)
{
    struct zragblend s;
    zanim_trs pose[NODES], other[NODES], out[NODES];
    CHECK(impact_run(&s, pose, out, 0.23));
    sample(other, 3, 4, 1);
    unsigned char before[sizeof s], rendered[sizeof out];
    memcpy(before, &s, sizeof before);
    memcpy(rendered, out, sizeof rendered);
    const double times[] = {NAN, INFINITY, 0, -1};
    for (unsigned i = 0; i < sizeof times / sizeof *times; ++i)
        CHECK(zragblend_getup(&s, pose, other, out, NODES, times[i]) != ZCONTRACT_OK);
    CHECK(zragblend_getup(&s, pose, pose, out, NODES, 1) != ZCONTRACT_OK);
    other[0].s.y = NAN;
    CHECK(zragblend_getup(&s, pose, other, out, NODES, 1) != ZCONTRACT_OK);
    CHECK(memcmp(before, &s, sizeof before) == 0);
    CHECK(memcmp(rendered, out, sizeof rendered) == 0);
    return true;
}

static bool validation(void)
{
    struct zragblend s;
    zanim_trs pose[NODES+1], out[NODES] = {0};
    sample(pose, 0, 0, 0);
    CHECK(zragblend_init(&s, &settings, pose, NODES) == ZCONTRACT_OK);
    unsigned char before[sizeof s];
    memcpy(before, &s, sizeof before);
    struct zragblend_config config = settings;
    config.kp = -1;
    CHECK(zragblend_init(&s, &config, pose, NODES) != ZCONTRACT_OK);
    config = settings;
    config.kd = 40.01;
    CHECK(zragblend_init(&s, &config, pose, NODES) != ZCONTRACT_OK);
    CHECK(zragblend_init(&s, &settings, pose, 0) != ZCONTRACT_OK);
    CHECK(zragblend_init(NULL, &settings, pose, NODES) != ZCONTRACT_OK);
    CHECK(zragblend_init(&s, NULL, pose, NODES) != ZCONTRACT_OK);
    CHECK(memcmp(before, &s, sizeof before) == 0);
    return invalid_tick(&s, pose, out) && invalid_trigger(&s) && invalid_getup();
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (!run_scenarios(&digest) || !angular_handoff() || !active_twist() || !validation())
        return 1;
    uint64_t actual = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", actual);
    return actual == UINT64_C(0x24c705444f0bfa6c) ? 0 : 1;
}
