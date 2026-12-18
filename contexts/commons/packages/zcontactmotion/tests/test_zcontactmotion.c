/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* zcontactmotion tests: input rejection, idle and jump behaviour, turning in
 * place, and the three acceptance scenarios with a deterministic digest. */
#include "zcontactmotion/zcontactmotion.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "scenarios.h"

static int failures;

static void check(int cond, const char *name)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static void check_init_rejected(const struct zcm_config *config, const double position[3],
                                double heading, const char *name)
{
    struct zcm_state state;
    const unsigned char zero[sizeof state] = {0};
    memset(&state, 0xff, sizeof state);
    check(!zcm_init(&state, config, position, heading), name);
    check(memcmp(&state, zero, sizeof state) == 0, "rejected init zeroes the entire state");
}

static void test_rejects(void)
{
    static struct zchar_aabb boxes[ZCM_MAX_STATIC_AABBS + 1];
    struct zcm_platform platform;
    struct zcm_state state, before;
    struct zcm_config config;
    struct zchar_input input = {0};
    struct zchar_world world = {0};
    const double origin[3] = {0.0, 0.0, 0.0};

    check_init_rejected(NULL, NULL, 0.0, "null position rejected");
    check_init_rejected(NULL, (const double[]){NAN, 0.0, 0.0}, 0.0, "nan position rejected");
    check_init_rejected(NULL, origin, INFINITY, "inf heading rejected");
    zcm_config_init(&config);
    config.max_speed = NAN;
    check_init_rejected(&config, origin, 0.0, "nan speed rejected");
    zcm_config_init(&config);
    config.snap_distance = INFINITY;
    check_init_rejected(&config, origin, 0.0, "inf snap rejected");
    zcm_config_init(&config);
    config.hip_height = config.leg_upper + config.leg_lower + 0.1;
    check_init_rejected(&config, origin, 0.0, "unreachable hips rejected");
    check(zcm_contact_digest(NULL) == 0, "null digest");

    check(zcm_init(&state, NULL, origin, 0.0), "init");
    check(zcm_init(&state, &state.config, state.body.position, 0.0),
          "reinit can read config and position from the previous state");
    before = state;
    check(!zcm_step(&state, &input, &world, NULL, 0.0), "zero dt rejected");
    check(!zcm_step(&state, &input, &world, NULL, -ZCM_DT), "negative dt rejected");
    check(!zcm_step(&state, &input, &world, NULL, NAN), "nan dt rejected");
    check(!zcm_step(&state, &input, &world, NULL, 0.3), "large dt rejected");
    check(!zcm_step(&state, NULL, &world, NULL, ZCM_DT), "null input rejected");
    input.move[0] = NAN;
    check(!zcm_step(&state, &input, &world, NULL, ZCM_DT), "nan move rejected");
    input.move[0] = 0.0;
    world.aabbs = boxes;
    world.aabb_count = ZCM_MAX_STATIC_AABBS + 1;
    check(!zcm_step(&state, &input, &world, NULL, ZCM_DT), "too many boxes rejected");
    world.aabbs = NULL;
    world.aabb_count = 1;
    check(!zcm_step(&state, &input, &world, NULL, ZCM_DT), "null boxes rejected");
    world.aabbs = boxes;
    boxes[0].min[0] = NAN;
    check(!zcm_step(&state, &input, &world, NULL, ZCM_DT), "nan box minimum rejected");
    boxes[0].min[0] = 0.0;
    boxes[0].max[1] = INFINITY;
    check(!zcm_step(&state, &input, &world, NULL, ZCM_DT), "inf box maximum rejected");
    boxes[0].max[1] = 0.0;
    boxes[0].min[2] = 1.0;
    check(!zcm_step(&state, &input, &world, NULL, ZCM_DT), "inverted box rejected");
    world.aabb_count = 0;
    memset(&platform, 0, sizeof platform);
    platform.active = true;
    platform.delta_pos[0] = NAN;
    check(!zcm_step(&state, &input, &world, &platform, ZCM_DT),
          "nan platform rejected");
    check(memcmp(&state, &before, sizeof state) == 0, "state unchanged after rejection");
}

static void test_idle_jump_turn(void)
{
    struct zchar_plane ground;
    struct zchar_world world = {0};
    struct zchar_input input = {0};
    struct zcm_state state;
    unsigned tick;
    zcm_ground_plane(&ground);
    world.planes = &ground;
    world.plane_count = 1;
    check(zcm_init(&state, NULL, (const double[]){0.0, 0.0, 0.0}, 0.0), "init idle");
    for (tick = 0; tick < 30; ++tick)
        check(zcm_step(&state, &input, &world, NULL, ZCM_DT), "idle step");
    check(state.grounded && state.contact.ground_speed < 1e-9, "idle stays grounded and still");
    check(fabs(state.body.position[1]) < 1e-9 && fabs(state.body.position[2]) < 1e-9,
          "idle does not drift");
    check(state.contact.foot[0].locked && state.contact.foot[1].locked, "idle feet planted");
    check(state.skate_total == 0.0, "idle has no skate");

    input.jump = true;
    check(zcm_step(&state, &input, &world, NULL, ZCM_DT), "jump step");
    check(!state.grounded && state.body.velocity[1] > 0.0, "jump leaves the ground");
    check(state.air_height >= 0.0, "air height finite");
    input.jump = false;
    for (tick = 0; tick < 300 && !state.grounded; ++tick)
        check(zcm_step(&state, &input, &world, NULL, ZCM_DT), "fall step");
    check(state.grounded && fabs(state.body.position[1]) < 1e-6, "lands back on the ground");
    check(zcm_contact_digest(&state) != 0, "digest nonzero");

    /* A tiny input turns the body in place: heading moves at the turn limit
     * while the measured ground speed stays below the gait threshold. */
    input.move[0] = 0.0001;
    input.move[1] = -0.01;
    check(zcm_step(&state, &input, &world, NULL, ZCM_DT), "turn step");
    check(fabs(state.contact.heading_delta - 10.0 * ZCM_DT) < 1e-12,
          "heading turns at the turn-rate limit");
    check(state.contact.turn_in_place, "turn in place flagged");
    check(fabs(state.contact.ground_speed) < 0.08, "turn in place has no ground speed");
    check(state.stride_phase > 0.0, "turn in place advances the stride");
}

static void test_overreach_slip(void)
{
    struct zchar_plane ground;
    struct zchar_world world = {.planes = &ground, .plane_count = 1};
    struct zchar_input input = {.move = {0.0, 1.0}, .jump = true};
    struct zcm_state state;
    zcm_ground_plane(&ground);
    check(zcm_init(&state, NULL, (const double[]){0.0, 0.0, 0.0}, 0.0), "init overreach");
    for (unsigned tick = 0; tick < 16; ++tick) {
        check(zcm_step(&state, &input, &world, NULL, ZCM_DT), "overreach step");
        input.jump = false;
    }
    const zfootik_pose *leg = &state.leg[ZCM_LEFT];
    double error = fabs(leg->end.z - state.plant[ZCM_LEFT][2]);
    check(state.contact.foot[ZCM_LEFT].locked && leg->limited && error > 0.01,
          "moving jump pulls the solved ankle away from the retained plant");
    check(fabs(state.contact.foot[ZCM_LEFT].slip - error) < 1e-9,
          "slip reports horizontal ankle error during overreach");
    check(state.skate_total >= state.contact.foot_slip, "overreach accumulates slip");
}

static void test_scenarios(void)
{
    struct zcm_report report;
    struct zcm_check checks[32];
    unsigned count, i;
    zcm_scenarios_run(&report);
    check(report.ok, "scenarios complete");
    count = zcm_report_checks(&report, checks);
    for (i = 0; i < count; ++i) {
        char name[96];
        snprintf(name, sizeof name, "%s in [%g, %g] (got %.9g)", checks[i].name,
                 checks[i].lo, checks[i].hi, checks[i].value);
        check(checks[i].value >= checks[i].lo && checks[i].value <= checks[i].hi, name);
    }
    check(report.digest == ZCM_GOLDEN_DIGEST, "scenario digest matches the golden value");
    printf("%016" PRIx64 "\n", report.digest);
}

int main(void)
{
    test_rejects();
    test_idle_jump_turn();
    test_overreach_slip();
    test_scenarios();
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    return 0;
}
