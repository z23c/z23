/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "course.h"
#include <inttypes.h>
#include <stdio.h>

static const char *test_unsupported_vault(void)
{
    struct course_run run = {0};
    COURSE_CHECK(course_start(COURSE_VAULT, &run) == ZCONTRACT_OK);
    struct zcol_aabb boxes[sizeof(course_boxes) / sizeof(course_boxes[0])];
    memcpy(boxes, course_boxes, sizeof(course_boxes));
    boxes[0].max.x = 0.7f;
    struct zclimb_world unsupported = course_world;
    unsupported.boxes = boxes;
    struct zclimb_state state = {0};
    const struct zclimb_intent intent = {ZCLIMB_VAULT, {1, 0, 0}};
    unsigned char state_before[sizeof(state)], pose_before[sizeof(run.pose)];
    memcpy(state_before, &state, sizeof(state));
    memcpy(pose_before, &run.pose, sizeof(run.pose));
    COURSE_CHECK(zclimb_begin(&state, &unsupported, &run.character, &intent, &run.pose)
                 == ZCONTRACT_DENIED);
    COURSE_CHECK(memcmp(state_before, &state, sizeof(state)) == 0);
    COURSE_CHECK(memcmp(pose_before, &run.pose, sizeof(run.pose)) == 0);
    return NULL;
}

static const char *test_rejected_tick(void)
{
    struct course_run run = {0};
    COURSE_CHECK(course_start(COURSE_VAULT, &run) == ZCONTRACT_OK);
    unsigned char state_before[sizeof(run.state)], pose_before[sizeof(run.pose)];
    memcpy(state_before, &run.state, sizeof(run.state));
    memcpy(pose_before, &run.pose, sizeof(run.pose));
    const struct zclimb_input input = {1, 1, false};
    COURSE_CHECK(zclimb_tick(&run.state, &course_world, &input, NAN, &run.pose) != ZCONTRACT_OK);
    struct zclimb_world invalid = course_world;
    invalid.boxes = NULL;
    COURSE_CHECK(zclimb_tick(&run.state, &invalid, &input, 0.25, &run.pose) != ZCONTRACT_OK);
    COURSE_CHECK(memcmp(state_before, &run.state, sizeof(run.state)) == 0);
    COURSE_CHECK(memcmp(pose_before, &run.pose, sizeof(run.pose)) == 0);
    return NULL;
}

static const char *test_collapsed_rungs(void)
{
    struct course_run run = {0};
    COURSE_CHECK(course_start(COURSE_LADDER, &run) == ZCONTRACT_OK);
    struct zclimb_ladder ladder = course_ladder;
    ladder.rung_spacing = 1e-9f;
    struct zclimb_world invalid = course_world;
    invalid.ladders = &ladder;
    struct zclimb_state state = {0};
    const struct zclimb_intent intent = {ZCLIMB_LADDER, {1, 0, 0}};
    unsigned char state_before[sizeof(state)], pose_before[sizeof(run.pose)];
    memcpy(state_before, &state, sizeof(state));
    memcpy(pose_before, &run.pose, sizeof(run.pose));
    COURSE_CHECK(zclimb_begin(&state, &invalid, &run.character, &intent, &run.pose)
                 == ZCONTRACT_INVALID_ARG);
    COURSE_CHECK(memcmp(state_before, &state, sizeof(state)) == 0);
    COURSE_CHECK(memcmp(pose_before, &run.pose, sizeof(run.pose)) == 0);
    return NULL;
}

static const char *test_sub_ulp_motion(void)
{
    struct course_run run = {0};
    COURSE_CHECK(course_start(COURSE_VAULT, &run) == ZCONTRACT_OK);
    struct zcol_aabb boxes[sizeof(course_boxes) / sizeof(course_boxes[0])];
    memcpy(boxes, course_boxes, sizeof(course_boxes));
    const float offset = 100000;
    for (size_t i = 0; i < course_world.box_count; ++i) {
        boxes[i].min.x += offset;
        boxes[i].max.x += offset;
    }
    struct zclimb_world distant = course_world;
    distant.boxes = boxes;
    run.character.position[0] += offset;
    struct zclimb_state state = {0};
    const struct zclimb_intent intent = {ZCLIMB_VAULT, {1, 0, 0}};
    COURSE_CHECK(zclimb_begin(&state, &distant, &run.character, &intent, &run.pose)
                 == ZCONTRACT_OK);
    const float start = run.pose.bottom.x;
    const struct zclimb_input input = {1, 1, false};
    for (unsigned tick = 0; tick < 16; ++tick) {
        COURSE_CHECK(zclimb_tick(&state, &distant, &input, 0.001, &run.pose) == ZCONTRACT_OK);
    }
    COURSE_CHECK(run.pose.phase == ZCLIMB_APPROACH && run.pose.bottom.x > start);
    return NULL;
}

static const char *test_appearing_blocker(void)
{
    struct course_run run = {0};
    COURSE_CHECK(course_start(COURSE_VAULT, &run) == ZCONTRACT_OK);
    struct zcol_aabb boxes[sizeof(course_boxes) / sizeof(course_boxes[0]) + 1];
    memcpy(boxes, course_boxes, sizeof(course_boxes));
    boxes[course_world.box_count] =
        (struct zcol_aabb){{-0.9f, 1.8f, -8.9f}, {-0.1f, 1.81f, -7.1f}};
    struct zclimb_world blocked = course_world;
    blocked.boxes = boxes;
    ++blocked.box_count;

    const struct zclimb_input input = {1, 1, false};
    for (unsigned tick = 0; tick < 120; ++tick) {
        unsigned char state_before[sizeof(run.state)], pose_before[sizeof(run.pose)];
        memcpy(state_before, &run.state, sizeof(run.state));
        memcpy(pose_before, &run.pose, sizeof(run.pose));
        const enum zcontract_err result =
            zclimb_tick(&run.state, &blocked, &input, 0.25, &run.pose);
        if (result == ZCONTRACT_DENIED) {
            COURSE_CHECK(memcmp(state_before, &run.state, sizeof(run.state)) == 0);
            COURSE_CHECK(memcmp(pose_before, &run.pose, sizeof(run.pose)) == 0);
            COURSE_CHECK(zclimb_tick(&run.state, &course_world, &input, 0.25, &run.pose)
                         == ZCONTRACT_OK);
            return NULL;
        }
        COURSE_CHECK(result == ZCONTRACT_OK && run.pose.phase != ZCLIMB_RELEASE);
    }
    return "appearing blocker failed to stop the vault";
}

static const char *test_resume_fall(void)
{
    struct course_run run = {0};
    uint64_t digest = UINT64_C(14695981039346656037);
    COURSE_CHECK(course_start(COURSE_DROP, &run) == ZCONTRACT_OK);
    const char *failure = course_up(&run, &digest, true);
    if (failure) return failure;

    struct zchar_aabb boxes[sizeof(course_boxes) / sizeof(course_boxes[0])];
    for (size_t i = 0; i < course_world.box_count; ++i) {
        const struct zcol_aabb box = course_boxes[i];
        boxes[i] = (struct zchar_aabb){
            {box.min.x, box.min.y, box.min.z}, {box.max.x, box.max.y, box.max.z}
        };
    }
    const struct zchar_world world = {.aabbs = boxes, .aabb_count = course_world.box_count};
    const struct zchar_input idle = {0};
    COURSE_CHECK(zchar_step(&run.character, &idle, &world, 1.0 / 60));
    COURSE_CHECK(run.character.state == ZCHAR_FALL && !run.character.grounded);
    COURSE_CHECK(run.character.position[1] < run.pose.bottom.y);
    return NULL;
}

static const char *test_ladder_exit_blocked(void)
{
    struct course_run run = {0};
    COURSE_CHECK(course_start(COURSE_LADDER, &run) == ZCONTRACT_OK);
    struct zcol_aabb boxes[sizeof(course_boxes) / sizeof(course_boxes[0]) + 1];
    memcpy(boxes, course_boxes, sizeof(course_boxes));
    boxes[course_world.box_count] = (struct zcol_aabb){{0, 5, 3}, {2, 6, 5}};
    struct zclimb_world blocked = course_world;
    blocked.boxes = boxes;
    ++blocked.box_count;
    const struct zclimb_input up = {1, 1, false};
    const struct zclimb_input down = {-1, 1, false};
    for (unsigned tick = 0; tick < 120; ++tick) {
        unsigned char state_before[sizeof(run.state)], pose_before[sizeof(run.pose)];
        memcpy(state_before, &run.state, sizeof(run.state));
        memcpy(pose_before, &run.pose, sizeof(run.pose));
        const enum zcontract_err result =
            zclimb_tick(&run.state, &blocked, &up, 0.25, &run.pose);
        if (result == ZCONTRACT_DENIED) {
            COURSE_CHECK(memcmp(state_before, &run.state, sizeof(run.state)) == 0);
            COURSE_CHECK(memcmp(pose_before, &run.pose, sizeof(run.pose)) == 0);
            COURSE_CHECK(run.pose.phase == ZCLIMB_TRAVERSE && run.pose.bottom.y > 3.5f);
            const float y = run.pose.bottom.y;
            COURSE_CHECK(zclimb_tick(&run.state, &blocked, &down, 0.25, &run.pose)
                         == ZCONTRACT_OK);
            COURSE_CHECK(run.pose.phase == ZCLIMB_TRAVERSE && run.pose.bottom.y < y);
            return NULL;
        }
        COURSE_CHECK(result == ZCONTRACT_OK && run.pose.phase != ZCLIMB_RELEASE);
    }
    return "blocked ladder exit failed to keep the climber attached";
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    for (enum course_case which = 0; which < COURSE_COUNT; ++which) {
        const char *failure = course_case_run(which, &digest);
        if (failure) {
            fprintf(stderr, "%s failed (%s)\n", course_names[which], failure);
            return 1;
        }
    }
    const char *failure = test_unsupported_vault();
    if (!failure) failure = test_rejected_tick();
    if (!failure) failure = test_collapsed_rungs();
    if (!failure) failure = test_sub_ulp_motion();
    if (!failure) failure = test_appearing_blocker();
    if (!failure) failure = test_resume_fall();
    if (!failure) failure = test_ladder_exit_blocked();
    if (failure) {
        fprintf(stderr, "%s\n", failure);
        return 1;
    }
    const uint64_t golden = UINT64_C(0x8e5d7268edb37469);
    if (digest != golden) {
        fprintf(stderr, "Course digest %016" PRIx64 ", expected %016" PRIx64 "\n",
                digest, golden);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
