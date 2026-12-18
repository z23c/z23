/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zplaytest selftest — record, serialize, replay, one assertion, one
 * profiler window. Prints a single ok line.
 */
#include "zplaytest/zplaytest.h"

#include <stdio.h>
#include <string.h>

struct score_world {
    int32_t score;
};

static void step_score(void *world, uint32_t tick, const struct zplaytest_input *in)
{
    struct score_world *w = world;
    (void)tick;
    if (in->buttons_mask & 1u)
        w->score += 1;
}

static bool read_score(const void *world, const char *name, int64_t *out)
{
    const struct score_world *w = world;
    if (strcmp(name, "score") != 0)
        return false;
    *out = w->score;
    return true;
}

static int tape_digest_matches(uint64_t *digest_out)
{
    struct zplaytest_frame frames[4];
    struct zplaytest_frame replay_store[4];
    struct zplaytest_tape tape;
    struct zplaytest_tape replay;
    if (!zplaytest_tape_init(&tape, frames, 4))
        return 0;
    if (!zplaytest_tape_init(&replay, replay_store, 4))
        return 0;
    struct zplaytest_frame in[] = {
        {0, 1u, {1, 0, 0, 0}},
        {1, 1u, {1, 0, 0, 0}},
        {2, 0u, {0, 0, 0, 0}},
    };
    for (int i = 0; i < 3; i++) {
        if (!zplaytest_tape_append(&tape, &in[i]))
            return 0;
    }
    unsigned char wire[128];
    size_t n = zplaytest_tape_serialize(&tape, wire, sizeof wire);
    if (!n)
        return 0;
    if (!zplaytest_tape_deserialize(&replay, wire, n))
        return 0;
    uint64_t a = 0;
    uint64_t b = 0;
    uint32_t state = 0;
    for (uint32_t i = 0; i < tape.count; i++) {
        state += tape.frames[i].buttons_mask;
        a = zplaytest_digest_step(a, tape.frames[i].tick, &state, sizeof state);
    }
    state = 0;
    struct zplaytest_frame got;
    while (zplaytest_tape_next(&replay, &got)) {
        state += got.buttons_mask;
        b = zplaytest_digest_step(b, got.tick, &state, sizeof state);
    }
    if (a == 0)
        return 0;
    if (a != b)
        return 0;
    *digest_out = a;
    return 1;
}

static int scenario_score_passes(void)
{
    struct zplaytest_keyframe key = {0, 2, 1u, {0, 0, 0, 0}};
    struct zplaytest_check chk = {2, ZPLAYTEST_ASSERT_EQ, "score", 3, 0};
    struct zplaytest_scenario scenario = {&key, 1, &chk, 1};
    struct score_world world = {0};
    struct zplaytest_report report;
    if (!zplaytest_scenario_run(&scenario, &world, step_score, read_score, 3,
                                &report))
        return 0;
    if (!report.passed)
        return 0;
    return world.score == 3;
}

static int profile_window_passes(uint32_t *p50_out, uint32_t *max_out)
{
    struct zprofile_sample samples[4];
    struct zprofile_ring ring;
    uint32_t scratch[4];
    struct zprofile_stats stats;
    if (!zprofile_ring_init(&ring, samples, 4))
        return 0;
    uint32_t us[] = {10, 30, 20, 40};
    for (int i = 0; i < 4; i++) {
        struct zprofile_sample s = {us[i], us[i], 0, 0, 1};
        if (!zprofile_ring_push(&ring, &s))
            return 0;
    }
    if (!zprofile_ring_stats(&ring, scratch, 4, 25, &stats))
        return 0;
    if (stats.p50_us != 20)
        return 0;
    if (stats.max_us != 40)
        return 0;
    if (stats.budget_exceeded != 2)
        return 0;
    *p50_out = stats.p50_us;
    *max_out = stats.max_us;
    return 1;
}

static bool observe(void *world, uint32_t tick, const struct zpt_action *action,
                    struct zpt_sample *sample)
{
    (void)world;
    (void)tick;
    sample->mass_kg = 1;
    sample->frame_ms = 16;
    sample->position = action->target;
    return true;
}

static bool qualify(void)
{
    const struct zpt_action move = {.op = ZPT_MOVE_TO, .ticks = 1, .target.x = 1};
    const struct zpt_limits limits = {1, 1, -5, 10, 5};
    struct zpt_sample trace[2];
    struct zpt_revision revisions[2];
    for (unsigned i = 0; i < 2; ++i) {
        struct zpt_run run;
        struct zpt_stats stats;
        float scratch;
        if (zpt_run_scenario(&move, 1, (struct zpt_vec){0}, &limits, observe, NULL,
                             &trace[i], 1, &run) ||
            zpt_budget(&trace[i], 1, &zpt_60fps, &scratch, 1, &stats))
            return false;
        revisions[i] = (struct zpt_revision){&trace[i], 1, stats.p99_ms, run.digest};
    }
    const struct zpt_tolerance exact = {.require_exact_digest = true};
    return zpt_compare(&revisions[0], &revisions[1], &exact) == ZPT_PASS;
}

static int selftest(void)
{
    uint64_t digest = 0;
    uint32_t p50 = 0;
    uint32_t max_us = 0;
    if (!tape_digest_matches(&digest))
        return 1;
    if (!scenario_score_passes() || !qualify())
        return 1;
    if (!profile_window_passes(&p50, &max_us))
        return 1;
    if (printf("ok: digest=%016llx p50=%u max=%u\n",
               (unsigned long long)digest, p50, max_us) < 0)
        return 1;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zplaytest selftest\n");
    return 2;
}
