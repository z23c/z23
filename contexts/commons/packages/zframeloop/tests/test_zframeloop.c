/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zframeloop/zframeloop.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct world {
    uint64_t committed;
    uint64_t cpu;
    uint64_t gpu;
    uint64_t fail_tick;
    unsigned log[64];
    unsigned log_count;
    unsigned alerts[6];
    enum zframeloop_stage fail_stage;
};

static bool stage(void *user, const struct zframeloop_stage_info *info,
                  struct zframeloop_measurement *measurement)
{
    struct world *world = user;
    assert(info && measurement);
    assert(info->stage < ZFRAMELOOP_STAGE_COUNT);
    assert(info->alpha_num < info->alpha_den);
    assert(info->fixed_dt_ns == info->alpha_den);
    assert(world->log_count < 64u);
    world->log[world->log_count++] = (unsigned)info->stage;
    measurement->cpu_us = world->cpu;
    measurement->gpu_us = world->gpu;
    bool fail = info->stage == world->fail_stage &&
        (world->fail_tick == UINT64_MAX || info->tick == world->fail_tick);
    if (info->stage == ZFRAMELOOP_WORLD_TX && !fail)
        ++world->committed;
    return !fail;
}

static void alert(void *user, enum zframeloop_stage stage,
                  enum zframeloop_alert kind, uint64_t observed,
                  uint64_t threshold)
{
    struct world *world = user;
    assert(stage <= ZFRAMELOOP_STAGE_NONE);
    assert((unsigned)kind < 6u);
    assert(kind == ZFRAMELOOP_ALERT_QUALITY_DOWN || observed >= threshold);
    ++world->alerts[kind];
}

static void configure(struct zframeloop_config *config, struct world *world,
                      uint64_t dt, uint32_t catchup)
{
    zframeloop_config_default(config);
    config->fixed_dt_ns = dt;
    config->max_catchup_steps = catchup;
    config->user = world;
    config->alert = alert;
    for (unsigned i = 0; i < ZFRAMELOOP_STAGE_COUNT; ++i)
        config->stages[i] = stage;
}

static void setup(struct zframeloop *loop, struct world *world,
                  uint64_t dt, uint32_t catchup)
{
    struct zframeloop_config config;
    memset(world, 0, sizeof *world);
    world->fail_stage = ZFRAMELOOP_STAGE_NONE;
    configure(&config, world, dt, catchup);
    assert(zframeloop_init(loop, &config));
}

static void test_initialization(void)
{
    struct zframeloop loop;
    struct zframeloop_config config;
    zframeloop_config_default(NULL);
    zframeloop_config_default(&config);
    assert(!zframeloop_init(NULL, &config));
    assert(!zframeloop_init(&loop, NULL));
    config.fixed_dt_ns = 0;
    assert(!zframeloop_init(&loop, &config));
    zframeloop_config_default(&config);
    config.max_catchup_steps = 0;
    assert(!zframeloop_init(&loop, &config));
    zframeloop_config_default(&config);
    config.history_size = ZFRAMELOOP_HISTORY_CAP + 1u;
    assert(!zframeloop_init(&loop, &config));
    zframeloop_config_default(&config);
    config.recovery_permille = 1000u;
    assert(!zframeloop_init(&loop, &config));
    zframeloop_config_default(&config);
    config.initial_tier = 4u;
    assert(!zframeloop_init(&loop, &config));
    memset(&loop, 0, sizeof loop);
    zframeloop_config_default(&loop.config);
    assert(zframeloop_init(&loop, &loop.config));
    assert(loop.alpha_num == 0 && loop.alpha_den == loop.config.fixed_dt_ns);
    assert(zframeloop_digest(NULL) == 0);
}

static void test_fixed_steps_and_clamp(void)
{
    struct zframeloop loop;
    struct world world;
    setup(&loop, &world, 10, 32);
    const uint64_t deltas[] = {1, 9, 10, 15, 25, 7, 33};
    uint64_t accumulator = 0;
    uint64_t total_ticks = 0;
    for (unsigned i = 0; i < sizeof deltas / sizeof deltas[0]; ++i) {
        accumulator += deltas[i];
        uint32_t expected = (uint32_t)(accumulator / 10);
        accumulator %= 10;
        struct zframeloop_result result = zframeloop_frame(&loop, deltas[i]);
        assert(result.status == ZFRAMELOOP_OK);
        assert(result.ticks == expected);
        total_ticks += expected;
        assert(loop.tick == total_ticks);
        assert(loop.accumulator_ns == accumulator);
        assert(loop.alpha_num == accumulator && loop.alpha_den == 10);
    }
    setup(&loop, &world, 10, 4);
    struct zframeloop_result result = zframeloop_frame(&loop, UINT64_MAX);
    uint64_t available = UINT64_MAX / 10u;
    assert(result.status == ZFRAMELOOP_CLAMPED);
    assert(result.ticks == 4 && loop.tick == 4);
    assert(result.dropped_ticks == available - 4u);
    assert(loop.dropped_ns == (available - 4u) * 10u);
    assert(loop.accumulator_ns == UINT64_MAX % 10u);
    assert(loop.alpha_num == 5 && loop.alpha_den == 10);
    result = zframeloop_frame(&loop, 5);
    assert(result.ticks == 1 && loop.alpha_num == 0);
}

static void test_exact_alpha(void)
{
    struct zframeloop loop;
    struct world world;
    setup(&loop, &world, UINT64_MAX, 2);
    struct zframeloop_result result = zframeloop_frame(&loop, UINT64_MAX - 1u);
    assert(result.status == ZFRAMELOOP_OK && result.ticks == 0);
    assert(loop.alpha_num == UINT64_MAX - 1u);
    assert(loop.alpha_den == UINT64_MAX);
    assert(loop.alpha_num < loop.alpha_den);
    result = zframeloop_frame(&loop, 1);
    assert(result.ticks == 1 && loop.tick == 1);
    assert(loop.alpha_num == 0 && loop.alpha_den == UINT64_MAX);
}

static void test_order_and_failure(void)
{
    struct zframeloop loop;
    struct world world;
    setup(&loop, &world, 10, 4);
    struct zframeloop_result result = zframeloop_frame(&loop, 25);
    const unsigned expected[] = {0, 1, 2, 3, 0, 1, 2, 3, 4, 5};
    assert(result.ticks == 2 && world.committed == 2);
    assert(world.log_count == sizeof expected / sizeof expected[0]);
    for (unsigned i = 0; i < world.log_count; ++i)
        assert(world.log[i] == expected[i]);
    setup(&loop, &world, 10, 4);
    world.fail_stage = ZFRAMELOOP_ANIMATION;
    world.fail_tick = 1;
    result = zframeloop_frame(&loop, 20);
    const unsigned aborted[] = {0, 1, 2, 3, 0, 1, 2};
    assert(result.status == ZFRAMELOOP_STAGE_FAILED);
    assert(result.failed_stage == ZFRAMELOOP_ANIMATION);
    assert(result.ticks == 1 && loop.tick == 1 && world.committed == 1);
    assert(result.dropped_ticks == 1);
    assert(world.log_count == sizeof aborted / sizeof aborted[0]);
    for (unsigned i = 0; i < world.log_count; ++i)
        assert(world.log[i] == aborted[i]);
    setup(&loop, &world, 10, 4);
    world.fail_stage = ZFRAMELOOP_RENDER;
    world.fail_tick = UINT64_MAX;
    result = zframeloop_frame(&loop, 10);
    assert(result.failed_stage == ZFRAMELOOP_RENDER);
    assert(result.ticks == 1 && loop.tick == 1 && world.committed == 1);
    assert(world.log[world.log_count - 1] == ZFRAMELOOP_RENDER);
}

static void test_budgets_and_saturation(void)
{
    struct zframeloop loop;
    struct world world;
    struct zframeloop_config config;
    memset(&world, 0, sizeof world);
    world.fail_stage = ZFRAMELOOP_STAGE_NONE;
    world.cpu = 3;
    world.gpu = 4;
    configure(&config, &world, 10, 2);
    config.stage_budget[ZFRAMELOOP_INPUT].cpu_us = 2;
    config.stage_budget[ZFRAMELOOP_RENDER].gpu_us = 3;
    assert(zframeloop_init(&loop, &config));
    struct zframeloop_result result = zframeloop_frame(&loop, 20);
    assert(result.ticks == 2 && loop.last_frame.stage_calls == 10);
    assert(loop.last_frame.cpu_us == 30 && loop.last_frame.gpu_us == 40);
    assert(loop.stages[ZFRAMELOOP_INPUT].calls == 2);
    assert(loop.stages[ZFRAMELOOP_INPUT].cpu_us == 6);
    assert(loop.stages[ZFRAMELOOP_INPUT].cpu_overruns == 2);
    assert(loop.stages[ZFRAMELOOP_RENDER].gpu_overruns == 1);
    assert(world.alerts[ZFRAMELOOP_ALERT_STAGE_CPU] == 2);
    assert(world.alerts[ZFRAMELOOP_ALERT_STAGE_GPU] == 1);
    setup(&loop, &world, 10, 2);
    world.cpu = world.gpu = UINT64_MAX;
    assert(zframeloop_frame(&loop, 20).ticks == 2);
    assert(loop.last_frame.cpu_us == UINT64_MAX);
    assert(loop.last_frame.gpu_us == UINT64_MAX);
    assert(loop.stages[ZFRAMELOOP_INPUT].cpu_us == UINT64_MAX);
}

static void run_frames(struct zframeloop *loop, unsigned count)
{
    for (unsigned i = 0; i < count; ++i)
        assert(zframeloop_frame(loop, 0).status == ZFRAMELOOP_OK);
}

static void test_quality_hysteresis(void)
{
    struct zframeloop loop;
    struct world world;
    struct zframeloop_config config;
    memset(&world, 0, sizeof world);
    world.fail_stage = ZFRAMELOOP_STAGE_NONE;
    world.cpu = 60;
    configure(&config, &world, 10, 2);
    config.frame_cpu_budget_us = 100;
    config.history_size = 4;
    config.down_after = 2;
    config.up_after = 3;
    config.recovery_permille = 500;
    config.min_tier = 0;
    config.max_tier = 4;
    config.initial_tier = 3;
    assert(zframeloop_init(&loop, &config));
    run_frames(&loop, 4);
    assert(loop.quality_tier == 3 && loop.p95_cpu_us == 120);
    run_frames(&loop, 1);
    assert(loop.quality_tier == 2);
    assert(world.alerts[ZFRAMELOOP_ALERT_QUALITY_DOWN] == 1);
    world.cpu = 30;
    run_frames(&loop, 6);
    assert(loop.quality_tier == 2 && loop.p95_cpu_us == 60);
    world.cpu = 20;
    run_frames(&loop, 5);
    assert(loop.quality_tier == 2);
    run_frames(&loop, 1);
    assert(loop.quality_tier == 3 && loop.p95_cpu_us == 40);
    assert(world.alerts[ZFRAMELOOP_ALERT_QUALITY_UP] == 1);

    config.frame_cpu_budget_us = config.frame_gpu_budget_us = 0;
    assert(zframeloop_init(&loop, &config));
    run_frames(&loop, config.history_size + config.up_after);
    assert(loop.quality_tier == config.initial_tier);
    assert(loop.recovery_streak == 0);
}

static void test_budget_crossing_digest(void)
{
    struct zframeloop a, b;
    struct world light = {.fail_stage = ZFRAMELOOP_STAGE_NONE, .cpu = 1, .gpu = 1};
    struct world heavy = light;
    struct zframeloop_config config;
    configure(&config, &light, 10, 2);
    config.frame_cpu_budget_us = config.frame_gpu_budget_us = 100;
    config.history_size = config.down_after = config.up_after = 1;
    config.initial_tier = config.max_tier = 3;
    assert(zframeloop_init(&a, &config));
    config.user = &heavy;
    assert(zframeloop_init(&b, &config));

    const uint64_t deltas[] = {10, 15, 5};
    const uint32_t tiers[] = {2, 1, 2};
    for (unsigned i = 0; i < sizeof deltas / sizeof deltas[0]; ++i) {
        heavy.cpu = i == 0 ? 20 : 1;
        heavy.gpu = i == 1 ? 20 : 1;
        assert(zframeloop_frame(&a, deltas[i]).status == ZFRAMELOOP_OK);
        assert(zframeloop_frame(&b, deltas[i]).status == ZFRAMELOOP_OK);
        assert(a.quality_tier == 3);
        assert(b.quality_tier == tiers[i]);
        assert(zframeloop_digest(&a) == zframeloop_digest(&b));
    }
}

static void test_invalid_and_overflow(void)
{
    struct zframeloop loop;
    struct world world;
    struct zframeloop_result result = zframeloop_frame(NULL, 1);
    assert(result.status == ZFRAMELOOP_INVALID);
    memset(&loop, 0, sizeof loop);
    assert(zframeloop_frame(&loop, 1).status == ZFRAMELOOP_INVALID);
    setup(&loop, &world, 10, 4);
    loop.tick = UINT64_MAX;
    uint64_t digest = loop.digest;
    result = zframeloop_frame(&loop, 10);
    assert(result.status == ZFRAMELOOP_OVERFLOW);
    assert(loop.tick == UINT64_MAX && loop.digest == digest);
    setup(&loop, &world, 10, 4);
    loop.frames = UINT64_MAX;
    digest = loop.digest;
    result = zframeloop_frame(&loop, 0);
    assert(result.status == ZFRAMELOOP_OVERFLOW && loop.digest == digest);
    setup(&loop, &world, 10, 1);
    loop.dropped_ns = UINT64_MAX;
    assert(zframeloop_frame(&loop, 25).status == ZFRAMELOOP_CLAMPED);
    assert(loop.dropped_ns == UINT64_MAX);
}

static uint64_t deterministic_run(const uint64_t *deltas, unsigned count,
                                  uint64_t cpu)
{
    struct zframeloop loop;
    struct world world;
    setup(&loop, &world, 10, 4);
    world.cpu = cpu;
    world.gpu = 7;
    for (unsigned i = 0; i < count; ++i)
        assert(zframeloop_frame(&loop, deltas[i]).status != ZFRAMELOOP_STAGE_FAILED);
    return loop.digest;
}

static uint64_t test_digest(void)
{
    const uint64_t deltas[] = {3, 17, 8, 24, 1};
    const uint64_t changed[] = {4, 16, 8, 24, 1};
    unsigned count = sizeof deltas / sizeof deltas[0];
    uint64_t digest = deterministic_run(deltas, count, 2);
    assert(digest == deterministic_run(deltas, count, 2));
    assert(digest == deterministic_run(deltas, count, 99));
    assert(digest != deterministic_run(changed, count, 2));
    if (digest != UINT64_C(0xf1744c8d814f5fdc))
        fprintf(stderr, "digest regression: %016" PRIx64 "\n", digest);
    assert(digest == UINT64_C(0xf1744c8d814f5fdc));
    return digest;
}

int main(void)
{
    test_initialization();
    test_fixed_steps_and_clamp();
    test_exact_alpha();
    test_order_and_failure();
    test_budgets_and_saturation();
    test_quality_hysteresis();
    test_budget_crossing_digest();
    test_invalid_and_overflow();
    uint64_t digest = test_digest();
    printf("zframeloop tests passed; digest=%016" PRIx64 "\n", digest);
    return 0;
}
