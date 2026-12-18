/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zframeloop/zframeloop.h"
#include <inttypes.h>
#include <stdio.h>

static bool run_stage(void *user, const struct zframeloop_stage_info *info,
                      struct zframeloop_measurement *measurement)
{
    uint64_t *world = user;
    if (info->stage == ZFRAMELOOP_WORLD_TX)
        *world += info->quality_tier + 1u;
    measurement->cpu_us = 40 + info->stage;
    measurement->gpu_us = info->stage == ZFRAMELOOP_RENDER ? 90 : 0;
    return true;
}

int main(void)
{
    struct zframeloop_config config;
    struct zframeloop loop;
    uint64_t world = 0;
    zframeloop_config_default(&config);
    config.fixed_dt_ns = UINT64_C(1000000);
    config.max_catchup_steps = 4;
    config.frame_cpu_budget_us = 300;
    config.frame_gpu_budget_us = 120;
    config.history_size = 4;
    config.user = &world;
    for (unsigned i = 0; i < ZFRAMELOOP_STAGE_COUNT; ++i)
        config.stages[i] = run_stage;
    if (!zframeloop_init(&loop, &config))
        return 1;
    const uint64_t deltas[] = {500000, 1500000, 4200000, 250000};
    for (unsigned i = 0; i < sizeof deltas / sizeof deltas[0]; ++i) {
        struct zframeloop_result result = zframeloop_frame(&loop, deltas[i]);
        if (result.status == ZFRAMELOOP_STAGE_FAILED ||
            result.status == ZFRAMELOOP_INVALID ||
            result.status == ZFRAMELOOP_OVERFLOW)
            return 2;
    }
    printf("ticks=%" PRIu64 " world=%" PRIu64 " alpha=%" PRIu64 "/%" PRIu64
           " tier=%" PRIu32 " digest=%016" PRIx64 "\n",
           loop.tick, world, loop.alpha_num, loop.alpha_den,
           loop.quality_tier, loop.digest);
    return 0;
}
