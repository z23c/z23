/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zplaybench/zplaybench.h"

#include <inttypes.h>
#include <stdio.h>

struct world {
    uint64_t state;
};

static bool step(void *context, uint32_t tick, int32_t command, uint64_t *state)
{
    struct world *world = context;
    world->state = world->state * UINT64_C(1099511628211) +
                   (uint32_t)command + tick + 1;
    *state = world->state;
    return true;
}

int main(void)
{
    enum { TICKS = 16 };
    struct zpb_tick ticks[TICKS];
    for (unsigned i = 0; i < TICKS; ++i) {
        ticks[i] = (struct zpb_tick){
            .cpu_us = 7800 + i % 4 * 125,
            .gpu_us = 8100 + i % 3 * 100,
            .vram_bytes = UINT64_C(31457280) + i * 4096,
            .ram_bytes = UINT64_C(134217728),
            .physics_substeps = 2,
            .command = (int32_t)(i % 5) - 2
        };
    }
    struct zpb_scenario scenario = {"steady_walk", ticks, TICKS};
    struct zpb_profile profile;
    struct zpb_frame baseline_frames[TICKS], candidate_frames[TICKS];
    uint64_t baseline_scratch[2 * TICKS], candidate_scratch[2 * TICKS];
    struct zpb_storage baseline_storage = {
        baseline_frames, TICKS, baseline_scratch, 2 * TICKS
    };
    struct zpb_storage candidate_storage = {
        candidate_frames, TICKS, candidate_scratch, 2 * TICKS
    };
    struct world baseline_world = {0}, candidate_world = {0};
    struct zpb_run baseline, candidate;
    if (!zplaybench_profile_hz(&profile, "qualification_60", 60) ||
        !zplaybench_run(&scenario, &profile, &baseline_storage,
                        &baseline_world, step, &baseline) ||
        !zplaybench_run(&scenario, &profile, &candidate_storage,
                        &candidate_world, step, &candidate))
        return 1;
    struct zpb_gates gates = {
        .p95_budget_us = profile.budget_us,
        .max_vram_bytes = UINT64_C(33554432),
        .p95_tolerance_us = 250,
        .vram_tolerance_bytes = 4096,
        .ram_tolerance_bytes = 4096,
        .hitch_tolerance = 0
    };
    struct zpb_verdict verdict;
    if (!zplaybench_compare(&baseline, &candidate, &gates, &verdict))
        return 1;
    printf("profile=%s budget_us=%" PRIu64 " frames=%zu p95_us=%" PRIu64
           " jitter_milli_us=%" PRIu64 " state=%016" PRIx64
           " report=%016" PRIx64 "\n",
           baseline.profile, baseline.budget_us, baseline.frame_count,
           baseline.frame.p95_us, baseline.frame.jitter_stddev_milli_us,
           baseline.state_digest, baseline.report_digest);
    printf("verdict=%s reasons=%zu digest=%016" PRIx64 "\n",
           zplaybench_verdict_name(verdict.level), verdict.reason_count,
           verdict.digest);
    return verdict.level == ZPB_PASS ? 0 : 1;
}
