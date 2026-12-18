/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcompute/zcompute.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const zcomp_worker workers[] = {
        {.caps = ZCOMP_CAP_CPU_X86, .cores = 1, .ram_mib = 8192, .is_local = true},
        {.caps = ZCOMP_CAP_CPU_ARM64, .cores = 16, .ram_mib = 16384,
         .link_mbps = 100, .rtt_us = 500, .thermal_pct = 10},
        {.caps = ZCOMP_CAP_GPU_COMPUTE, .cores = 64, .ram_mib = 32768,
         .vram_mib = 8192, .link_mbps = 1000, .rtt_us = 800}
    };
    const char *names[] = {"shader", "mesh", "simulation", "build", "render", "pack"};
    zcomp_job jobs[] = {
        {.job_id = 1, .allowed_workers = 3, .estimated_local_us = 90, .input_bytes = 128},
        {.job_id = 2, .allowed_workers = 3, .estimated_local_us = 900000, .input_bytes = 50000,
         .output_bytes = 20000, .min_ram_mib = 4096},
        {.job_id = 3, .allowed_workers = 7, .estimated_local_us = 4000000, .input_bytes = 20000,
         .output_bytes = 8000, .dep_ids = {2}, .dep_count = 1},
        {.job_id = 4, .allowed_workers = 3, .estimated_local_us = 60000, .dep_ids = {1}, .dep_count = 1},
        {.job_id = 5, .allowed_workers = 7, .required_caps = ZCOMP_CAP_GPU_COMPUTE,
         .min_vram_mib = 4096, .estimated_local_us = 8000000, .input_bytes = 8000,
         .output_bytes = 300000, .dep_ids = {3, 4}, .dep_count = 2},
        {.job_id = 6, .allowed_workers = 3, .estimated_local_us = 5000, .input_bytes = 300000,
         .dep_ids = {5}, .dep_count = 1}
    };
    for (size_t i = 0; i < 6; ++i)
        jobs[i].input_digest = zcomp_digest(names[i], strlen(names[i]));
    zcomp_result slots[2];
    zcomp_cache cache = {.slots = slots, .capacity = 2};
    zcomp_plan plan = {.workers = workers, .worker_count = 3, .jobs = jobs, .job_count = 6,
                       .toolchain_digest = zcomp_digest("sdk1", 4), .cache = &cache};
    zcomp_result build = {jobs[3].input_digest, plan.toolchain_digest,
                          zcomp_digest("binary", 6), jobs[3].estimated_local_us};
    if (!zcomp_cache_put(&cache, build) || !zcomp_assign(&plan))
        return 1;
    const size_t expected[] = {0, 1, 2, SIZE_MAX, 2, 0};
    for (size_t i = 0; i < 6; ++i)
        if (plan.placements[i].worker != expected[i])
            return 1;
    char json[1024];
    size_t n = zcomp_plan_json(&plan, json, sizeof json);
    if (!n)
        return 1;
    puts(json);
    printf("fnv1a64=%016" PRIx64 "\n", zcomp_digest(json, n));
    return 0;
}
