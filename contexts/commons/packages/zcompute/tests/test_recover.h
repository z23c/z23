/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef TEST_RECOVER_H
#define TEST_RECOVER_H

#include "zcompute/zcompute.h"
#include <assert.h>
#include <string.h>

typedef struct {
    zcomp_worker workers[4];
    zcomp_job jobs[8];
    zcomp_result slots[1];
    zcomp_cache cache;
    zcomp_plan plan;
} recover_fixture;

static void recover_init(recover_fixture *f)
{
    *f = (recover_fixture){0};
    f->workers[0] = (zcomp_worker){.caps = ZCOMP_CAP_CPU_X86, .cores = 4,
        .ram_mib = 16384, .link_mbps = 10000, .is_local = true};
    f->workers[1] = (zcomp_worker){.caps = ZCOMP_CAP_CPU_X86 | ZCOMP_CAP_GPU_COMPUTE,
        .cores = 32, .ram_mib = 32768, .vram_mib = 8192,
        .link_mbps = 10000, .rtt_us = 20};
    f->workers[2] = (zcomp_worker){.caps = ZCOMP_CAP_CPU_X86, .cores = 32,
        .ram_mib = 65536, .link_mbps = 10000, .rtt_us = 30};
    f->workers[3] = (zcomp_worker){.caps = ZCOMP_CAP_CPU_X86 | ZCOMP_CAP_MEDIA,
        .cores = 8, .ram_mib = 16384, .link_mbps = 10000, .rtt_us = 40};
    static const uint64_t cost[8] = {4000, 8000, 16000, 32000, 64000, 128000, 256000, 1000};
    for (size_t i = 0; i < 8; ++i) {
        f->jobs[i].job_id = (uint32_t)i + 1;
        f->jobs[i].allowed_workers = UINT64_C(15);
        f->jobs[i].input_bytes = 1000;
        f->jobs[i].output_bytes = 500;
        f->jobs[i].estimated_local_us = cost[i];
        f->jobs[i].min_ram_mib = 1024;
        f->jobs[i].input_digest = 100 + i;
    }
    f->jobs[0].allowed_workers = 1;
    f->jobs[0].required_caps = ZCOMP_CAP_CPU_X86;
    f->jobs[1].allowed_workers = 8;
    f->jobs[1].required_caps = ZCOMP_CAP_MEDIA;
    f->jobs[1].dep_ids[0] = 1;
    f->jobs[1].dep_count = 1;
    f->jobs[2].allowed_workers = 2;
    f->jobs[2].required_caps = ZCOMP_CAP_GPU_COMPUTE;
    f->jobs[2].min_vram_mib = 4096;
    f->jobs[2].dep_ids[0] = 1;
    f->jobs[2].dep_count = 1;
    f->jobs[3].dep_ids[0] = 2;
    f->jobs[3].dep_ids[1] = 3;
    f->jobs[3].dep_count = 2;
    f->jobs[4].dep_ids[0] = 3;
    f->jobs[4].dep_count = 1;
    f->jobs[5].dep_ids[0] = 4;
    f->jobs[5].dep_ids[1] = 5;
    f->jobs[5].dep_count = 2;
    f->jobs[6].dep_ids[0] = 4;
    f->jobs[6].dep_count = 1;
    f->jobs[7].dep_ids[0] = 6;
    f->jobs[7].dep_ids[1] = 7;
    f->jobs[7].dep_count = 2;
    f->cache = (zcomp_cache){.slots = f->slots, .capacity = 1};
    f->plan = (zcomp_plan){.workers = f->workers, .worker_count = 4,
        .jobs = f->jobs, .job_count = 8, .toolchain_digest = 900, .cache = &f->cache};
    assert(zcomp_assign(&f->plan));
    const size_t initial[8] = {0, 3, 1, 1, 1, 1, 1, 1};
    for (size_t i = 0; i < 8; ++i)
        assert(f->plan.placements[i].worker == initial[i]);
    for (size_t i = 0; i < 3; ++i)
        f->plan.placements[i].output_digest = UINT64_C(0x1000) + i;
    assert(zcomp_cache_put(&f->cache,
        (zcomp_result){107, 900, UINT64_C(0x777), 77}));
}

static void recovery_disconnect(void)
{
    recover_fixture f;
    recover_init(&f);
    zcomp_placement completed[3];
    memcpy(completed, f.plan.placements, sizeof completed);
    zcomp_replan_result result;
    assert(zcomp_replan_after_disconnect(&f.plan, 7, 2, &result));
    assert(result.preserved_completed == 3 && result.reassigned_jobs == 4);
    assert(result.cache_hits == 1 && result.unschedulable_jobs == 0);
    assert(result.new_makespan_us == 15128);
    assert(!memcmp(completed, f.plan.placements, sizeof completed));
    for (size_t i = 3; i < 7; ++i)
        assert(f.plan.placements[i].worker == 2);
    assert(f.plan.placements[2].worker == 1);
    assert(f.plan.placements[7].worker == SIZE_MAX);
    assert(f.plan.placements[7].output_digest == UINT64_C(0x777));
    assert(result.digest == UINT64_C(0x83eae95e687feac7));
    zcomp_replan_result again;
    assert(zcomp_replan_after_disconnect(&f.plan, 7, 2, &again));
    assert(again.digest == result.digest && again.new_makespan_us == 15128);
}

static void recovery_unschedulable(void)
{
    recover_fixture f;
    recover_init(&f);
    f.jobs[3].required_caps = ZCOMP_CAP_GPU_COMPUTE;
    zcomp_plan before = f.plan;
    zcomp_replan_result result;
    assert(!zcomp_replan_after_disconnect(&f.plan, 7, 2, &result));
    assert(result.preserved_completed == 3 && result.reassigned_jobs == 1);
    assert(result.cache_hits == 1 && result.unschedulable_jobs == 3);
    assert(result.new_makespan_us == 2032);
    assert(!memcmp(&before, &f.plan, sizeof before));
}

static void recovery_validation(void)
{
    recover_fixture f;
    recover_init(&f);
    zcomp_replan_result result, before;
    memset(&result, 0xa5, sizeof result);
    before = result;
    f.jobs[0].dep_ids[0] = 8;
    f.jobs[0].dep_count = 1;
    assert(!zcomp_replan_after_disconnect(&f.plan, 7, 2, &result));
    assert(!memcmp(&before, &result, sizeof result));
    f.jobs[0].dep_ids[0] = 99;
    assert(!zcomp_replan_after_disconnect(&f.plan, 7, 2, &result));
    assert(!memcmp(&before, &result, sizeof result));
    f.jobs[0].dep_count = 0;
    assert(!zcomp_replan_after_disconnect(&f.plan, 7, 16, &result));
    assert(!memcmp(&before, &result, sizeof result));
    assert(!zcomp_replan_after_disconnect(&f.plan, 256, 2, &result));
    assert(!memcmp(&before, &result, sizeof result));
    f.plan.job_count = 65;
    assert(!zcomp_replan_after_disconnect(&f.plan, 7, 2, &result));
    assert(!memcmp(&before, &result, sizeof result));
    f.plan.job_count = 8;
    zcomp_job jobs[8];
    memcpy(jobs, f.jobs, sizeof jobs);
    assert(!zcomp_replan_after_disconnect(&f.plan, 7, 2, (void *)f.jobs));
    assert(!memcmp(jobs, f.jobs, sizeof jobs));
    assert(!zcomp_replan_after_disconnect(NULL, 0, 0, &result));
    assert(!memcmp(&before, &result, sizeof result));
}

static void realtime_pin(void)
{
    zcomp_worker local = {.cores = 32, .is_local = true};
    zcomp_worker remote = {.cores = 64, .link_mbps = 1000, .rtt_us = 100,
                           .thermal_pct = 50};
    uint64_t total = 0;
    assert(zcomp_should_offload_realtime(&local, &remote, 1000000, 500000,
                                         200000, 50000, 112200, &total));
    assert(total == 112200);
    remote.rtt_us = 100000;
    assert(!zcomp_should_offload_realtime(&local, &remote, 1000000, 500000,
                                          200000, 50000, 400000, &total));
    assert(total == 312000);
    remote.rtt_us = 100;
    remote.thermal_pct = 0;
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100,
                                          300, 100, 1000, &total));
    assert(total == 302);
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100,
                                          302, 100, 1000, &total));
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100,
                                          1000, 100, 301, &total));
    uint64_t sentinel = UINT64_C(0x12345678);
    remote.thermal_pct = 100;
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100,
                                          1000, 100, 1000, &sentinel));
    assert(sentinel == UINT64_C(0x12345678));
    remote.thermal_pct = 0;
    remote.link_mbps = 0;
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100,
                                          1000, 100, 1000, &sentinel));
    assert(sentinel == UINT64_C(0x12345678));
    remote.link_mbps = 1000;
    remote.thermal_pct = 50;
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100,
                                          1000, UINT64_MAX, 1000, &sentinel));
    assert(sentinel == UINT64_C(0x12345678));
    zcomp_worker before = remote;
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100, 1000, 100,
                                          1000, (void *)&remote));
    assert(!memcmp(&before, &remote, sizeof remote));
    assert(!zcomp_should_offload_realtime(&local, &remote, 100, 100,
                                          1000, 100, 1000, NULL));
}

#endif
