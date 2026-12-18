/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "zcompute/zcompute.h"
#include <assert.h>
#include <string.h>
#include "test_recover.h"

static void graph(void)
{
    zcomp_job jobs[64] = {0};
    for (size_t i = 0; i < 64; ++i) {
        jobs[i].job_id = (uint32_t)i;
        jobs[i].dep_count = i != 63;
        jobs[i].dep_ids[0] = (uint32_t)i + 1;
    }
    zcomp_plan plan = {.jobs = jobs, .job_count = 64};
    size_t order[64];
    assert(zcomp_topo_schedule(&plan, order));
    for (size_t i = 0; i < 64; ++i)
        assert(order[i] == 63 - i);
    jobs[63].dep_count = 1;
    assert(!zcomp_topo_schedule(&plan, order)); /* unknown */
    jobs[63].dep_ids[0] = 0;
    assert(!zcomp_topo_schedule(&plan, order)); /* cycle */
    jobs[63].dep_count = 0;
    jobs[63].job_id = 1;
    assert(!zcomp_topo_schedule(&plan, order));
    plan.job_count = 65;
    assert(!zcomp_topo_schedule(&plan, order));
}

static void locality(void)
{
    zcomp_worker w[] = {
        {.cores = 4, .link_mbps = 10, .rtt_us = 4, .caps = ZCOMP_CAP_MEDIA},
        {.cores = 1, .is_local = true}
    };
    zcomp_job j = {.estimated_local_us = 8, .allowed_workers = 3, .input_bytes = 1, .output_bytes = 1};
    zcomp_plan p = {.jobs = &j, .job_count = 1, .workers = w, .worker_count = 2};
    assert(zcomp_assign(&p) && p.placements[0].worker == 1);
    j.estimated_local_us = 10;
    assert(zcomp_assign(&p) && p.placements[0].worker == 0);
    assert(p.placements[0].transfer_us == 6 && p.placements[0].exec_us == 3);
    w[0].thermal_pct = 50;
    assert(zcomp_assign(&p) && p.placements[0].worker == 1);
    j.required_caps = ZCOMP_CAP_MEDIA;
    assert(zcomp_assign(&p) && p.placements[0].exec_us == 5);
    j.allowed_workers = 2;
    assert(!zcomp_assign(&p) && !p.count);
    j.allowed_workers = 1;
    j.min_ram_mib = 8;
    assert(!zcomp_assign(&p));
    w[0].ram_mib = 8;
    j.min_vram_mib = 1;
    assert(!zcomp_assign(&p));
    w[0].vram_mib = 1;
    assert(zcomp_assign(&p));
    w[0].link_mbps = 0;
    assert(!zcomp_assign(&p));
}

static void extremes(void)
{
    zcomp_worker w[64] = {[63] = {.cores = 1, .link_mbps = 16}};
    zcomp_job j = {.input_bytes = UINT64_MAX, .output_bytes = UINT64_MAX,
                   .allowed_workers = UINT64_C(1) << 63};
    zcomp_plan p = {.jobs = &j, .job_count = 1, .workers = w, .worker_count = 64};
    assert(zcomp_assign(&p) && p.placements[0].transfer_us == UINT64_MAX);
    w[63].link_mbps = 15;
    assert(!zcomp_assign(&p));
    w[63].link_mbps = 16;
    j.estimated_local_us = 1;
    assert(!zcomp_assign(&p));
    w[63].is_local = true;
    j.estimated_local_us = UINT64_MAX;
    assert(zcomp_assign(&p) && p.placements[0].exec_us == UINT64_MAX);
    w[63].thermal_pct = 1;
    assert(!zcomp_assign(&p));
    w[63].cores = 2;
    w[63].thermal_pct = 100;
    assert(!zcomp_assign(&p));
    p.worker_count = 65;
    assert(!zcomp_assign(&p));
}

static void caching(void)
{
    zcomp_result slots[2], hit;
    zcomp_cache c = {.slots = slots, .capacity = 2};
    assert(zcomp_digest("hello", 5) == UINT64_C(0xa430d84680aabd0b));
    assert(zcomp_cache_put(&c, (zcomp_result){1, 2, 3, 4}));
    assert(zcomp_cache_put(&c, (zcomp_result){1, 3, 5, 6}));
    assert(zcomp_cache_get(&c, 1, 2, &hit) && hit.output_digest == 3);
    assert(zcomp_cache_put(&c, (zcomp_result){2, 2, 7, 8}));
    assert(!zcomp_cache_get(&c, 1, 3, &hit));
    assert(zcomp_cache_get(&c, 1, 2, &hit) && hit.saved_us == 4);
    assert(zcomp_cache_put(&c, (zcomp_result){1, 2, UINT64_MAX, 42}));
    assert(c.count == 2 && zcomp_cache_get(&c, 2, 2, &hit));
    zcomp_job job = {.input_digest = 1};
    zcomp_plan p = {.jobs = &job, .job_count = 1, .cache = &c, .toolchain_digest = 2};
    assert(zcomp_assign(&p) && p.placements[0].worker == SIZE_MAX);
    char buf[160];
    size_t n = zcomp_plan_json(&p, buf, sizeof buf);
    assert(n && n == strlen(buf));
    assert(strcmp(buf, "{\"placements\":[{\"job_id\":0,\"worker\":null,"
                       "\"output_digest\":18446744073709551615,\"saved_us\":42}]}") == 0);
    assert(zcomp_plan_json(&p, buf, n + 1) == n);
    buf[n] = '!';
    assert(!zcomp_plan_json(&p, buf, n) && !buf[0] && buf[n] == '!');
    job.dep_count = 1;
    assert(!zcomp_assign(&p)); /* A hit cannot mask a self-cycle. */
}

int main(void)
{
    graph();
    locality();
    extremes();
    caching();
    recovery_disconnect();
    recovery_unschedulable();
    recovery_validation();
    realtime_pin();
    return 0;
}
