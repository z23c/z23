/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDC_TEST_WORLD_H
#define ZDC_TEST_WORLD_H

typedef struct world {
    zcomp_result slots[64];
    zdc_cas cas;
    zdc_session session;
} world;

typedef struct run_info {
    uint32_t preferred_seen, gpu_seen;
    uint32_t fallback_worker;
    bool disconnected;
} run_info;

static void world_task(world *w, uint32_t id, zdc_stage_kind stage)
{
    uint32_t preferred = 0;
    if (stage == ZDC_STAGE_LIGHTING || stage == ZDC_STAGE_VISUAL_REGRESS)
        preferred = ZCOMP_CAP_GPU_COMPUTE;
    if (stage == ZDC_STAGE_TEXTURE)
        preferred = ZCOMP_CAP_GPU_COMPUTE | ZCOMP_CAP_MEDIA;
    zdc_task task = {.task_id = id, .stage_kind = stage,
        .preferred_caps = preferred, .min_ram_mib = 1024,
        .input_bytes = 4096 + id * 64, .output_bytes = 2048 + id * 32,
        .est_local_us = 100000 + id * 1000, .source_digest = 100 + id,
        .recipe_digest = 1000 + (uint32_t)stage, .toolchain_digest = 99};
    assert(zdc_add_task(&w->session, &task) == ZDC_OK);
}

static void world_edge(world *w, uint32_t task, uint32_t dependency)
{
    assert(zdc_add_dependency(&w->session, task, dependency) == ZDC_OK);
}

static void world_worker(world *w, uint32_t id, uint32_t cores, uint32_t caps,
                         uint32_t vram, uint32_t inflight, bool local)
{
    zdc_worker worker = {.worker_id = id, .max_inflight = inflight, .online = true,
        .machine = {.caps = caps, .cores = cores, .ram_mib = 65536,
                    .vram_mib = vram, .link_mbps = 100000, .rtt_us = 1,
                    .is_local = local}};
    assert(zdc_add_worker(&w->session, &worker) == ZDC_OK);
}

static void world_init(world *w, bool distributed)
{
    memset(w, 0, sizeof *w);
    assert(zdc_cas_init(&w->cas, w->slots, 64) == ZDC_OK);
    assert(zdc_session_init(&w->session, &w->cas) == ZDC_OK);
    static const zdc_stage_kind stages[12] = {
        ZDC_STAGE_TERRAIN, ZDC_STAGE_TERRAIN, ZDC_STAGE_GEOMETRY,
        ZDC_STAGE_GEOMETRY, ZDC_STAGE_TEXTURE, ZDC_STAGE_TEXTURE,
        ZDC_STAGE_LIGHTING, ZDC_STAGE_LIGHTING, ZDC_STAGE_ANIMATION,
        ZDC_STAGE_ANIMATION, ZDC_STAGE_VISUAL_REGRESS, ZDC_STAGE_VISUAL_REGRESS
    };
    for (uint32_t i = 0; i < 12; ++i)
        world_task(w, i + 1, stages[i]);
    world_edge(w, 2, 1);
    world_edge(w, 3, 1);
    world_edge(w, 4, 3);
    world_edge(w, 5, 4);
    world_edge(w, 6, 4);
    world_edge(w, 7, 2);
    world_edge(w, 7, 5);
    world_edge(w, 8, 7);
    world_edge(w, 8, 6);
    world_edge(w, 9, 4);
    world_edge(w, 10, 9);
    world_edge(w, 11, 8);
    world_edge(w, 11, 10);
    world_edge(w, 12, 10);
    world_edge(w, 12, 6);
    if (!distributed) {
        world_worker(w, 10, 16, ZCOMP_CAP_GPU_COMPUTE | ZCOMP_CAP_MEDIA,
                     16384, 4, true);
        return;
    }
    world_worker(w, 10, 2, ZCOMP_CAP_GPU_COMPUTE | ZCOMP_CAP_MEDIA, 8192, 2, true);
    world_worker(w, 20, 16, ZCOMP_CAP_GPU_COMPUTE, 16384, 2, false);
    world_worker(w, 30, 32, 0, 0, 4, false);
    world_worker(w, 40, 8, ZCOMP_CAP_MEDIA, 0, 2, false);
}

static bool world_done(const world *w)
{
    for (size_t i = 0; i < w->session.task_count; ++i)
        if (w->session.tasks[i].state != ZDC_TASK_CACHED)
            return false;
    return true;
}

static void track_preference(world *w, const zdc_assignment *a, run_info *info)
{
    uint32_t id = a->task_id;
    if (id != 7 && id != 11 && id != 12)
        return;
    uint32_t bit = UINT32_C(1) << (id == 7 ? 0 : id == 11 ? 1 : 2);
    if (info->preferred_seen & bit)
        return;
    info->preferred_seen |= bit;
    const zdc_worker *worker = zdc_find_worker(&w->session, a->worker_id);
    assert(worker && (worker->machine.caps & ZCOMP_CAP_GPU_COMPUTE));
    info->gpu_seen |= bit;
}

static void complete_assignment(world *w, const zdc_assignment *a, run_info *info)
{
    uint32_t index = a->task_id - 1;
    if (w->session.tasks[index].state != ZDC_TASK_INFLIGHT)
        return;
    if (info->disconnected && a->task_id == 7 && !info->fallback_worker)
        info->fallback_worker = a->worker_id;
    zdc_artifact artifact = {a->artifact_key, zdc_reference_output(a->artifact_key),
                             w->session.tasks[index].est_local_us};
    assert(zdc_complete_task(&w->session, a->task_id, &artifact) == ZDC_OK);
}

static void world_run(world *w, bool interrupt, run_info *info)
{
    bool initial = w->session.tasks[0].executions == 0;
    memset(info, 0, sizeof *info);
    assert(zdc_reset_stats(&w->session) == ZDC_OK);
    for (size_t round = 0; !world_done(w); ++round) {
        assert(round < 64);
        zdc_assignment assignments[64];
        size_t count = 0;
        assert(zdc_plan_batch(&w->session, assignments, 64, &count) == ZDC_OK);
        for (size_t i = 0; i < count; ++i) {
            track_preference(w, &assignments[i], info);
            if (interrupt && !info->disconnected && assignments[i].task_id == 7) {
                assert(assignments[i].worker_id == 20);
                assert(zdc_worker_disconnect(&w->session, 20) == ZDC_OK);
                info->disconnected = true;
                assert(w->session.tasks[6].state == ZDC_TASK_READY);
                assert(w->session.tasks[6].retry_count == 1);
            }
            complete_assignment(w, &assignments[i], info);
        }
    }
    if (initial)
        assert(info->preferred_seen == 7 && info->gpu_seen == 7);
    if (interrupt) {
        assert(info->disconnected && info->fallback_worker);
        assert(info->fallback_worker != 20);
        assert(!zdc_find_worker(&w->session, 20)->online);
    }
}

#endif
