/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zdistcook/zdistcook.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "world.h"

#define ZDC_GOLDEN UINT64_C(0x10f4d353a289b106)

typedef struct snapshot {
    zdc_session session;
    zdc_cas cas;
    zcomp_result slots[64];
} snapshot;

static void take_snapshot(snapshot *snap, const zdc_session *session)
{
    snap->session = *session;
    snap->cas = *session->cas;
    memcpy(snap->slots, session->cas->cache.slots, sizeof snap->slots);
}

static void assert_unchanged(const snapshot *snap, const zdc_session *session)
{
    assert(memcmp(&snap->session, session, sizeof *session) == 0);
    assert(memcmp(&snap->cas, session->cas, sizeof snap->cas) == 0);
    assert(memcmp(snap->slots, session->cas->cache.slots, sizeof snap->slots) == 0);
}

static void scenario_equivalence(void)
{
    static world single, distributed;
    static run_info single_info, distributed_info;
    world_init(&single, false);
    world_init(&distributed, true);
    world_run(&single, false, &single_info);
    world_run(&distributed, true, &distributed_info);
    assert(single.session.executed_count == 12);
    assert(distributed.session.executed_count == 12);
    assert(single.session.cached_count == 0);
    assert(distributed.session.cached_count == 0);
    assert(distributed.session.tasks[6].retry_count == 1);
    for (size_t i = 0; i < 12; ++i) {
        const zdc_task *a = &single.session.tasks[i];
        const zdc_task *b = &distributed.session.tasks[i];
        assert(a->state == ZDC_TASK_CACHED && b->state == ZDC_TASK_CACHED);
        assert(a->artifact_key == b->artifact_key);
        assert(a->output_digest == b->output_digest);
        assert(a->executions == 1 && b->executions == 1);
    }
}

static void scenario_incremental(void)
{
    static world w;
    static run_info info;
    world_init(&w, false);
    world_run(&w, false, &info);
    uint64_t executions[12], outputs[12];
    for (size_t i = 0; i < 12; ++i) {
        executions[i] = w.session.tasks[i].executions;
        outputs[i] = w.session.tasks[i].output_digest;
    }
    size_t dirtied = 0;
    assert(zdc_mark_source_changed(&w.session, 5, UINT64_C(0xfeed), &dirtied) == ZDC_OK);
    assert(dirtied == 4);
    assert(w.session.cached_count == 0 && w.session.executed_count == 0);
    world_run(&w, false, &info);
    assert(w.session.cached_count == 8);
    assert(w.session.executed_count == 4);
    for (size_t i = 0; i < 12; ++i) {
        bool dirty = i == 4 || i == 6 || i == 7 || i == 10;
        assert(w.session.tasks[i].state == ZDC_TASK_CACHED);
        assert(w.session.tasks[i].executions == executions[i] + (dirty ? 1 : 0));
        if (!dirty)
            assert(w.session.tasks[i].output_digest == outputs[i]);
    }
}

static zdc_task validation_task(uint32_t id)
{
    return (zdc_task){.task_id = id, .stage_kind = ZDC_STAGE_GEOMETRY,
        .input_bytes = 16, .output_bytes = 16, .est_local_us = 100,
        .source_digest = id, .recipe_digest = 2, .toolchain_digest = 3};
}

static void scenario_validation(void)
{
    static zcomp_result slots[64];
    static zdc_cas cas;
    static zdc_session session;
    static snapshot snap;
    memset(slots, 0, sizeof slots);
    memset(&cas, 0, sizeof cas);
    memset(&session, 0, sizeof session);
    assert(zdc_cas_init(&cas, slots, 64) == ZDC_OK);
    assert(zdc_session_init(&session, &cas) == ZDC_OK);
    for (uint32_t id = 1; id <= 4; ++id) {
        zdc_task task = validation_task(id);
        if (id == 4) {
            task.required_caps = ZCOMP_CAP_GPU_COMPUTE;
            task.min_vram_mib = 999999;
        }
        assert(zdc_add_task(&session, &task) == ZDC_OK);
    }
    zdc_worker worker = {.worker_id = 1, .max_inflight = 4, .online = true,
        .machine = {.cores = 4, .ram_mib = 65536, .is_local = true}};
    assert(zdc_add_worker(&session, &worker) == ZDC_OK);
    assert(zdc_add_dependency(&session, 2, 1) == ZDC_OK);
    assert(zdc_add_dependency(&session, 3, 2) == ZDC_OK);

    zdc_task duplicate = validation_task(1);
    take_snapshot(&snap, &session);
    assert(zdc_add_task(&session, &duplicate) == ZDC_ERR_DUPLICATE);
    assert(zdc_add_worker(&session, &worker) == ZDC_ERR_DUPLICATE);
    assert(zdc_add_dependency(&session, 1, 3) == ZDC_ERR_CYCLE);
    assert(zdc_add_dependency(&session, 2, 99) == ZDC_ERR_MISSING_DEP);
    assert(zdc_add_dependency(&session, 2, 1) == ZDC_ERR_DUPLICATE);
    assert_unchanged(&snap, &session);

    zdc_assignment assignments[64];
    size_t count = 99;
    assert(zdc_plan_batch(&session, assignments, 64, &count) == ZDC_ERR_NO_CAPABLE_WORKER);
    assert(count == 0);
    assert_unchanged(&snap, &session);
    session.workers[0].machine.caps = ZCOMP_CAP_GPU_COMPUTE;
    session.workers[0].machine.vram_mib = UINT32_MAX;
    take_snapshot(&snap, &session);
    assert(zdc_plan_batch(&session, assignments, 0, &count) == ZDC_ERR_FULL);
    assert(count == 0);
    assert_unchanged(&snap, &session);
    assert(zdc_plan_batch(&session, assignments, 64, &count) == ZDC_OK);
    assert(count == 2);

    zdc_artifact bad = {session.tasks[0].artifact_key ^ 1, 5, 6};
    take_snapshot(&snap, &session);
    assert(zdc_complete_task(&session, 1, &bad) == ZDC_ERR_KEY_MISMATCH);
    assert(zdc_complete_task(&session, 1, NULL) == ZDC_ERR_ARG);
    assert(zdc_plan_batch(NULL, assignments, 64, &count) == ZDC_ERR_ARG);
    assert(zdc_plan_batch(&session, (zdc_assignment *)(void *)&session, 64, &count) == ZDC_ERR_ARG);
    assert(zdc_add_task(&session, NULL) == ZDC_ERR_ARG);
    assert_unchanged(&snap, &session);

    zdc_worker invalid = {.worker_id = 9, .online = true,
        .machine = {.cores = 1, .is_local = true}};
    assert(zdc_add_worker(&session, &invalid) == ZDC_ERR_ARG);
    assert_unchanged(&snap, &session);
    zdc_cas overflow;
    memset(&overflow, 0xa5, sizeof overflow);
    zdc_cas overflow_before = overflow;
    assert(zdc_cas_init(&overflow, slots, SIZE_MAX / sizeof *slots + 1) == ZDC_ERR_OVERFLOW);
    assert(memcmp(&overflow, &overflow_before, sizeof overflow) == 0);
}

static void golden_digest(void)
{
    static zcomp_result slots[1];
    static zdc_cas cas;
    static zdc_session session;
    assert(zdc_cas_init(&cas, slots, 1) == ZDC_OK);
    assert(zdc_session_init(&session, &cas) == ZDC_OK);
    zdc_task task = validation_task(1);
    task.input_bytes = task.output_bytes = 0;
    assert(zdc_add_task(&session, &task) == ZDC_OK);
    uint64_t key = 0;
    assert(zdc_task_key(&session, 1, &key) == ZDC_OK);
    assert(key == ZDC_GOLDEN);
}

int main(void)
{
    golden_digest();
    scenario_equivalence();
    scenario_incremental();
    scenario_validation();
    printf("zdistcook: 3 scenarios; golden=%016" PRIx64 "\n", ZDC_GOLDEN);
    return 0;
}
