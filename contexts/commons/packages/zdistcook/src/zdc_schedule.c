/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdc_internal.h"

typedef struct zdc_sim {
    zdc_task_state states[ZDC_MAX_TASKS];
    size_t assigned[ZDC_MAX_TASKS];
    uint64_t keys[ZDC_MAX_TASKS], outputs[ZDC_MAX_TASKS], saved[ZDC_MAX_TASKS];
    uint64_t transfer[ZDC_MAX_TASKS], exec[ZDC_MAX_TASKS];
    uint32_t inflight[ZDC_MAX_WORKERS];
    bool planned[ZDC_MAX_TASKS], new_hit[ZDC_MAX_TASKS];
    bool account_cached[ZDC_MAX_TASKS], assigned_now[ZDC_MAX_TASKS];
    size_t assignment_count;
} zdc_sim;

static bool zdc_cas_peek(const zdc_cas *cas, uint64_t key, zdc_artifact *out)
{
    for (size_t i = 0; i < cas->cache.count; ++i) {
        const zcomp_result *entry = &cas->cache.slots[i];
        if (entry->input_digest == key && entry->toolchain_digest == ZDC_CAS_DOMAIN) {
            *out = (zdc_artifact){key, entry->output_digest, entry->saved_us};
            return true;
        }
    }
    return false;
}

static void zdc_sim_init(const zdc_session *session, zdc_sim *sim)
{
    memset(sim, 0, sizeof *sim);
    for (size_t i = 0; i < session->task_count; ++i) {
        const zdc_task *task = &session->tasks[i];
        sim->states[i] = task->state;
        sim->assigned[i] = ZDC_NO_WORKER;
        sim->outputs[i] = task->output_digest;
        sim->saved[i] = task->saved_us;
        sim->account_cached[i] = task->state == ZDC_TASK_CACHED && !task->accounted;
    }
    for (size_t i = 0; i < session->worker_count; ++i)
        sim->inflight[i] = session->workers[i].inflight;
}

static bool zdc_deps_ready(const zdc_session *session, size_t index, const zdc_sim *sim)
{
    const zdc_task *task = &session->tasks[index];
    for (size_t i = 0; i < task->dep_count; ++i) {
        size_t dep = zdc_task_index(session, task->dep_ids[i]);
        if (dep == session->task_count || sim->states[dep] != ZDC_TASK_CACHED)
            return false;
    }
    return true;
}

static zdc_err zdc_sim_key(const zdc_session *session, size_t index,
                           const zdc_sim *sim, uint64_t *out)
{
    const zdc_task *task = &session->tasks[index];
    uint64_t dependencies[ZDC_MAX_TASKS];
    for (size_t i = 0; i < task->dep_count; ++i) {
        size_t dep = zdc_task_index(session, task->dep_ids[i]);
        if (dep == session->task_count)
            return ZDC_ERR_MISSING_DEP;
        dependencies[i] = sim->outputs[dep];
    }
    return zdc_key_parts(task, dependencies, out);
}

static uint64_t zdc_mask(const zdc_session *session, const zdc_sim *sim,
                         const zdc_task *task, bool available, bool preferred)
{
    uint64_t mask = 0;
    for (size_t i = 0; i < session->worker_count; ++i) {
        const zdc_worker *worker = &session->workers[i];
        if (!worker->online)
            continue;
        if (available && sim->inflight[i] >= worker->max_inflight)
            continue;
        if (preferred && task->preferred_caps &&
            !(worker->machine.caps & task->preferred_caps))
            continue;
        mask |= UINT64_C(1) << i;
    }
    return mask;
}

static bool zdc_try_place(const zdc_session *session, const zcomp_worker *machines,
                          const zdc_task *task, uint64_t mask, zcomp_placement *placement)
{
    zcomp_job job = {.job_id = task->task_id, .required_caps = task->required_caps,
                     .allowed_workers = mask, .input_bytes = task->input_bytes,
                     .output_bytes = task->output_bytes,
                     .estimated_local_us = task->est_local_us,
                     .min_ram_mib = task->min_ram_mib,
                     .min_vram_mib = task->min_vram_mib,
                     .input_digest = task->source_digest};
    zcomp_plan plan = {.workers = machines, .worker_count = session->worker_count,
                       .jobs = &job, .job_count = 1,
                       .toolchain_digest = task->toolchain_digest};
    if (!zcomp_assign(&plan))
        return false;
    *placement = plan.placements[0];
    return true;
}

static zdc_err zdc_place(const zdc_session *session, const zcomp_worker *machines,
                         const zdc_sim *sim, size_t index, zcomp_placement *placement)
{
    const zdc_task *task = &session->tasks[index];
    placement->worker = SIZE_MAX;
    uint64_t mask = zdc_mask(session, sim, task, true, true);
    if (mask && zdc_try_place(session, machines, task, mask, placement))
        return ZDC_OK;
    mask = zdc_mask(session, sim, task, true, false);
    if (mask && zdc_try_place(session, machines, task, mask, placement))
        return ZDC_OK;
    mask = zdc_mask(session, sim, task, false, false);
    if (!mask || !zdc_try_place(session, machines, task, mask, placement))
        return ZDC_ERR_NO_CAPABLE_WORKER;
    placement->worker = SIZE_MAX;
    return ZDC_OK;
}

static zdc_err zdc_sim_task(const zdc_session *session, const zcomp_worker *machines,
                            zdc_sim *sim, size_t index)
{
    if (sim->states[index] != ZDC_TASK_PENDING && sim->states[index] != ZDC_TASK_READY)
        return ZDC_OK;
    if (!zdc_deps_ready(session, index, sim))
        return ZDC_OK;
    zdc_err st = zdc_sim_key(session, index, sim, &sim->keys[index]);
    if (st != ZDC_OK)
        return st;
    sim->planned[index] = true;
    zdc_artifact hit;
    if (zdc_cas_peek(session->cas, sim->keys[index], &hit)) {
        sim->states[index] = ZDC_TASK_CACHED;
        sim->outputs[index] = hit.output_digest;
        sim->saved[index] = hit.saved_us;
        sim->new_hit[index] = sim->account_cached[index] = true;
        return ZDC_OK;
    }
    sim->states[index] = ZDC_TASK_READY;
    zcomp_placement placement;
    st = zdc_place(session, machines, sim, index, &placement);
    if (st != ZDC_OK)
        return st;
    if (placement.worker == SIZE_MAX)
        return ZDC_OK;
    sim->states[index] = ZDC_TASK_INFLIGHT;
    sim->assigned[index] = placement.worker;
    sim->transfer[index] = placement.transfer_us;
    sim->exec[index] = placement.exec_us;
    sim->assigned_now[index] = true;
    sim->inflight[placement.worker]++;
    sim->assignment_count++;
    return ZDC_OK;
}

static void zdc_commit_plan(zdc_session *session, const zdc_sim *sim,
                            zdc_assignment *out, size_t *count_out)
{
    size_t n = 0;
    for (size_t i = 0; i < session->task_count; ++i) {
        zdc_task *task = &session->tasks[i];
        if (sim->new_hit[i]) {
            zcomp_result hit;
            (void)zcomp_cache_get(&session->cas->cache, sim->keys[i], ZDC_CAS_DOMAIN, &hit);
        }
        if (sim->planned[i]) {
            task->artifact_key = sim->keys[i];
            task->state = sim->states[i];
            task->output_digest = sim->new_hit[i] ? sim->outputs[i] : 0;
            task->saved_us = sim->new_hit[i] ? sim->saved[i] : 0;
            task->assigned_worker = sim->assigned[i];
        }
        if (sim->account_cached[i] && !task->accounted) {
            task->accounted = true;
            session->cached_count++;
        }
        if (sim->assigned_now[i]) {
            out[n++] = (zdc_assignment){.task_id = task->task_id,
                .worker_id = session->workers[sim->assigned[i]].worker_id,
                .worker_index = sim->assigned[i], .artifact_key = sim->keys[i],
                .transfer_us = sim->transfer[i], .exec_us = sim->exec[i]};
        }
    }
    for (size_t i = 0; i < session->worker_count; ++i)
        session->workers[i].inflight = sim->inflight[i];
    *count_out = n;
}

zdc_err zdc_plan_batch(zdc_session *session, zdc_assignment *out,
                       size_t capacity, size_t *count_out)
{
    zdc_err st = zdc_session_valid(session);
    if (st != ZDC_OK)
        return st;
    if (!count_out || (capacity && !out))
        return ZDC_ERR_ARG;
    if (capacity > SIZE_MAX / sizeof *out)
        return ZDC_ERR_OVERFLOW;
    if (!zdc_external_ok(session, count_out, sizeof *count_out) ||
        !zdc_external_ok(session, out, capacity * sizeof *out))
        return ZDC_ERR_ARG;
    *count_out = 0;
    size_t order[ZDC_MAX_TASKS];
    st = zdc_dag_order(session, order);
    if (st != ZDC_OK)
        return st;
    zcomp_worker machines[ZDC_MAX_WORKERS];
    for (size_t i = 0; i < session->worker_count; ++i)
        machines[i] = session->workers[i].machine;
    zdc_sim sim;
    zdc_sim_init(session, &sim);
    for (size_t i = 0; i < session->task_count; ++i) {
        st = zdc_sim_task(session, machines, &sim, order[i]);
        if (st != ZDC_OK)
            return st;
    }
    if (sim.assignment_count > capacity)
        return ZDC_ERR_FULL;
    zdc_commit_plan(session, &sim, out, count_out);
    return ZDC_OK;
}

zdc_err zdc_complete_task(zdc_session *session, uint32_t task_id,
                          const zdc_artifact *artifact)
{
    zdc_err st = zdc_session_valid(session);
    if (st != ZDC_OK)
        return st;
    if (!artifact || !zdc_external_ok(session, artifact, sizeof *artifact))
        return ZDC_ERR_ARG;
    size_t index = zdc_task_index(session, task_id);
    if (index == session->task_count)
        return ZDC_ERR_NOT_FOUND;
    zdc_task *task = &session->tasks[index];
    if (task->state != ZDC_TASK_INFLIGHT || task->assigned_worker >= session->worker_count)
        return ZDC_ERR_STATE;
    if (task->artifact_key != artifact->artifact_key)
        return ZDC_ERR_KEY_MISMATCH;
    zdc_worker *worker = &session->workers[task->assigned_worker];
    if (!worker->online || !worker->inflight)
        return ZDC_ERR_STATE;
    st = zdc_cas_put(session->cas, artifact);
    if (st != ZDC_OK)
        return st;
    worker->inflight--;
    task->state = ZDC_TASK_CACHED;
    task->output_digest = artifact->output_digest;
    task->saved_us = artifact->saved_us;
    task->assigned_worker = ZDC_NO_WORKER;
    task->executions++;
    task->accounted = true;
    session->executed_count++;
    return ZDC_OK;
}

zdc_err zdc_worker_disconnect(zdc_session *session, uint32_t worker_id)
{
    zdc_err st = zdc_session_valid(session);
    if (st != ZDC_OK)
        return st;
    size_t index = zdc_worker_index(session, worker_id);
    if (index == session->worker_count)
        return ZDC_ERR_NOT_FOUND;
    zdc_worker *worker = &session->workers[index];
    if (!worker->online)
        return ZDC_OK;
    for (size_t i = 0; i < session->task_count; ++i)
        if (session->tasks[i].state == ZDC_TASK_INFLIGHT &&
            session->tasks[i].assigned_worker == index &&
            session->tasks[i].retry_count == UINT32_MAX)
            return ZDC_ERR_OVERFLOW;
    worker->online = false;
    for (size_t i = 0; i < session->task_count; ++i) {
        zdc_task *task = &session->tasks[i];
        if (task->state == ZDC_TASK_INFLIGHT && task->assigned_worker == index) {
            task->state = ZDC_TASK_READY;
            task->assigned_worker = ZDC_NO_WORKER;
            task->retry_count++;
        }
    }
    worker->inflight = 0;
    return ZDC_OK;
}
