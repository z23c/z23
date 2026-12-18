/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdc_internal.h"
#include "zcontract/zcontract.h"

static void zdc_hash_u64(struct zcontract_digest *hash, uint64_t value)
{
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i)
        bytes[i] = (uint8_t)(value >> (i * 8));
    (void)zcontract_digest_update(hash, bytes, sizeof bytes);
}

zdc_err zdc_dag_order(const zdc_session *session, size_t order[ZDC_MAX_TASKS])
{
    zdc_err valid = zdc_session_valid(session);
    if (valid != ZDC_OK)
        return valid;
    if (!order || !zdc_external_ok(session, order, ZDC_MAX_TASKS * sizeof *order))
        return ZDC_ERR_ARG;
    zcomp_job jobs[ZDC_MAX_TASKS] = {0};
    for (size_t i = 0; i < session->task_count; ++i) {
        const zdc_task *task = &session->tasks[i];
        if (task->dep_count > ZDC_MAX_TASKS)
            return ZDC_ERR_OVERFLOW;
        jobs[i].job_id = task->task_id;
        jobs[i].dep_count = task->dep_count;
        for (size_t j = 0; j < task->dep_count; ++j)
            jobs[i].dep_ids[j] = task->dep_ids[j];
    }
    zcomp_plan plan = {.jobs = jobs, .job_count = session->task_count};
    if (!zcomp_topo_schedule(&plan, order))
        return ZDC_ERR_CYCLE;
    return ZDC_OK;
}

zdc_err zdc_add_dependency(zdc_session *session, uint32_t task_id, uint32_t dependency_id)
{
    zdc_err valid = zdc_session_valid(session);
    if (valid != ZDC_OK)
        return valid;
    size_t task = zdc_task_index(session, task_id);
    size_t dependency = zdc_task_index(session, dependency_id);
    if (task == session->task_count || dependency == session->task_count)
        return ZDC_ERR_MISSING_DEP;
    if (task == dependency)
        return ZDC_ERR_CYCLE;
    zdc_task *dst = &session->tasks[task];
    if (dst->dep_count == ZDC_MAX_TASKS || session->graph.arc_count == ZDC_MAX_EDGES)
        return ZDC_ERR_FULL;
    for (size_t i = 0; i < dst->dep_count; ++i)
        if (dst->dep_ids[i] == dependency_id)
            return ZDC_ERR_DUPLICATE;
    uint32_t saved_work[ZDC_GRAPH_WORK_WORDS];
    memcpy(saved_work, session->graph_work, sizeof saved_work);
    zag_status st = zag_add_edge(&session->graph, (uint32_t)dependency, (uint32_t)task);
    if (st != ZAG_OK) {
        memcpy(session->graph_work, saved_work, sizeof saved_work);
        return st == ZAG_ERR_CYCLE ? ZDC_ERR_CYCLE : ZDC_ERR_STATE;
    }
    dst->dep_ids[dst->dep_count++] = dependency_id;
    return ZDC_OK;
}

zdc_err zdc_key_parts(const zdc_task *task, const uint64_t *dep_digests, uint64_t *out)
{
    if (!task || !out || (task->dep_count && !dep_digests))
        return ZDC_ERR_ARG;
    if (task->dep_count > ZDC_MAX_TASKS)
        return ZDC_ERR_OVERFLOW;
    if (zdc_overlap(out, sizeof *out, task, sizeof *task) ||
        zdc_overlap(out, sizeof *out, dep_digests, task->dep_count * sizeof *dep_digests))
        return ZDC_ERR_ARG;
    uint64_t sorted[ZDC_MAX_TASKS];
    for (size_t i = 0; i < task->dep_count; ++i) {
        size_t j = i;
        while (j && sorted[j - 1] > dep_digests[i]) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        sorted[j] = dep_digests[i];
    }
    static const char domain[] = "zdistcook.artifact.v1";
    struct zcontract_digest hash;
    zcontract_digest_init(&hash);
    (void)zcontract_digest_update(&hash, domain, sizeof domain);
    zdc_hash_u64(&hash, task->source_digest);
    zdc_hash_u64(&hash, task->recipe_digest);
    zdc_hash_u64(&hash, task->toolchain_digest);
    zdc_hash_u64(&hash, task->dep_count);
    for (size_t i = 0; i < task->dep_count; ++i)
        zdc_hash_u64(&hash, sorted[i]);
    *out = zcontract_digest_finish(&hash);
    return ZDC_OK;
}

zdc_err zdc_task_key(const zdc_session *session, uint32_t task_id, uint64_t *out)
{
    zdc_err valid = zdc_session_valid(session);
    if (valid != ZDC_OK)
        return valid;
    if (!out || !zdc_external_ok(session, out, sizeof *out))
        return ZDC_ERR_ARG;
    size_t index = zdc_task_index(session, task_id);
    if (index == session->task_count)
        return ZDC_ERR_NOT_FOUND;
    const zdc_task *task = &session->tasks[index];
    uint64_t dependencies[ZDC_MAX_TASKS];
    for (size_t i = 0; i < task->dep_count; ++i) {
        size_t dep = zdc_task_index(session, task->dep_ids[i]);
        if (dep == session->task_count)
            return ZDC_ERR_MISSING_DEP;
        if (session->tasks[dep].state != ZDC_TASK_CACHED)
            return ZDC_ERR_STATE;
        dependencies[i] = session->tasks[dep].output_digest;
    }
    return zdc_key_parts(task, dependencies, out);
}

uint64_t zdc_reference_output(uint64_t artifact_key)
{
    static const char domain[] = "zdistcook.output.v1";
    struct zcontract_digest hash;
    zcontract_digest_init(&hash);
    (void)zcontract_digest_update(&hash, domain, sizeof domain);
    zdc_hash_u64(&hash, artifact_key);
    return zcontract_digest_finish(&hash);
}

zdc_err zdc_reset_stats(zdc_session *session)
{
    zdc_err valid = zdc_session_valid(session);
    if (valid != ZDC_OK)
        return valid;
    session->cached_count = session->executed_count = 0;
    for (size_t i = 0; i < session->task_count; ++i)
        session->tasks[i].accounted = false;
    return ZDC_OK;
}

static zdc_err zdc_map_dirty_status(zag_status status)
{
    if (status == ZAG_ERR_FULL)
        return ZDC_ERR_FULL;
    if (status == ZAG_ERR_CYCLE)
        return ZDC_ERR_CYCLE;
    return ZDC_ERR_STATE;
}

zdc_err zdc_mark_source_changed(zdc_session *session, uint32_t task_id,
                                uint64_t source_digest, size_t *dirtied_out)
{
    zdc_err valid = zdc_session_valid(session);
    if (valid != ZDC_OK)
        return valid;
    if (dirtied_out && !zdc_external_ok(session, dirtied_out, sizeof *dirtied_out))
        return ZDC_ERR_ARG;
    if (dirtied_out)
        *dirtied_out = 0;
    size_t changed = zdc_task_index(session, task_id);
    if (changed == session->task_count)
        return ZDC_ERR_NOT_FOUND;
    if (session->tasks[changed].source_digest == source_digest)
        return ZDC_OK;
    if (session->nodes[changed].asset.version == UINT32_MAX)
        return ZDC_ERR_OVERFLOW;
    uint32_t saved_work[ZDC_GRAPH_WORK_WORDS];
    memcpy(saved_work, session->graph_work, sizeof saved_work);
    uint32_t order[ZDC_MAX_TASKS], count = 0;
    uint32_t first = (uint32_t)changed;
    zag_status st = zag_dirty_recook(&session->graph, &first, 1, order,
                                     ZDC_MAX_TASKS, &count);
    if (st != ZAG_OK) {
        memcpy(session->graph_work, saved_work, sizeof saved_work);
        return zdc_map_dirty_status(st);
    }
    for (size_t i = 0; i < count; ++i)
        if (session->tasks[order[i]].state == ZDC_TASK_INFLIGHT) {
            memcpy(session->graph_work, saved_work, sizeof saved_work);
            return ZDC_ERR_STATE;
        }
    for (size_t i = 0; i < session->task_count; ++i)
        session->tasks[i].accounted = false;
    session->cached_count = session->executed_count = 0;
    for (size_t i = 0; i < count; ++i) {
        zdc_task *task = &session->tasks[order[i]];
        task->state = ZDC_TASK_READY;
        task->artifact_key = task->output_digest = task->saved_us = 0;
        task->assigned_worker = ZDC_NO_WORKER;
        task->retry_count = 0;
    }
    session->tasks[changed].source_digest = source_digest;
    session->nodes[changed].asset.version++;
    zdc_set_node_content(&session->nodes[changed].asset, source_digest);
    if (dirtied_out)
        *dirtied_out = count;
    return ZDC_OK;
}
