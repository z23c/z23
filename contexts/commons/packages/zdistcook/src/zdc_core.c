/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdc_internal.h"

static bool zdc_cas_valid(const zdc_cas *cas)
{
    if (!cas || cas->state != ZDC_CAS_STATE || !cas->cache.slots)
        return false;
    if (!cas->cache.capacity || cas->cache.count > cas->cache.capacity)
        return false;
    return cas->cache.capacity <= SIZE_MAX / sizeof *cas->cache.slots;
}

bool zdc_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t aa = (uintptr_t)a, bb = (uintptr_t)b;
    if (!a_bytes || !b_bytes)
        return false;
    if (aa > UINTPTR_MAX - a_bytes || bb > UINTPTR_MAX - b_bytes)
        return true;
    return aa < bb + b_bytes && bb < aa + a_bytes;
}

bool zdc_external_ok(const zdc_session *session, const void *ptr, size_t bytes)
{
    size_t slots = session->cas->cache.capacity * sizeof *session->cas->cache.slots;
    if (zdc_overlap(ptr, bytes, session, sizeof *session))
        return false;
    if (zdc_overlap(ptr, bytes, session->cas, sizeof *session->cas))
        return false;
    return !zdc_overlap(ptr, bytes, session->cas->cache.slots, slots);
}

size_t zdc_task_index(const zdc_session *session, uint32_t task_id)
{
    for (size_t i = 0; i < session->task_count; ++i)
        if (session->tasks[i].task_id == task_id)
            return i;
    return session->task_count;
}

size_t zdc_worker_index(const zdc_session *session, uint32_t worker_id)
{
    for (size_t i = 0; i < session->worker_count; ++i)
        if (session->workers[i].worker_id == worker_id)
            return i;
    return session->worker_count;
}

static bool zdc_graph_valid(const zdc_session *session)
{
    const zag_dag *g = &session->graph;
    return g->nodes == session->nodes && g->arcs == session->arcs &&
           g->work == (uint8_t *)session->graph_work &&
           g->max_nodes == ZDC_MAX_TASKS && g->max_arcs == ZDC_MAX_EDGES &&
           g->node_count == session->task_count && g->arc_count <= ZDC_MAX_EDGES;
}

static bool zdc_workers_valid(const zdc_session *session)
{
    for (size_t i = 0; i < session->worker_count; ++i) {
        const zdc_worker *w = &session->workers[i];
        if (!w->max_inflight || !w->machine.cores || w->inflight > w->max_inflight)
            return false;
        if (zdc_worker_index(session, w->worker_id) != i)
            return false;
    }
    return true;
}

zdc_err zdc_session_valid(const zdc_session *session)
{
    if (!session)
        return ZDC_ERR_ARG;
    if (session->state != ZDC_SESSION_STATE)
        return ZDC_ERR_STATE;
    if (session->task_count > ZDC_MAX_TASKS || session->worker_count > ZDC_MAX_WORKERS)
        return ZDC_ERR_OVERFLOW;
    if (!zdc_cas_valid(session->cas) || !zdc_graph_valid(session))
        return ZDC_ERR_STATE;
    if (!zdc_workers_valid(session))
        return ZDC_ERR_STATE;
    return ZDC_OK;
}

zdc_err zdc_cas_init(zdc_cas *cas, zcomp_result *slots, size_t capacity)
{
    if (!cas || !slots || !capacity)
        return ZDC_ERR_ARG;
    if (capacity > SIZE_MAX / sizeof *slots)
        return ZDC_ERR_OVERFLOW;
    if ((uintptr_t)slots % _Alignof(zcomp_result) != 0)
        return ZDC_ERR_ARG;
    if (zdc_overlap(cas, sizeof *cas, slots, capacity * sizeof *slots))
        return ZDC_ERR_ARG;
    cas->cache = (zcomp_cache){.slots = slots, .capacity = capacity};
    cas->state = ZDC_CAS_STATE;
    return ZDC_OK;
}

zdc_err zdc_cas_put(zdc_cas *cas, const zdc_artifact *artifact)
{
    if (!artifact || !zdc_cas_valid(cas))
        return ZDC_ERR_ARG;
    size_t bytes = cas->cache.capacity * sizeof *cas->cache.slots;
    if (zdc_overlap(artifact, sizeof *artifact, cas, sizeof *cas) ||
        zdc_overlap(artifact, sizeof *artifact, cas->cache.slots, bytes))
        return ZDC_ERR_ARG;
    zcomp_result result = {.input_digest = artifact->artifact_key,
                           .toolchain_digest = ZDC_CAS_DOMAIN,
                           .output_digest = artifact->output_digest,
                           .saved_us = artifact->saved_us};
    return zcomp_cache_put(&cas->cache, result) ? ZDC_OK : ZDC_ERR_STATE;
}

zdc_err zdc_cas_get(zdc_cas *cas, uint64_t key, zdc_artifact *out)
{
    if (!out || !zdc_cas_valid(cas))
        return ZDC_ERR_ARG;
    size_t bytes = cas->cache.capacity * sizeof *cas->cache.slots;
    if (zdc_overlap(out, sizeof *out, cas, sizeof *cas) ||
        zdc_overlap(out, sizeof *out, cas->cache.slots, bytes))
        return ZDC_ERR_ARG;
    zcomp_result hit;
    if (!zcomp_cache_get(&cas->cache, key, ZDC_CAS_DOMAIN, &hit))
        return ZDC_ERR_NOT_FOUND;
    *out = (zdc_artifact){key, hit.output_digest, hit.saved_us};
    return ZDC_OK;
}

zdc_err zdc_session_init(zdc_session *session, zdc_cas *cas)
{
    if (!session || !zdc_cas_valid(cas))
        return ZDC_ERR_ARG;
    size_t bytes = cas->cache.capacity * sizeof *cas->cache.slots;
    if (zdc_overlap(session, sizeof *session, cas, sizeof *cas) ||
        zdc_overlap(session, sizeof *session, cas->cache.slots, bytes))
        return ZDC_ERR_ARG;
    memset(session, 0, sizeof *session);
    zag_status st = zag_dag_init(&session->graph, session->nodes, ZDC_MAX_TASKS,
                                 session->arcs, ZDC_MAX_EDGES, session->graph_work,
                                 sizeof session->graph_work);
    if (st != ZAG_OK)
        return ZDC_ERR_STATE;
    session->cas = cas;
    session->state = ZDC_SESSION_STATE;
    return ZDC_OK;
}

void zdc_set_node_content(zag_asset *asset, uint64_t source_digest)
{
    for (size_t i = 0; i < ZAG_HASH_LEN; ++i)
        asset->content_hash[i] = (uint8_t)(source_digest >> ((i % 8) * 8));
}

zdc_err zdc_add_task(zdc_session *session, const zdc_task *task)
{
    zdc_err valid = zdc_session_valid(session);
    if (valid != ZDC_OK)
        return valid;
    if (!task || !zdc_external_ok(session, task, sizeof *task))
        return ZDC_ERR_ARG;
    if (task->stage_kind > ZDC_STAGE_VISUAL_REGRESS || task->dep_count ||
        !task->est_local_us)
        return ZDC_ERR_ARG;
    if (session->task_count == ZDC_MAX_TASKS)
        return ZDC_ERR_FULL;
    if (zdc_task_index(session, task->task_id) != session->task_count)
        return ZDC_ERR_DUPLICATE;
    size_t slot = session->task_count;
    zag_asset asset = {.asset_id = (uint32_t)slot, .version = 1,
                       .kind = (uint8_t)task->stage_kind};
    zdc_set_node_content(&asset, task->source_digest);
    if (zag_add_node(&session->graph, &asset) != ZAG_OK)
        return ZDC_ERR_STATE;
    zdc_task fresh = *task;
    fresh.state = ZDC_TASK_PENDING;
    fresh.artifact_key = fresh.output_digest = fresh.saved_us = 0;
    fresh.assigned_worker = ZDC_NO_WORKER;
    fresh.retry_count = fresh.executions = 0;
    fresh.accounted = false;
    session->tasks[slot] = fresh;
    session->task_count++;
    return ZDC_OK;
}

zdc_err zdc_add_worker(zdc_session *session, const zdc_worker *worker)
{
    zdc_err valid = zdc_session_valid(session);
    if (valid != ZDC_OK)
        return valid;
    if (!worker || !zdc_external_ok(session, worker, sizeof *worker))
        return ZDC_ERR_ARG;
    if (!worker->max_inflight || !worker->machine.cores || worker->machine.thermal_pct > 100)
        return ZDC_ERR_ARG;
    if (!worker->machine.is_local && !worker->machine.link_mbps)
        return ZDC_ERR_ARG;
    if (session->worker_count == ZDC_MAX_WORKERS)
        return ZDC_ERR_FULL;
    if (zdc_worker_index(session, worker->worker_id) != session->worker_count)
        return ZDC_ERR_DUPLICATE;
    zdc_worker fresh = *worker;
    fresh.inflight = 0;
    session->workers[session->worker_count++] = fresh;
    return ZDC_OK;
}

const zdc_task *zdc_find_task(const zdc_session *session, uint32_t task_id)
{
    if (zdc_session_valid(session) != ZDC_OK)
        return NULL;
    size_t i = zdc_task_index(session, task_id);
    return i == session->task_count ? NULL : &session->tasks[i];
}

const zdc_worker *zdc_find_worker(const zdc_session *session, uint32_t worker_id)
{
    if (zdc_session_valid(session) != ZDC_OK)
        return NULL;
    size_t i = zdc_worker_index(session, worker_id);
    return i == session->worker_count ? NULL : &session->workers[i];
}

const char *zdc_err_str(zdc_err error)
{
    static const char *const names[] = {
        "ok", "invalid argument", "invalid state", "capacity exhausted",
        "duplicate id", "not found", "missing dependency", "dependency cycle",
        "no capable worker", "artifact key mismatch", "overflow"
    };
    return error <= ZDC_ERR_OVERFLOW ? names[error] : "unknown error";
}
