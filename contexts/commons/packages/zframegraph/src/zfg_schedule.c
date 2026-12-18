/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfg_internal.h"

zfg_status zfg_cull(const zfg_graph *graph, zfg_work *work)
{
    for (uint32_t i = 0; i < graph->pass_capacity; ++i) {
        if (graph->passes[i].present && (graph->passes[i].desc.flags & ZFG_PASS_SIDE_EFFECT))
            work->live[i] = 1;
    }
    for (uint32_t i = 0; i < graph->usage_count; ++i) {
        const zfg_usage *usage = &graph->usages[i];
        const zfg_resource_desc *resource = &graph->resources[usage->resource_id].desc;
        if (usage->type == ZFG_PRESENT || (resource->external && zfg_write_type(usage->type)))
            work->live[usage->pass_id] = 1;
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t i = 0; i < graph->dependency_count; ++i) {
            zfg_dependency edge = graph->dependencies[i];
            if (work->live[edge.after] && !work->live[edge.before]) {
                work->live[edge.before] = 1;
                changed = true;
            }
        }
    }
    return ZFG_OK;
}

static uint32_t zfg_next_pass(const zfg_graph *graph, const zfg_work *work)
{
    uint32_t best = ZFG_NIL;
    for (uint32_t i = 0; i < graph->pass_capacity; ++i) {
        if (best == ZFG_NIL && graph->passes[i].present && work->live[i] &&
            work->position[i] == ZFG_NIL && work->indegree[i] == 0) best = i;
    }
    return best;
}

zfg_status zfg_schedule(const zfg_graph *graph, zfg_work *work, zfg_plan *plan)
{
    uint32_t live_count = 0;
    for (uint32_t i = 0; i < graph->pass_capacity; ++i) {
        work->position[i] = ZFG_NIL;
        if (graph->passes[i].present && work->live[i]) live_count++;
    }
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        zfg_dependency edge = graph->dependencies[i];
        if (work->live[edge.before] && work->live[edge.after]) work->indegree[edge.after]++;
    }
    for (uint32_t position = 0; position < live_count; ++position) {
        uint32_t id = zfg_next_pass(graph, work);
        if (id == ZFG_NIL) return ZFG_ERR_CYCLE;
        if (plan->pass_count == plan->pass_capacity) return ZFG_ERR_FULL;
        work->position[id] = position;
        plan->passes[plan->pass_count++] = (zfg_scheduled_pass){
            .pass_id = id, .queue = graph->passes[id].desc.queue
        };
        for (uint32_t i = 0; i < graph->dependency_count; ++i) {
            zfg_dependency edge = graph->dependencies[i];
            if (edge.before == id && work->live[edge.after]) work->indegree[edge.after]--;
        }
    }
    return ZFG_OK;
}

static zfg_status zfg_first_use(const zfg_resource_desc *resource, const zfg_usage *usage)
{
    if (resource->transient && !zfg_write_type(usage->type)) return ZFG_ERR_UNWRITTEN;
    if (!resource->transient && resource->initial_layout == ZFG_LAYOUT_UNDEFINED &&
        !zfg_write_type(usage->type)) return ZFG_ERR_UNWRITTEN;
    return ZFG_OK;
}

static zfg_status zfg_note_use(zfg_work_resource *state, const zfg_resource_desc *resource,
                               const zfg_usage *usage, uint32_t position, uint32_t queue)
{
    if (!state->used) {
        zfg_status status = zfg_first_use(resource, usage);
        if (status != ZFG_OK) return status;
        state->used = 1;
        state->first = position;
    }
    state->last = position;
    state->final_layout = usage->layout;
    state->final_access = usage->access;
    state->final_queue = queue;
    state->final_pass = usage->pass_id;
    return ZFG_OK;
}

zfg_status zfg_lifetimes(const zfg_graph *graph, zfg_work *work, const zfg_plan *plan)
{
    for (uint32_t i = 0; i < graph->resource_capacity; ++i) {
        work->resources[i].first = work->resources[i].last = ZFG_NIL;
        work->resources[i].slot = work->resources[i].alias_from = ZFG_NIL;
        work->resources[i].final_queue = work->resources[i].final_pass = ZFG_NIL;
    }
    for (size_t position = 0; position < plan->pass_count; ++position) {
        const zfg_scheduled_pass *pass = &plan->passes[position];
        for (uint32_t id = 0; id < graph->resource_capacity; ++id) {
            const zfg_usage *usage = zfg_usage_find(graph, pass->pass_id, id);
            if (usage == NULL) continue;
            zfg_status status = zfg_note_use(&work->resources[id],
                &graph->resources[id].desc, usage, (uint32_t)position, pass->queue);
            if (status != ZFG_OK) return status;
        }
    }
    return ZFG_OK;
}

zfg_status zfg_compile(const zfg_graph *graph, const zfg_workspace *workspace, zfg_plan *plan)
{
    zfg_status status = zfg_graph_live(graph);
    if (status != ZFG_OK) return status;
    if (workspace == NULL || plan == NULL) return ZFG_ERR_ARG;
    if (!zfg_plan_disjoint(graph, workspace, plan)) return ZFG_ERR_ARG;
    zfg_plan_clear(plan);
    zfg_work work;
    if (!zfg_work_view(graph, workspace, &work)) return ZFG_ERR_ARG;
    status = zfg_cull(graph, &work);
    if (status == ZFG_OK) status = zfg_schedule(graph, &work, plan);
    if (status == ZFG_OK) status = zfg_lifetimes(graph, &work, plan);
    if (status == ZFG_OK) status = zfg_allocate(graph, &work, plan);
    if (status == ZFG_OK) status = zfg_synchronize(graph, &work, plan);
    if (status != ZFG_OK) {
        zfg_plan_clear(plan);
        return status;
    }
    plan->digest = zfg_plan_digest(plan);
    return ZFG_OK;
}
