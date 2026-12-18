/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfg_internal.h"

bool zfg_write_type(uint32_t type)
{
    return type == ZFG_WRITE || type == ZFG_DISCARD;
}

zfg_status zfg_usage_valid(const zfg_usage *usage)
{
    if (usage->type > ZFG_DISCARD || usage->layout > ZFG_LAYOUT_PRESENT ||
        (usage->access & ~(uint32_t)ZFG_ACCESS_ALL) != 0) return ZFG_ERR_ARG;
    if (usage->type == ZFG_PRESENT) {
        return usage->layout == ZFG_LAYOUT_PRESENT &&
            usage->access == ZFG_ACCESS_PRESENT_READ ? ZFG_OK : ZFG_ERR_ARG;
    }
    if (usage->layout == ZFG_LAYOUT_UNDEFINED || usage->layout == ZFG_LAYOUT_PRESENT ||
        usage->access == ZFG_ACCESS_NONE) return ZFG_ERR_ARG;
    if (zfg_write_type(usage->type))
        return (usage->access & ZFG_ACCESS_WRITE_MASK) != 0 ? ZFG_OK : ZFG_ERR_ARG;
    return (usage->access & ZFG_ACCESS_WRITE_MASK) == 0 ? ZFG_OK : ZFG_ERR_ARG;
}

uint32_t zfg_dependency_find(const zfg_graph *graph, uint32_t before, uint32_t after)
{
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        const zfg_dependency *edge = &graph->dependencies[i];
        if (edge->before == before && edge->after == after) return i;
    }
    return ZFG_NIL;
}

bool zfg_reaches(const zfg_graph *graph, uint32_t from, uint32_t to)
{
    for (uint32_t i = 0; i < graph->pass_capacity; ++i) graph->passes[i].mark = 0;
    graph->passes[from].mark = 1;
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t i = 0; i < graph->dependency_count; ++i) {
            zfg_dependency edge = graph->dependencies[i];
            if (graph->passes[edge.before].mark && !graph->passes[edge.after].mark) {
                graph->passes[edge.after].mark = 1;
                changed = true;
            }
        }
    }
    bool result = graph->passes[to].mark != 0;
    for (uint32_t i = 0; i < graph->pass_capacity; ++i) graph->passes[i].mark = 0;
    return result;
}

void zfg_dependency_append(zfg_graph *graph, uint32_t before, uint32_t after)
{
    graph->dependencies[graph->dependency_count++] = (zfg_dependency){ before, after };
}

zfg_status zfg_add_dependency(zfg_graph *graph, uint32_t before, uint32_t after)
{
    zfg_status status = zfg_graph_live(graph);
    if (status != ZFG_OK) return status;
    if (before >= graph->pass_capacity || after >= graph->pass_capacity) return ZFG_ERR_RANGE;
    if (!graph->passes[before].present || !graph->passes[after].present)
        return ZFG_ERR_NOT_FOUND;
    if (before == after) return ZFG_ERR_SELF_LOOP;
    if (zfg_dependency_find(graph, before, after) != ZFG_NIL) return ZFG_ERR_DUPLICATE;
    if (zfg_reaches(graph, after, before)) return ZFG_ERR_CYCLE;
    if (graph->dependency_count == graph->dependency_capacity) return ZFG_ERR_FULL;
    zfg_dependency_append(graph, before, after);
    return ZFG_OK;
}

const zfg_usage *zfg_usage_find(const zfg_graph *graph, uint32_t pass_id,
                                uint32_t resource_id)
{
    for (uint32_t i = 0; i < graph->usage_count; ++i) {
        const zfg_usage *usage = &graph->usages[i];
        if (usage->pass_id == pass_id && usage->resource_id == resource_id) return usage;
    }
    return NULL;
}

static uint32_t zfg_last_writer(const zfg_graph *graph, uint32_t resource_id)
{
    uint32_t writer = ZFG_NIL;
    for (uint32_t i = 0; i < graph->usage_count; ++i) {
        const zfg_usage *old = &graph->usages[i];
        if (old->resource_id == resource_id && zfg_write_type(old->type)) writer = i;
    }
    return writer;
}

static zfg_status zfg_edge_preflight(const zfg_graph *graph, uint32_t before,
                                     uint32_t after, uint32_t *needed)
{
    if (zfg_dependency_find(graph, before, after) != ZFG_NIL) return ZFG_OK;
    if (zfg_reaches(graph, after, before)) return ZFG_ERR_CYCLE;
    (*needed)++;
    return ZFG_OK;
}

static zfg_status zfg_reader_preflight(const zfg_graph *graph, const zfg_usage *usage,
                                       uint32_t writer, uint32_t *needed)
{
    if (!zfg_write_type(usage->type)) return ZFG_OK;
    for (uint32_t i = 0; i < graph->usage_count; ++i) {
        const zfg_usage *old = &graph->usages[i];
        if (old->resource_id != usage->resource_id || zfg_write_type(old->type)) continue;
        if (writer != ZFG_NIL && i < writer) continue;
        zfg_status status = zfg_edge_preflight(graph, old->pass_id, usage->pass_id, needed);
        if (status != ZFG_OK) return status;
    }
    return ZFG_OK;
}

static void zfg_apply_reader_edges(zfg_graph *graph, const zfg_usage *usage, uint32_t writer)
{
    if (!zfg_write_type(usage->type)) return;
    for (uint32_t i = 0; i < graph->usage_count; ++i) {
        const zfg_usage *old = &graph->usages[i];
        if (old->resource_id != usage->resource_id || zfg_write_type(old->type)) continue;
        if (writer != ZFG_NIL && i < writer) continue;
        if (zfg_dependency_find(graph, old->pass_id, usage->pass_id) == ZFG_NIL)
            zfg_dependency_append(graph, old->pass_id, usage->pass_id);
    }
}

static zfg_status zfg_usage_declaration_status(const zfg_graph *graph, const zfg_usage *usage)
{
    zfg_status status = zfg_graph_live(graph);
    if (status != ZFG_OK) return status;
    if (usage == NULL || !zfg_input_disjoint(graph, usage, sizeof *usage)) return ZFG_ERR_ARG;
    if (usage->pass_id >= graph->pass_capacity || usage->resource_id >= graph->resource_capacity)
        return ZFG_ERR_RANGE;
    if (!graph->passes[usage->pass_id].present || !graph->resources[usage->resource_id].present)
        return ZFG_ERR_NOT_FOUND;
    if (zfg_usage_find(graph, usage->pass_id, usage->resource_id) != NULL)
        return ZFG_ERR_DUPLICATE;
    return zfg_usage_valid(usage);
}

zfg_status zfg_add_usage(zfg_graph *graph, const zfg_usage *usage)
{
    zfg_status status = zfg_usage_declaration_status(graph, usage);
    if (status != ZFG_OK) return status;
    if (graph->usage_count == graph->usage_capacity) return ZFG_ERR_FULL;
    uint32_t writer = zfg_last_writer(graph, usage->resource_id), needed = 0;
    if (writer != ZFG_NIL) {
        status = zfg_edge_preflight(graph, graph->usages[writer].pass_id, usage->pass_id, &needed);
        if (status != ZFG_OK) return status;
    }
    status = zfg_reader_preflight(graph, usage, writer, &needed);
    if (status != ZFG_OK) return status;
    if (needed > graph->dependency_capacity - graph->dependency_count) return ZFG_ERR_FULL;
    if (writer != ZFG_NIL && zfg_dependency_find(graph, graph->usages[writer].pass_id,
                                                 usage->pass_id) == ZFG_NIL)
        zfg_dependency_append(graph, graph->usages[writer].pass_id, usage->pass_id);
    zfg_apply_reader_edges(graph, usage, writer);
    graph->usages[graph->usage_count++] = *usage;
    return ZFG_OK;
}
