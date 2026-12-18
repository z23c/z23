/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfg_internal.h"
#include <inttypes.h>

typedef struct { uintptr_t at; size_t bytes; } zfg_span;

bool zfg_size_product(size_t a, size_t b, size_t *out)
{
    if (a != 0 && b > SIZE_MAX / a) return false;
    *out = a * b;
    return true;
}

static bool zfg_span_push(zfg_span *spans, size_t *count, const void *ptr, size_t bytes)
{
    if (bytes == 0) return true;
    if (ptr == NULL || (uintptr_t)ptr > UINTPTR_MAX - bytes) return false;
    spans[*count] = (zfg_span){ (uintptr_t)ptr, bytes };
    (*count)++;
    return true;
}

static bool zfg_typed_span(zfg_span *spans, size_t *count, const void *ptr,
                           size_t cap, size_t width, size_t alignment)
{
    size_t bytes;
    if (!zfg_size_product(cap, width, &bytes)) return false;
    if (bytes != 0 && ((uintptr_t)ptr % alignment) != 0) return false;
    return zfg_span_push(spans, count, ptr, bytes);
}

static bool zfg_spans_disjoint(const zfg_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        for (size_t j = i + 1; j < count; ++j) {
            const zfg_span *a = &spans[i], *b = &spans[j];
            if (a->at < b->at + b->bytes && b->at < a->at + a->bytes) return false;
        }
    }
    return true;
}

static bool zfg_init_disjoint(const zfg_graph *graph, zfg_resource *resources,
                              uint32_t nr, zfg_pass *passes, uint32_t np,
                              zfg_usage *usages, uint32_t nu,
                              zfg_dependency *dependencies, uint32_t nd)
{
    zfg_span spans[5];
    size_t count = 0;
    return zfg_span_push(spans, &count, graph, sizeof *graph) &&
        zfg_typed_span(spans, &count, resources, nr, sizeof *resources, _Alignof(zfg_resource)) &&
        zfg_typed_span(spans, &count, passes, np, sizeof *passes, _Alignof(zfg_pass)) &&
        zfg_typed_span(spans, &count, usages, nu, sizeof *usages, _Alignof(zfg_usage)) &&
        zfg_typed_span(spans, &count, dependencies, nd, sizeof *dependencies, _Alignof(zfg_dependency)) &&
        zfg_spans_disjoint(spans, count);
}

zfg_status zfg_init(zfg_graph *graph, zfg_resource *resources, uint32_t resource_capacity,
                    zfg_pass *passes, uint32_t pass_capacity,
                    zfg_usage *usages, uint32_t usage_capacity,
                    zfg_dependency *dependencies, uint32_t dependency_capacity)
{
    if (graph == NULL) return ZFG_ERR_ARG;
    if (resource_capacity == ZFG_NIL || pass_capacity == ZFG_NIL ||
        usage_capacity == ZFG_NIL || dependency_capacity == ZFG_NIL) return ZFG_ERR_RANGE;
    if (!zfg_init_disjoint(graph, resources, resource_capacity, passes, pass_capacity,
                           usages, usage_capacity, dependencies, dependency_capacity))
        return ZFG_ERR_ARG;
    if (resource_capacity != 0) memset(resources, 0, (size_t)resource_capacity * sizeof *resources);
    if (pass_capacity != 0) memset(passes, 0, (size_t)pass_capacity * sizeof *passes);
    if (usage_capacity != 0) memset(usages, 0, (size_t)usage_capacity * sizeof *usages);
    if (dependency_capacity != 0)
        memset(dependencies, 0, (size_t)dependency_capacity * sizeof *dependencies);
    *graph = (zfg_graph){
        .resources = resources, .passes = passes, .usages = usages, .dependencies = dependencies,
        .resource_capacity = resource_capacity, .pass_capacity = pass_capacity,
        .usage_capacity = usage_capacity, .dependency_capacity = dependency_capacity,
        .state = ZFG_LIVE
    };
    return ZFG_OK;
}

zfg_status zfg_graph_live(const zfg_graph *graph)
{
    if (graph == NULL) return ZFG_ERR_ARG;
    return graph->state == ZFG_LIVE ? ZFG_OK : ZFG_ERR_STATE;
}

bool zfg_input_disjoint(const zfg_graph *graph, const void *input, size_t bytes)
{
    zfg_span spans[5];
    size_t count = 0;
    return zfg_typed_span(spans, &count, graph->resources, graph->resource_capacity,
                          sizeof *graph->resources, _Alignof(zfg_resource)) &&
        zfg_typed_span(spans, &count, graph->passes, graph->pass_capacity,
                       sizeof *graph->passes, _Alignof(zfg_pass)) &&
        zfg_typed_span(spans, &count, graph->usages, graph->usage_capacity,
                       sizeof *graph->usages, _Alignof(zfg_usage)) &&
        zfg_typed_span(spans, &count, graph->dependencies, graph->dependency_capacity,
                       sizeof *graph->dependencies, _Alignof(zfg_dependency)) &&
        zfg_span_push(spans, &count, input, bytes) && zfg_spans_disjoint(spans, count);
}

static bool zfg_plan_spans(const zfg_graph *graph, const zfg_workspace *workspace,
                           const zfg_plan *plan, zfg_span *spans, size_t *count)
{
    return zfg_span_push(spans, count, graph, sizeof *graph) &&
        zfg_span_push(spans, count, workspace, sizeof *workspace) &&
        zfg_span_push(spans, count, plan, sizeof *plan) &&
        zfg_span_push(spans, count, workspace->memory, workspace->bytes) &&
        zfg_typed_span(spans, count, plan->passes, plan->pass_capacity,
                       sizeof *plan->passes, _Alignof(zfg_scheduled_pass)) &&
        zfg_typed_span(spans, count, plan->barriers, plan->barrier_capacity,
                       sizeof *plan->barriers, _Alignof(zfg_barrier)) &&
        zfg_typed_span(spans, count, plan->semaphores, plan->semaphore_capacity,
                       sizeof *plan->semaphores, _Alignof(zfg_semaphore)) &&
        zfg_typed_span(spans, count, plan->allocations, plan->allocation_capacity,
                       sizeof *plan->allocations, _Alignof(zfg_allocation));
}

bool zfg_plan_disjoint(const zfg_graph *graph, const zfg_workspace *workspace,
                       const zfg_plan *plan)
{
    zfg_span spans[13];
    size_t count = 0;
    return zfg_plan_spans(graph, workspace, plan, spans, &count) &&
        zfg_typed_span(spans, &count, graph->resources, graph->resource_capacity,
                       sizeof *graph->resources, _Alignof(zfg_resource)) &&
        zfg_typed_span(spans, &count, graph->passes, graph->pass_capacity,
                       sizeof *graph->passes, _Alignof(zfg_pass)) &&
        zfg_typed_span(spans, &count, graph->usages, graph->usage_capacity,
                       sizeof *graph->usages, _Alignof(zfg_usage)) &&
        zfg_typed_span(spans, &count, graph->dependencies, graph->dependency_capacity,
                       sizeof *graph->dependencies, _Alignof(zfg_dependency)) &&
        zfg_spans_disjoint(spans, count);
}

static bool zfg_resource_valid(const zfg_resource_desc *desc)
{
    if (desc->size == 0 || desc->alignment == 0 ||
        (desc->alignment & (desc->alignment - 1u)) != 0) return false;
    if (desc->initial_layout > ZFG_LAYOUT_PRESENT ||
        (desc->initial_access & ~(uint32_t)ZFG_ACCESS_ALL) != 0) return false;
    if (desc->initial_layout == ZFG_LAYOUT_UNDEFINED && desc->initial_access != ZFG_ACCESS_NONE)
        return false;
    if (desc->transient > 1 || desc->external > 1) return false;
    return !(desc->transient != 0 && desc->external != 0);
}

static zfg_status zfg_add_checks(const zfg_graph *graph, const void *input,
                                 size_t bytes, uint32_t id, uint32_t capacity)
{
    zfg_status status = zfg_graph_live(graph);
    if (status != ZFG_OK) return status;
    if (input == NULL || !zfg_input_disjoint(graph, input, bytes)) return ZFG_ERR_ARG;
    return id < capacity ? ZFG_OK : ZFG_ERR_RANGE;
}

zfg_status zfg_add_resource(zfg_graph *graph, const zfg_resource_desc *desc)
{
    zfg_status status = zfg_graph_live(graph);
    if (status != ZFG_OK) return status;
    if (desc == NULL) return ZFG_ERR_ARG;
    status = zfg_add_checks(graph, desc, sizeof *desc, desc->id, graph->resource_capacity);
    if (status != ZFG_OK) return status;
    if (!zfg_resource_valid(desc)) return ZFG_ERR_ARG;
    zfg_resource *slot = &graph->resources[desc->id];
    if (slot->present) return ZFG_ERR_DUPLICATE;
    slot->desc = *desc;
    slot->present = 1;
    graph->resource_count++;
    return ZFG_OK;
}

zfg_status zfg_add_pass(zfg_graph *graph, const zfg_pass_desc *desc)
{
    zfg_status status = zfg_graph_live(graph);
    if (status != ZFG_OK) return status;
    if (desc == NULL) return ZFG_ERR_ARG;
    status = zfg_add_checks(graph, desc, sizeof *desc, desc->id, graph->pass_capacity);
    if (status != ZFG_OK) return status;
    if (desc->queue > ZFG_TRANSFER || (desc->flags & ~(uint32_t)ZFG_PASS_SIDE_EFFECT) != 0)
        return ZFG_ERR_ARG;
    zfg_pass *slot = &graph->passes[desc->id];
    if (slot->present) return ZFG_ERR_DUPLICATE;
    slot->desc = *desc;
    slot->present = 1;
    graph->pass_count++;
    return ZFG_OK;
}

size_t zfg_workspace_bytes(uint32_t resource_capacity, uint32_t pass_capacity)
{
    size_t resources, passes, total;
    if (!zfg_size_product(resource_capacity, sizeof(zfg_work_resource) + sizeof(zfg_slot), &resources) ||
        !zfg_size_product(pass_capacity, 3u * sizeof(uint32_t), &passes) ||
        resources > SIZE_MAX - passes) return 0;
    total = resources + passes;
    return total;
}

bool zfg_work_view(const zfg_graph *graph, const zfg_workspace *workspace, zfg_work *work)
{
    size_t bytes = zfg_workspace_bytes(graph->resource_capacity, graph->pass_capacity);
    if (workspace->bytes < bytes || (bytes != 0 && workspace->memory == NULL)) return false;
    if (bytes != 0 && ((uintptr_t)workspace->memory % _Alignof(zfg_work_resource)) != 0)
        return false;
    if (bytes == 0) {
        if (graph->resource_capacity != 0 || graph->pass_capacity != 0) return false;
        *work = (zfg_work){0};
        return true;
    }
    memset(workspace->memory, 0, bytes);
    unsigned char *at = workspace->memory;
    work->resources = (zfg_work_resource *)(void *)at;
    at += (size_t)graph->resource_capacity * sizeof *work->resources;
    work->slots = (zfg_slot *)(void *)at;
    at += (size_t)graph->resource_capacity * sizeof *work->slots;
    work->live = (uint32_t *)(void *)at;
    work->indegree = work->live + graph->pass_capacity;
    work->position = work->indegree + graph->pass_capacity;
    work->slot_count = 0;
    return true;
}

void zfg_plan_clear(zfg_plan *plan)
{
    plan->pass_count = plan->barrier_count = plan->semaphore_count = plan->allocation_count = 0;
    plan->naive_bytes = plan->peak_bytes = plan->saved_bytes = plan->digest = 0;
}

const char *zfg_status_name(zfg_status status)
{
    static const char *const names[] = {
        "ok", "argument", "state", "range", "not found", "duplicate",
        "self loop", "cycle", "full", "overflow", "unwritten resource"
    };
    return (unsigned)status < sizeof names / sizeof names[0] ? names[status] : "unknown";
}
