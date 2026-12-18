/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpugraph_internal.h"

#include <string.h>

bool zgpugraph_pass_position(const struct zgpugraph_compiled *compiled,
    uint32_t pass, uint32_t *position)
{
    for (uint32_t i = 0; i < compiled->pass_count; ++i) {
        if (compiled->passes[i].id != pass) continue;
        if (position) *position = i;
        return true;
    }
    return false;
}

static bool selected(const bool *live, uint32_t pass)
{
    return !live || live[pass];
}

static uint32_t selected_count(const struct zgpugraph *graph, const bool *live)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < graph->pass_count; ++i)
        if (selected(live, i)) ++count;
    return count;
}

static uint32_t incoming(const struct zgpugraph *graph, const bool *live,
    uint32_t pass)
{
    uint32_t count = 0;
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        const struct zgpugraph_dependency *dep = &graph->dependencies[i];
        if (dep->after == pass && selected(live, dep->before)) ++count;
    }
    return count;
}

static void remove_outgoing(const struct zgpugraph *graph, const bool *live,
    uint32_t pass, uint32_t *indegree)
{
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        const struct zgpugraph_dependency *dep = &graph->dependencies[i];
        if (dep->before == pass && selected(live, dep->after))
            --indegree[dep->after];
    }
}

static enum zgpugraph_status topological(const struct zgpugraph *graph,
    const bool *live, uint32_t *order)
{
    uint32_t indegree[ZGPUGRAPH_MAX_PASSES] = {0};
    bool emitted[ZGPUGRAPH_MAX_PASSES] = {false};
    uint32_t want = selected_count(graph, live);
    for (uint32_t i = 0; i < graph->pass_count; ++i)
        if (selected(live, i)) indegree[i] = incoming(graph, live, i);
    uint32_t count = 0;
    while (count < want) {
        uint32_t candidate = ZGPUGRAPH_NONE;
        for (uint32_t i = 0; i < graph->pass_count; ++i) {
            if (!selected(live, i) || emitted[i] || indegree[i]) continue;
            candidate = i;
            break;
        }
        if (candidate == ZGPUGRAPH_NONE) return ZGPUGRAPH_CYCLE;
        emitted[candidate] = true;
        order[count++] = candidate;
        remove_outgoing(graph, live, candidate, indegree);
    }
    return ZGPUGRAPH_OK;
}

static void root_passes(const struct zgpugraph *graph, bool *live)
{
    for (uint32_t i = 0; i < graph->edge_count; ++i) {
        const struct zgpugraph_edge *edge = &graph->edges[i];
        const struct zgpugraph_resource_desc *desc =
            &graph->resources[edge->resource].desc;
        if (edge->type == ZGPUGRAPH_PRESENT ||
            (edge->type == ZGPUGRAPH_WRITE && desc->external_output))
            live[edge->pass] = true;
    }
}

static void reverse_reachability(const struct zgpugraph *graph, bool *live)
{
    bool changed;
    do {
        changed = false;
        for (uint32_t i = 0; i < graph->dependency_count; ++i) {
            const struct zgpugraph_dependency *dep = &graph->dependencies[i];
            if (!live[dep->after] || live[dep->before]) continue;
            live[dep->before] = true;
            changed = true;
        }
    } while (changed);
}

enum zgpugraph_status zgpugraph_schedule(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled)
{
    uint32_t order[ZGPUGRAPH_MAX_PASSES];
    bool live[ZGPUGRAPH_MAX_PASSES] = {false};
    enum zgpugraph_status status = topological(graph, NULL, order);
    if (status != ZGPUGRAPH_OK) return status;
    root_passes(graph, live);
    reverse_reachability(graph, live);
    status = topological(graph, live, order);
    if (status != ZGPUGRAPH_OK) return status;
    compiled->pass_count = selected_count(graph, live);
    for (uint32_t i = 0; i < compiled->pass_count; ++i) {
        compiled->passes[i].id = order[i];
        compiled->passes[i].queue = graph->passes[order[i]].queue;
    }
    return ZGPUGRAPH_OK;
}
