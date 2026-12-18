/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpugraph_internal.h"

#include <string.h>

static bool graph_valid(const struct zgpugraph *graph)
{
    return graph && graph->initialized;
}

static bool queue_valid(enum zgpugraph_queue queue)
{
    return queue >= ZGPUGRAPH_QUEUE_GRAPHICS && queue < ZGPUGRAPH_QUEUE_COUNT;
}

static uint32_t read_access_mask(void)
{
    return ZGPUGRAPH_ACCESS_SHADER_READ | ZGPUGRAPH_ACCESS_COLOR_READ |
           ZGPUGRAPH_ACCESS_DEPTH_READ | ZGPUGRAPH_ACCESS_TRANSFER_READ;
}

uint32_t zgpugraph_write_access_mask(void)
{
    return ZGPUGRAPH_ACCESS_SHADER_WRITE | ZGPUGRAPH_ACCESS_COLOR_WRITE |
           ZGPUGRAPH_ACCESS_DEPTH_WRITE | ZGPUGRAPH_ACCESS_TRANSFER_WRITE;
}

static uint32_t all_access_mask(void)
{
    return read_access_mask() | zgpugraph_write_access_mask() | ZGPUGRAPH_ACCESS_PRESENT;
}

enum zgpugraph_status zgpugraph_init(struct zgpugraph *graph)
{
    if (!graph) return ZGPUGRAPH_INVALID_ARGUMENT;
    memset(graph, 0, sizeof(*graph));
    graph->initialized = true;
    return ZGPUGRAPH_OK;
}

enum zgpugraph_status zgpugraph_add_pass(struct zgpugraph *graph,
    enum zgpugraph_queue queue, uint32_t *pass_id)
{
    if (!graph_valid(graph) || !pass_id || !queue_valid(queue))
        return ZGPUGRAPH_INVALID_ARGUMENT;
    if (graph->pass_count == ZGPUGRAPH_MAX_PASSES) return ZGPUGRAPH_CAPACITY;
    *pass_id = graph->pass_count++;
    graph->passes[*pass_id].queue = queue;
    return ZGPUGRAPH_OK;
}

static bool desc_valid(const struct zgpugraph_resource_desc *desc)
{
    if (!desc || !desc->size || !desc->alignment) return false;
    if (desc->alignment & (desc->alignment - 1)) return false;
    if (desc->initial_layout < ZGPUGRAPH_LAYOUT_UNDEFINED ||
        desc->initial_layout >= ZGPUGRAPH_LAYOUT_COUNT) return false;
    if (!queue_valid(desc->initial_queue)) return false;
    if (desc->initial_access & ~all_access_mask()) return false;
    return !desc->transient || !desc->external_output;
}

enum zgpugraph_status zgpugraph_add_resource(struct zgpugraph *graph,
    const struct zgpugraph_resource_desc *desc, uint32_t *resource_id)
{
    if (!graph_valid(graph) || !resource_id || !desc_valid(desc))
        return ZGPUGRAPH_INVALID_ARGUMENT;
    if (graph->resource_count == ZGPUGRAPH_MAX_RESOURCES)
        return ZGPUGRAPH_CAPACITY;
    *resource_id = graph->resource_count++;
    graph->resources[*resource_id] = (struct zgpugraph_resource){
        .desc = *desc,
        .last_write_pass = ZGPUGRAPH_NONE,
        .last_write_edge = ZGPUGRAPH_NONE
    };
    return ZGPUGRAPH_OK;
}

enum zgpugraph_status zgpugraph_add_dependency(struct zgpugraph *graph,
    uint32_t before, uint32_t after)
{
    if (!graph_valid(graph) || before >= graph->pass_count ||
        after >= graph->pass_count) return ZGPUGRAPH_INVALID_ARGUMENT;
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        const struct zgpugraph_dependency *dep = &graph->dependencies[i];
        if (dep->before == before && dep->after == after) return ZGPUGRAPH_OK;
    }
    if (graph->dependency_count == ZGPUGRAPH_MAX_DEPENDENCIES)
        return ZGPUGRAPH_CAPACITY;
    graph->dependencies[graph->dependency_count++] =
        (struct zgpugraph_dependency){before, after};
    return ZGPUGRAPH_OK;
}

static bool access_matches(enum zgpugraph_edge_type type, uint32_t access)
{
    if (!access || (access & ~all_access_mask())) return false;
    if (type == ZGPUGRAPH_READ)
        return (access & read_access_mask()) != 0 &&
               (access & (zgpugraph_write_access_mask() | ZGPUGRAPH_ACCESS_PRESENT)) == 0;
    if (type == ZGPUGRAPH_WRITE)
        return (access & zgpugraph_write_access_mask()) != 0 &&
               (access & (read_access_mask() | ZGPUGRAPH_ACCESS_PRESENT)) == 0;
    if (type == ZGPUGRAPH_PRESENT)
        return access == ZGPUGRAPH_ACCESS_PRESENT;
    return false;
}

static bool edge_args_valid(const struct zgpugraph *graph, uint32_t pass,
    uint32_t resource, enum zgpugraph_edge_type type,
    enum zgpugraph_layout layout, uint32_t access)
{
    if (!graph_valid(graph) || pass >= graph->pass_count ||
        resource >= graph->resource_count) return false;
    if (layout < ZGPUGRAPH_LAYOUT_UNDEFINED ||
        layout >= ZGPUGRAPH_LAYOUT_COUNT) return false;
    if (type == ZGPUGRAPH_PRESENT && layout != ZGPUGRAPH_LAYOUT_PRESENT)
        return false;
    return access_matches(type, access);
}

static enum zgpugraph_status link_readers(struct zgpugraph *graph,
    const struct zgpugraph_edge *edge, uint32_t start)
{
    for (uint32_t i = start; i + 1 < graph->edge_count; ++i) {
        const struct zgpugraph_edge *prior = &graph->edges[i];
        if (prior->resource != edge->resource || prior->type == ZGPUGRAPH_WRITE ||
            prior->pass == edge->pass) continue;
        enum zgpugraph_status status =
            zgpugraph_add_dependency(graph, prior->pass, edge->pass);
        if (status != ZGPUGRAPH_OK) return status;
    }
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status link_write(struct zgpugraph *graph,
    const struct zgpugraph_edge *edge)
{
    struct zgpugraph_resource *resource = &graph->resources[edge->resource];
    if (resource->last_write_pass != ZGPUGRAPH_NONE &&
        resource->last_write_pass != edge->pass) {
        enum zgpugraph_status status = zgpugraph_add_dependency(graph,
            resource->last_write_pass, edge->pass);
        if (status != ZGPUGRAPH_OK) return status;
    }
    uint32_t start = resource->last_write_edge == ZGPUGRAPH_NONE ? 0 :
                     resource->last_write_edge + 1;
    return link_readers(graph, edge, start);
}

static enum zgpugraph_status link_edge(struct zgpugraph *graph,
    const struct zgpugraph_edge *edge)
{
    const struct zgpugraph_resource *resource = &graph->resources[edge->resource];
    if (edge->type == ZGPUGRAPH_WRITE) return link_write(graph, edge);
    if (resource->last_write_pass == ZGPUGRAPH_NONE ||
        resource->last_write_pass == edge->pass) return ZGPUGRAPH_OK;
    return zgpugraph_add_dependency(graph, resource->last_write_pass, edge->pass);
}

enum zgpugraph_status zgpugraph_add_edge(struct zgpugraph *graph,
    uint32_t pass, uint32_t resource, enum zgpugraph_edge_type type,
    enum zgpugraph_layout layout, uint32_t access)
{
    if (!edge_args_valid(graph, pass, resource, type, layout, access))
        return ZGPUGRAPH_INVALID_ARGUMENT;
    if (graph->edge_count == ZGPUGRAPH_MAX_EDGES) return ZGPUGRAPH_CAPACITY;
    for (uint32_t i = 0; i < graph->edge_count; ++i)
        if (graph->edges[i].pass == pass && graph->edges[i].resource == resource)
            return ZGPUGRAPH_CONFLICT;
    uint32_t dependency_count = graph->dependency_count;
    struct zgpugraph_resource saved = graph->resources[resource];
    graph->edges[graph->edge_count++] =
        (struct zgpugraph_edge){pass, resource, type, layout, access};
    const struct zgpugraph_edge *edge = &graph->edges[graph->edge_count - 1];
    enum zgpugraph_status status = link_edge(graph, edge);
    if (status != ZGPUGRAPH_OK) {
        --graph->edge_count;
        graph->dependency_count = dependency_count;
        graph->resources[resource] = saved;
        return status;
    }
    if (type == ZGPUGRAPH_WRITE) {
        graph->resources[resource].last_write_pass = pass;
        graph->resources[resource].last_write_edge = graph->edge_count - 1;
    }
    return ZGPUGRAPH_OK;
}
