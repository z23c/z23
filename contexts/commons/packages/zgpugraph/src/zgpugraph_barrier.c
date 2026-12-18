/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpugraph_internal.h"

#include <string.h>

struct use_state {
    uint32_t pass;
    uint32_t access;
    enum zgpugraph_queue queue;
    enum zgpugraph_layout layout;
    enum zgpugraph_edge_type type;
    bool used;
};

enum zgpugraph_hazard zgpugraph_edge_hazard(enum zgpugraph_edge_type before,
    enum zgpugraph_edge_type after)
{
    if (before == ZGPUGRAPH_WRITE && after == ZGPUGRAPH_WRITE)
        return ZGPUGRAPH_HAZARD_WAW;
    if (before == ZGPUGRAPH_WRITE && after != ZGPUGRAPH_WRITE)
        return ZGPUGRAPH_HAZARD_RAW;
    if (before != ZGPUGRAPH_WRITE && after == ZGPUGRAPH_WRITE)
        return ZGPUGRAPH_HAZARD_WAR;
    return ZGPUGRAPH_HAZARD_NONE;
}

static void init_states(const struct zgpugraph *graph, struct use_state *states)
{
    memset(states, 0, sizeof(*states) * ZGPUGRAPH_MAX_RESOURCES);
    for (uint32_t i = 0; i < graph->resource_count; ++i) {
        const struct zgpugraph_resource_desc *desc = &graph->resources[i].desc;
        states[i].pass = ZGPUGRAPH_NONE;
        states[i].access = desc->initial_access;
        states[i].type = (desc->initial_access & zgpugraph_write_access_mask()) ?
            ZGPUGRAPH_WRITE : ZGPUGRAPH_READ;
        states[i].queue = desc->initial_queue;
        states[i].layout = desc->initial_layout;
    }
}

static enum zgpugraph_status ensure_pair(struct zgpugraph_sync_build *build,
    const struct zgpugraph *graph, uint32_t producer, uint32_t consumer,
    uint32_t resource)
{
    for (uint32_t i = 0; i < build->count; ++i) {
        const struct zgpugraph_sync_pair *pair = &build->pairs[i];
        if (pair->producer == producer && pair->consumer == consumer)
            return ZGPUGRAPH_OK;
    }
    if (build->count == ZGPUGRAPH_MAX_SYNCS) return ZGPUGRAPH_CAPACITY;
    uint32_t id = build->count;
    build->pairs[build->count++] = (struct zgpugraph_sync_pair){
        .id = id, .producer = producer, .consumer = consumer,
        .resource = resource, .signal_queue = graph->passes[producer].queue,
        .wait_queue = graph->passes[consumer].queue
    };
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status append_barrier(struct zgpugraph_compiled *compiled,
    const struct zgpugraph_edge *edge, const struct use_state *state,
    enum zgpugraph_queue queue, enum zgpugraph_hazard hazard)
{
    if (compiled->barrier_count == ZGPUGRAPH_MAX_BARRIERS) return ZGPUGRAPH_CAPACITY;
    uint32_t flags = 0;
    if (state->layout != edge->layout) flags |= ZGPUGRAPH_BARRIER_LAYOUT;
    if (state->used && state->queue != queue) flags |= ZGPUGRAPH_BARRIER_OWNERSHIP;
    compiled->barriers[compiled->barrier_count++] = (struct zgpugraph_barrier){
        .pass = edge->pass, .resource = edge->resource,
        .src_queue = state->queue, .dst_queue = queue,
        .old_layout = state->layout, .new_layout = edge->layout,
        .src_access = state->access, .dst_access = edge->access,
        .hazard = hazard, .flags = flags
    };
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status initial_queue(struct use_state *state,
    enum zgpugraph_queue queue)
{
    if (state->used || state->queue == queue) return ZGPUGRAPH_OK;
    if (state->layout != ZGPUGRAPH_LAYOUT_UNDEFINED || state->access)
        return ZGPUGRAPH_CONFLICT;
    state->queue = queue;
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status process_edge(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled, struct use_state *state,
    const struct zgpugraph_edge *edge, struct zgpugraph_sync_build *sync)
{
    enum zgpugraph_queue queue = graph->passes[edge->pass].queue;
    enum zgpugraph_status status = initial_queue(state, queue);
    if (status != ZGPUGRAPH_OK) return status;
    bool queue_changed = state->used && state->queue != queue;
    enum zgpugraph_hazard hazard = (state->used || state->access) ?
        zgpugraph_edge_hazard(state->type, edge->type) : ZGPUGRAPH_HAZARD_NONE;
    if (state->layout != edge->layout || queue_changed ||
        hazard != ZGPUGRAPH_HAZARD_NONE) {
        status = append_barrier(compiled, edge, state, queue, hazard);
        if (status != ZGPUGRAPH_OK) return status;
    }
    if (queue_changed) {
        status = ensure_pair(sync, graph, state->pass, edge->pass, edge->resource);
        if (status != ZGPUGRAPH_OK) return status;
    }
    state->pass = edge->pass;
    state->access = edge->access;
    state->queue = queue;
    state->layout = edge->layout;
    state->type = edge->type;
    state->used = true;
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status alias_transitions(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled, struct zgpugraph_sync_build *sync,
    const struct use_state *states, const struct zgpugraph_allocation *next)
{
    const struct zgpugraph_compiled_pass *pass = &compiled->passes[next->first_use];
    const struct zgpugraph_edge *edge = NULL;
    for (uint32_t i = 0; i < graph->edge_count; ++i) {
        if (graph->edges[i].pass == pass->id && graph->edges[i].resource == next->resource) {
            edge = &graph->edges[i];
            break;
        }
    }
    if (!edge) return ZGPUGRAPH_CONFLICT;
    for (uint32_t i = 0; i < compiled->allocation_count; ++i) {
        const struct zgpugraph_allocation *prior = &compiled->allocations[i];
        if (prior->last_use >= next->first_use ||
            prior->offset + prior->size <= next->offset ||
            next->offset + next->size <= prior->offset) continue;
        const struct use_state *src = &states[prior->resource];
        if (src->queue != pass->queue) {
            enum zgpugraph_status status = ensure_pair(sync, graph, src->pass,
                pass->id, next->resource);
            if (status != ZGPUGRAPH_OK) return status;
        }
        if (compiled->barrier_count == ZGPUGRAPH_MAX_BARRIERS) return ZGPUGRAPH_CAPACITY;
        compiled->barriers[compiled->barrier_count++] = (struct zgpugraph_barrier){
            .pass = pass->id, .resource = next->resource,
            .src_queue = src->queue, .dst_queue = pass->queue,
            .old_layout = ZGPUGRAPH_LAYOUT_UNDEFINED, .new_layout = edge->layout,
            .src_access = src->access, .dst_access = edge->access,
            .hazard = zgpugraph_edge_hazard(src->type, edge->type),
            .flags = ZGPUGRAPH_BARRIER_ALIAS
        };
    }
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status resource_transitions(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled, struct zgpugraph_sync_build *sync)
{
    struct use_state states[ZGPUGRAPH_MAX_RESOURCES];
    init_states(graph, states);
    for (uint32_t i = 0; i < compiled->pass_count; ++i) {
        struct zgpugraph_compiled_pass *pass = &compiled->passes[i];
        pass->first_barrier = compiled->barrier_count;
        for (uint32_t j = 0; j < compiled->allocation_count; ++j) {
            const struct zgpugraph_allocation *next = &compiled->allocations[j];
            if (next->first_use != i) continue;
            enum zgpugraph_status status = alias_transitions(graph, compiled,
                sync, states, next);
            if (status != ZGPUGRAPH_OK) return status;
        }
        for (uint32_t j = 0; j < graph->edge_count; ++j) {
            const struct zgpugraph_edge *edge = &graph->edges[j];
            if (edge->pass != pass->id) continue;
            enum zgpugraph_status status =
                process_edge(graph, compiled, &states[edge->resource], edge, sync);
            if (status != ZGPUGRAPH_OK) return status;
        }
        pass->barrier_count = compiled->barrier_count - pass->first_barrier;
    }
    return ZGPUGRAPH_OK;
}

static void dependency_reachability(const struct zgpugraph *graph,
    const struct zgpugraph_compiled *compiled,
    bool reachable[ZGPUGRAPH_MAX_PASSES][ZGPUGRAPH_MAX_PASSES])
{
    memset(reachable, 0, sizeof(bool) * ZGPUGRAPH_MAX_PASSES *
           ZGPUGRAPH_MAX_PASSES);
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        struct zgpugraph_dependency dep = graph->dependencies[i];
        if (zgpugraph_pass_position(compiled, dep.before, NULL) &&
            zgpugraph_pass_position(compiled, dep.after, NULL))
            reachable[dep.before][dep.after] = true;
    }
    for (uint32_t k = 0; k < graph->pass_count; ++k)
        for (uint32_t i = 0; i < graph->pass_count; ++i)
            if (reachable[i][k])
                for (uint32_t j = 0; j < graph->pass_count; ++j)
                    if (reachable[k][j]) reachable[i][j] = true;
}

static bool redundant_dependency(const struct zgpugraph *graph,
    const bool reachable[ZGPUGRAPH_MAX_PASSES][ZGPUGRAPH_MAX_PASSES],
    const struct zgpugraph_dependency *dep)
{
    for (uint32_t i = 0; i < graph->pass_count; ++i)
        if (reachable[dep->before][i] && reachable[i][dep->after]) return true;
    return false;
}

static enum zgpugraph_status explicit_transitions(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled, struct zgpugraph_sync_build *sync)
{
    bool reachable[ZGPUGRAPH_MAX_PASSES][ZGPUGRAPH_MAX_PASSES];
    dependency_reachability(graph, compiled, reachable);
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        const struct zgpugraph_dependency *dep = &graph->dependencies[i];
        if (!zgpugraph_pass_position(compiled, dep->before, NULL) ||
            !zgpugraph_pass_position(compiled, dep->after, NULL)) continue;
        enum zgpugraph_queue before = graph->passes[dep->before].queue;
        enum zgpugraph_queue after = graph->passes[dep->after].queue;
        if (before == after || redundant_dependency(graph, reachable, dep)) continue;
        enum zgpugraph_status status = ensure_pair(sync, graph, dep->before,
            dep->after, ZGPUGRAPH_NONE);
        if (status != ZGPUGRAPH_OK) return status;
    }
    return ZGPUGRAPH_OK;
}

static void emit_pairs(const struct zgpugraph_sync_build *sync,
    struct zgpugraph_compiled *compiled)
{
    for (uint32_t i = 0; i < sync->count; ++i) {
        const struct zgpugraph_sync_pair *pair = &sync->pairs[i];
        compiled->waits[compiled->wait_count++] = (struct zgpugraph_semaphore){
            .id = pair->id, .pass = pair->consumer, .other_pass = pair->producer,
            .resource = pair->resource, .queue = pair->wait_queue
        };
        compiled->signals[compiled->signal_count++] = (struct zgpugraph_semaphore){
            .id = pair->id, .pass = pair->producer, .other_pass = pair->consumer,
            .resource = pair->resource, .queue = pair->signal_queue
        };
    }
}

static bool sync_before(const struct zgpugraph_compiled *compiled,
    const struct zgpugraph_semaphore *a, const struct zgpugraph_semaphore *b)
{
    uint32_t a_pos = 0, b_pos = 0;
    (void)zgpugraph_pass_position(compiled, a->pass, &a_pos);
    (void)zgpugraph_pass_position(compiled, b->pass, &b_pos);
    return a_pos < b_pos || (a_pos == b_pos && a->id < b->id);
}

static void sort_sync(const struct zgpugraph_compiled *compiled,
    struct zgpugraph_semaphore *items, uint32_t count)
{
    for (uint32_t i = 1; i < count; ++i) {
        struct zgpugraph_semaphore item = items[i];
        uint32_t j = i;
        while (j && sync_before(compiled, &item, &items[j - 1])) {
            items[j] = items[j - 1];
            --j;
        }
        items[j] = item;
    }
}

static void sync_ranges(struct zgpugraph_compiled *compiled,
    struct zgpugraph_semaphore *items, uint32_t count, bool signals)
{
    uint32_t first = 0;
    for (uint32_t i = 0; i < compiled->pass_count; ++i) {
        struct zgpugraph_compiled_pass *pass = &compiled->passes[i];
        uint32_t end = first;
        while (end < count && items[end].pass == pass->id) ++end;
        if (signals) {
            pass->first_signal = first;
            pass->signal_count = end - first;
        } else {
            pass->first_wait = first;
            pass->wait_count = end - first;
        }
        first = end;
    }
}

enum zgpugraph_status zgpugraph_barriers(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled)
{
    struct zgpugraph_sync_build sync = {0};
    enum zgpugraph_status status = resource_transitions(graph, compiled, &sync);
    if (status != ZGPUGRAPH_OK) return status;
    status = explicit_transitions(graph, compiled, &sync);
    if (status != ZGPUGRAPH_OK) return status;
    emit_pairs(&sync, compiled);
    sort_sync(compiled, compiled->waits, compiled->wait_count);
    sort_sync(compiled, compiled->signals, compiled->signal_count);
    sync_ranges(compiled, compiled->waits, compiled->wait_count, false);
    sync_ranges(compiled, compiled->signals, compiled->signal_count, true);
    return ZGPUGRAPH_OK;
}
