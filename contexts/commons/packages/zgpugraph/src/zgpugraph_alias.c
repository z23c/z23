/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpugraph_internal.h"

#include <string.h>

struct block {
    uint64_t offset;
    uint64_t size;
};

struct allocator {
    uint64_t heap_size;
    uint32_t block_count;
    struct block blocks[ZGPUGRAPH_MAX_RESOURCES + 1];
};

struct allocation_meta {
    uint64_t reservation_offset;
    uint64_t reservation_size;
    bool active;
};

static uint32_t allocation_index(const struct zgpugraph_compiled *compiled,
    uint32_t resource)
{
    for (uint32_t i = 0; i < compiled->allocation_count; ++i)
        if (compiled->allocations[i].resource == resource) return i;
    return compiled->allocation_count;
}

static enum zgpugraph_status touch_resource(struct zgpugraph_compiled *compiled,
    const struct zgpugraph_edge *edge, uint32_t position)
{
    uint32_t index = allocation_index(compiled, edge->resource);
    if (index == ZGPUGRAPH_MAX_RESOURCES) return ZGPUGRAPH_CAPACITY;
    if (index == compiled->allocation_count) {
        ++compiled->allocation_count;
        compiled->allocations[index] = (struct zgpugraph_allocation){
            .resource = edge->resource, .first_use = position,
            .last_use = position
        };
    }
    compiled->allocations[index].last_use = position;
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status lifetimes(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled)
{
    for (uint32_t i = 0; i < compiled->pass_count; ++i) {
        for (uint32_t j = 0; j < graph->edge_count; ++j) {
            const struct zgpugraph_edge *edge = &graph->edges[j];
            if (edge->pass != compiled->passes[i].id ||
                !graph->resources[edge->resource].desc.transient) continue;
            enum zgpugraph_status status = touch_resource(compiled, edge, i);
            if (status != ZGPUGRAPH_OK) return status;
            struct zgpugraph_allocation *allocation = &compiled->allocations[
                allocation_index(compiled, edge->resource)];
            allocation->size = graph->resources[edge->resource].desc.size;
            allocation->alignment = graph->resources[edge->resource].desc.alignment;
        }
    }
    return ZGPUGRAPH_OK;
}

static bool allocation_before(const struct zgpugraph_allocation *a,
    const struct zgpugraph_allocation *b)
{
    if (a->first_use != b->first_use) return a->first_use < b->first_use;
    if (a->last_use != b->last_use) return a->last_use < b->last_use;
    return a->resource < b->resource;
}

static void sort_allocations(struct zgpugraph_compiled *compiled)
{
    for (uint32_t i = 1; i < compiled->allocation_count; ++i) {
        struct zgpugraph_allocation item = compiled->allocations[i];
        uint32_t j = i;
        while (j && allocation_before(&item, &compiled->allocations[j - 1])) {
            compiled->allocations[j] = compiled->allocations[j - 1];
            --j;
        }
        compiled->allocations[j] = item;
    }
}

static void build_reachability(const struct zgpugraph *graph,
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

static bool ordered_before(const struct zgpugraph_compiled *compiled,
    const bool reachable[ZGPUGRAPH_MAX_PASSES][ZGPUGRAPH_MAX_PASSES],
    uint32_t before, uint32_t after)
{
    uint32_t a = 0, b = 0;
    if (!zgpugraph_pass_position(compiled, before, &a) ||
        !zgpugraph_pass_position(compiled, after, &b) || a >= b) return false;
    if (compiled->passes[a].queue == compiled->passes[b].queue) return true;
    return reachable[before][after];
}

static bool align_up(uint64_t value, uint64_t alignment, uint64_t *result)
{
    uint64_t mask = alignment - 1;
    if (value > UINT64_MAX - mask) return false;
    *result = (value + mask) & ~mask;
    return true;
}

static void remove_block(struct allocator *allocator, uint32_t index)
{
    --allocator->block_count;
    if (index < allocator->block_count)
        memmove(&allocator->blocks[index], &allocator->blocks[index + 1],
                (allocator->block_count - index) * sizeof(*allocator->blocks));
}

static enum zgpugraph_status reserve(struct allocator *allocator, uint64_t size,
    uint64_t alignment, struct allocation_meta *meta, uint64_t *offset)
{
    for (uint32_t i = 0; i < allocator->block_count; ++i) {
        struct block *block = &allocator->blocks[i];
        uint64_t aligned;
        if (!align_up(block->offset, alignment, &aligned)) return ZGPUGRAPH_OVERFLOW;
        uint64_t padding = aligned - block->offset;
        if (padding > block->size || size > block->size - padding) continue;
        *meta = (struct allocation_meta){block->offset, padding + size, true};
        *offset = aligned;
        block->offset += meta->reservation_size;
        block->size -= meta->reservation_size;
        if (!block->size) remove_block(allocator, i);
        return ZGPUGRAPH_OK;
    }
    uint64_t aligned;
    if (!align_up(allocator->heap_size, alignment, &aligned) ||
        size > UINT64_MAX - aligned) return ZGPUGRAPH_OVERFLOW;
    *meta = (struct allocation_meta){allocator->heap_size,
        aligned - allocator->heap_size + size, true};
    *offset = aligned;
    allocator->heap_size = aligned + size;
    return ZGPUGRAPH_OK;
}

static void merge_block(struct allocator *allocator, uint32_t index)
{
    if (index + 1 >= allocator->block_count) return;
    struct block *left = &allocator->blocks[index];
    const struct block *right = &allocator->blocks[index + 1];
    if (left->offset + left->size != right->offset) return;
    left->size += right->size;
    remove_block(allocator, index + 1);
}

static enum zgpugraph_status release(struct allocator *allocator,
    const struct allocation_meta *meta)
{
    if (allocator->block_count == ZGPUGRAPH_MAX_RESOURCES + 1)
        return ZGPUGRAPH_CAPACITY;
    uint32_t position = 0;
    while (position < allocator->block_count &&
           allocator->blocks[position].offset < meta->reservation_offset)
        ++position;
    for (uint32_t i = allocator->block_count; i > position; --i)
        allocator->blocks[i] = allocator->blocks[i - 1];
    ++allocator->block_count;
    allocator->blocks[position] =
        (struct block){meta->reservation_offset, meta->reservation_size};
    merge_block(allocator, position);
    if (position) merge_block(allocator, position - 1);
    return ZGPUGRAPH_OK;
}

static enum zgpugraph_status release_expired(struct allocator *allocator,
    const struct zgpugraph_compiled *compiled,
    const bool reachable[ZGPUGRAPH_MAX_PASSES][ZGPUGRAPH_MAX_PASSES],
    struct allocation_meta *meta, uint32_t current)
{
    const struct zgpugraph_allocation *next = &compiled->allocations[current];
    for (uint32_t i = 0; i < current; ++i) {
        const struct zgpugraph_allocation *prior = &compiled->allocations[i];
        if (!meta[i].active || prior->last_use >= next->first_use) continue;
        uint32_t last_pass = compiled->passes[prior->last_use].id;
        uint32_t first_pass = compiled->passes[next->first_use].id;
        if (!ordered_before(compiled, reachable, last_pass, first_pass)) continue;
        enum zgpugraph_status status = release(allocator, &meta[i]);
        if (status != ZGPUGRAPH_OK) return status;
        meta[i].active = false;
    }
    return ZGPUGRAPH_OK;
}

enum zgpugraph_status zgpugraph_alias(const struct zgpugraph *graph,
    struct zgpugraph_compiled *compiled)
{
    enum zgpugraph_status status = lifetimes(graph, compiled);
    if (status != ZGPUGRAPH_OK) return status;
    sort_allocations(compiled);
    bool reachable[ZGPUGRAPH_MAX_PASSES][ZGPUGRAPH_MAX_PASSES];
    build_reachability(graph, compiled, reachable);
    struct allocator allocator = {0};
    struct allocation_meta meta[ZGPUGRAPH_MAX_RESOURCES] = {{0}};
    for (uint32_t i = 0; i < compiled->allocation_count; ++i) {
        struct zgpugraph_allocation *allocation = &compiled->allocations[i];
        status = release_expired(&allocator, compiled, reachable, meta, i);
        if (status != ZGPUGRAPH_OK) return status;
        status = reserve(&allocator, allocation->size, allocation->alignment,
                         &meta[i], &allocation->offset);
        if (status != ZGPUGRAPH_OK) return status;
    }
    compiled->heap_size = allocator.heap_size;
    return ZGPUGRAPH_OK;
}
