/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgpugraph_internal.h"

#include <string.h>

static uint64_t hash_byte(uint64_t hash, uint8_t byte)
{
    return (hash ^ byte) * UINT64_C(1099511628211);
}

static uint64_t hash_u32(uint64_t hash, uint32_t value)
{
    for (uint32_t i = 0; i < 4; ++i) {
        hash = hash_byte(hash, (uint8_t)value);
        value >>= 8;
    }
    return hash;
}

static uint64_t hash_u64(uint64_t hash, uint64_t value)
{
    for (uint32_t i = 0; i < 8; ++i) {
        hash = hash_byte(hash, (uint8_t)value);
        value >>= 8;
    }
    return hash;
}

static uint64_t hash_pass(uint64_t hash,
    const struct zgpugraph_compiled_pass *pass)
{
    hash = hash_u32(hash, pass->id);
    hash = hash_u32(hash, (uint32_t)pass->queue);
    hash = hash_u32(hash, pass->first_barrier);
    hash = hash_u32(hash, pass->barrier_count);
    hash = hash_u32(hash, pass->first_wait);
    hash = hash_u32(hash, pass->wait_count);
    hash = hash_u32(hash, pass->first_signal);
    return hash_u32(hash, pass->signal_count);
}

static uint64_t hash_barrier(uint64_t hash,
    const struct zgpugraph_barrier *barrier)
{
    hash = hash_u32(hash, barrier->pass);
    hash = hash_u32(hash, barrier->resource);
    hash = hash_u32(hash, (uint32_t)barrier->src_queue);
    hash = hash_u32(hash, (uint32_t)barrier->dst_queue);
    hash = hash_u32(hash, (uint32_t)barrier->old_layout);
    hash = hash_u32(hash, (uint32_t)barrier->new_layout);
    hash = hash_u32(hash, barrier->src_access);
    hash = hash_u32(hash, barrier->dst_access);
    hash = hash_u32(hash, (uint32_t)barrier->hazard);
    return hash_u32(hash, barrier->flags);
}

static uint64_t hash_semaphore(uint64_t hash,
    const struct zgpugraph_semaphore *semaphore)
{
    hash = hash_u32(hash, semaphore->id);
    hash = hash_u32(hash, semaphore->pass);
    hash = hash_u32(hash, semaphore->other_pass);
    hash = hash_u32(hash, semaphore->resource);
    return hash_u32(hash, (uint32_t)semaphore->queue);
}

static uint64_t hash_allocation(uint64_t hash,
    const struct zgpugraph_allocation *allocation)
{
    hash = hash_u32(hash, allocation->resource);
    hash = hash_u32(hash, allocation->first_use);
    hash = hash_u32(hash, allocation->last_use);
    hash = hash_u64(hash, allocation->size);
    hash = hash_u64(hash, allocation->alignment);
    return hash_u64(hash, allocation->offset);
}

uint64_t zgpugraph_compiled_digest(const struct zgpugraph_compiled *compiled)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = hash_u32(hash, 1);
    hash = hash_u32(hash, compiled->pass_count);
    hash = hash_u32(hash, compiled->barrier_count);
    hash = hash_u32(hash, compiled->wait_count);
    hash = hash_u32(hash, compiled->signal_count);
    hash = hash_u32(hash, compiled->allocation_count);
    hash = hash_u64(hash, compiled->heap_size);
    for (uint32_t i = 0; i < compiled->pass_count; ++i)
        hash = hash_pass(hash, &compiled->passes[i]);
    for (uint32_t i = 0; i < compiled->barrier_count; ++i)
        hash = hash_barrier(hash, &compiled->barriers[i]);
    for (uint32_t i = 0; i < compiled->wait_count; ++i)
        hash = hash_semaphore(hash, &compiled->waits[i]);
    for (uint32_t i = 0; i < compiled->signal_count; ++i)
        hash = hash_semaphore(hash, &compiled->signals[i]);
    for (uint32_t i = 0; i < compiled->allocation_count; ++i)
        hash = hash_allocation(hash, &compiled->allocations[i]);
    return hash;
}

enum zgpugraph_status zgpugraph_compile(struct zgpugraph *graph)
{
    if (!graph || !graph->initialized) return ZGPUGRAPH_INVALID_ARGUMENT;
    struct zgpugraph_compiled next;
    memset(&next, 0, sizeof(next));
    enum zgpugraph_status status = zgpugraph_schedule(graph, &next);
    if (status == ZGPUGRAPH_OK) status = zgpugraph_alias(graph, &next);
    if (status == ZGPUGRAPH_OK) status = zgpugraph_barriers(graph, &next);
    if (status != ZGPUGRAPH_OK) return status;
    next.digest = zgpugraph_compiled_digest(&next);
    next.valid = true;
    graph->compiled = next;
    return ZGPUGRAPH_OK;
}

const struct zgpugraph_compiled *zgpugraph_get_compiled(
    const struct zgpugraph *graph)
{
    if (!graph || !graph->initialized || !graph->compiled.valid) return NULL;
    return &graph->compiled;
}

uint64_t zgpugraph_digest(const struct zgpugraph *graph)
{
    const struct zgpugraph_compiled *compiled = zgpugraph_get_compiled(graph);
    return compiled ? compiled->digest : 0;
}
