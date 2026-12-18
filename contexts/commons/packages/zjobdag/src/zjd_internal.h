/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJD_INTERNAL_H
#define ZJD_INTERNAL_H

#include "zjobdag/zjobdag.h"

#define ZJD_GRAPH_MARK UINT32_C(0x4a444747)
#define ZJD_DEQUE_MARK UINT32_C(0x4a444451)
#define ZJD_RUNTIME_MARK UINT32_C(0x4a444452)
#define ZJD_HASH_BASIS UINT64_C(14695981039346656037)
#define ZJD_HASH_PRIME UINT64_C(1099511628211)

static inline bool zjd_bytes(size_t count, size_t size, size_t *bytes)
{
    if (size && count > SIZE_MAX / size)
        return false;
    *bytes = count * size;
    return true;
}

static inline bool zjd_overlaps(const void *a, size_t a_bytes,
                                const void *b, size_t b_bytes)
{
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;
    if (a_bytes > UINTPTR_MAX - x || b_bytes > UINTPTR_MAX - y)
        return true;
    return a_bytes && b_bytes && x < y + b_bytes && y < x + a_bytes;
}

static inline bool zjd_graph_ok(const zjd_graph *graph)
{
    return graph && graph->marker == ZJD_GRAPH_MARK &&
           graph->nodes && graph->order && graph->node_capacity &&
           graph->node_count <= graph->node_capacity &&
           graph->edge_count <= graph->edge_capacity &&
           graph->order_capacity >= graph->node_capacity;
}

static inline bool zjd_deque_ok(const zjd_deque *deque)
{
    return deque && deque->marker == ZJD_DEQUE_MARK && deque->slots &&
           deque->capacity && deque->top < deque->capacity &&
           deque->length <= deque->capacity;
}

static inline bool zjd_runtime_ok(const zjd_runtime *runtime)
{
    return runtime && runtime->marker == ZJD_RUNTIME_MARK &&
           zjd_graph_ok(runtime->graph) && runtime->workers &&
           runtime->storage && runtime->worker_count &&
           runtime->worker_count <= ZJD_MAX_WORKERS && runtime->queue_capacity;
}

static inline void zjd_hash_u64(uint64_t *digest, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        *digest ^= value & UINT64_C(255);
        *digest *= ZJD_HASH_PRIME;
        value >>= 8;
    }
}

#endif
