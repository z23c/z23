/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "schedule.h"

typedef struct {
    const zjd_graph *graph;
    size_t begin, end, grain, count;
    uint64_t affinity;
} submission;

static uint64_t pool_mask(const zje_pool *pool)
{
    return (UINT64_C(1) << pool->storage.worker_count) - 1;
}

static bool eligible(const zje_pool *pool, uint64_t mask)
{
    return !mask || (mask & pool_mask(pool));
}

static size_t find_slots(const zje_pool *pool, size_t count)
{
    if (!count)
        return 0;
    size_t available = 0;
    for (size_t i = 0; i < pool->storage.slot_count; ++i) {
        if (pool->storage.slots[i].batch)
            available = 0;
        else if (++available == count)
            return i + 1 - count;
    }
    return ZJD_NOT_FOUND;
}

static void initialize_slots(zje_batch *batch, const submission *plan)
{
    zje_slot *slots = batch->pool->storage.slots + batch->first;
    uint64_t workers = pool_mask(batch->pool);
    size_t begin = plan->begin;
    for (size_t i = 0; i < plan->count; ++i) {
        zje_slot *slot = &slots[i];
        size_t width = plan->end - begin;
        if (width > plan->grain)
            width = plan->grain;
        const zjd_node *node = plan->graph ? &plan->graph->nodes[i] : NULL;
        slot->batch = batch;
        slot->begin = begin;
        slot->end = begin + width;
        uint64_t mask = (node ? node->job.worker_affinity_mask : plan->affinity) & workers;
        slot->affinity = mask == workers ? 0 : mask;
        atomic_init(&slot->predecessors, node ? node->fanin : 0);
        atomic_init(&slot->cancelled, false);
        slot->state = ZJD_PENDING;
        batch->work.results[i] = 0;
        begin = slot->end;
    }
}

static zjd_status submit(zje_pool *pool, zje_batch *batch, zje_work work,
                         const submission *plan)
{
    if (plan->count > work.result_capacity || plan->count > pool->storage.slot_count)
        return ZJD_ERR_CAPACITY;
    if (!batch || !work.run || (plan->count && !work.results))
        return ZJD_ERR_ARGUMENT;
    mtx_lock(&pool->lock);
    if (batch->pool) {
        mtx_unlock(&pool->lock);
        return ZJD_ERR_STATE;
    }
    size_t first = find_slots(pool, plan->count);
    if (first == ZJD_NOT_FOUND) {
        mtx_unlock(&pool->lock);
        return ZJD_ERR_CAPACITY;
    }
    *batch = (zje_batch){.pool = pool, .graph = plan->graph, .work = work,
                         .first = first, .count = plan->count,
                         .remaining = plan->count, .started = zje_now_ns()};
    initialize_slots(batch, plan);
    pool->outstanding += plan->count;
    for (size_t i = first; i < first + plan->count; ++i)
        if (!atomic_load(&pool->storage.slots[i].predecessors))
            zje_enqueue(pool, NULL, (uint32_t)i);
    if (plan->count)
        cnd_broadcast(&pool->work_ready);
    else
        zje_batch_finished(batch);
    mtx_unlock(&pool->lock);
    return ZJD_OK;
}

zjd_status zje_submit(zje_pool *pool, zje_batch *batch, zje_work work,
                      uint64_t affinity)
{
    if (!pool)
        return ZJD_ERR_ARGUMENT;
    if (!eligible(pool, affinity))
        return ZJD_ERR_AFFINITY;
    return submit(pool, batch, work, &(submission){.end = 1, .grain = 1, .count = 1,
                                                   .affinity = affinity});
}

zjd_status zje_submit_graph(zje_pool *pool, zje_batch *batch, zje_work work,
                            const zjd_graph *graph)
{
    if (!pool || !graph || !graph->sealed)
        return ZJD_ERR_ARGUMENT;
    for (size_t i = 0; i < graph->node_count; ++i)
        if (!eligible(pool, graph->nodes[i].job.worker_affinity_mask))
            return ZJD_ERR_AFFINITY;
    return submit(pool, batch, work, &(submission){.graph = graph, .grain = 1,
                                                   .end = graph->node_count,
                                                   .count = graph->node_count});
}

static size_t divide_round_up(size_t n, size_t divisor)
{
    return n / divisor + (n % divisor != 0);
}

zjd_status zje_parallel_for(zje_pool *pool, zje_batch *batch, zje_work work,
                            size_t begin, size_t end, size_t grain,
                            uint64_t affinity)
{
    if (!pool || begin > end)
        return ZJD_ERR_ARGUMENT;
    if (!eligible(pool, affinity))
        return ZJD_ERR_AFFINITY;
    size_t length = end - begin;
    if (!grain) {
        size_t target = 4u * pool->storage.worker_count;
        if (target > pool->storage.slot_count)
            target = pool->storage.slot_count;
        if (work.result_capacity && target > work.result_capacity)
            target = work.result_capacity;
        grain = length ? divide_round_up(length, target) : 1;
    }
    return submit(pool, batch, work, &(submission){.begin = begin, .end = end,
                                                   .grain = grain, .affinity = affinity,
                                                   .count = divide_round_up(length, grain)});
}

static bool terminal(zjd_state state)
{
    return state == ZJD_SUCCEEDED || state == ZJD_FAILED || state == ZJD_CANCELLED;
}

static bool request_cancel(zje_slot *slot)
{
    return !terminal(slot->state) && !atomic_exchange(&slot->cancelled, true);
}

bool zje_cancel_job(zje_batch *batch, size_t index)
{
    if (!batch || !batch->pool || index >= batch->count)
        return false;
    zje_pool *pool = batch->pool;
    mtx_lock(&pool->lock);
    bool changed = request_cancel(&pool->storage.slots[batch->first + index]);
    mtx_unlock(&pool->lock);
    return changed;
}

bool zje_cancel(zje_batch *batch)
{
    if (!batch || !batch->pool)
        return false;
    zje_pool *pool = batch->pool;
    mtx_lock(&pool->lock);
    bool changed = false;
    for (size_t i = 0; i < batch->count; ++i)
        changed |= request_cancel(&pool->storage.slots[batch->first + i]);
    mtx_unlock(&pool->lock);
    return changed;
}

zjd_status zje_wait_job(zje_batch *batch, size_t index, zjd_state *state)
{
    if (!batch || !batch->pool || index >= batch->count || !state)
        return ZJD_ERR_ARGUMENT;
    zje_pool *pool = batch->pool;
    zje_slot *slot = &pool->storage.slots[batch->first + index];
    mtx_lock(&pool->lock);
    while (!terminal(slot->state))
        cnd_wait(&pool->changed, &pool->lock);
    *state = slot->state;
    mtx_unlock(&pool->lock);
    return ZJD_OK;
}

zjd_status zje_wait(zje_batch *batch, zje_report *report)
{
    if (!batch || !batch->pool)
        return ZJD_ERR_ARGUMENT;
    zje_pool *pool = batch->pool;
    mtx_lock(&pool->lock);
    while (batch->remaining)
        cnd_wait(&pool->changed, &pool->lock);
    if (report)
        *report = batch->report;
    mtx_unlock(&pool->lock);
    return ZJD_OK;
}

zjd_status zje_merge(zje_batch *batch, zje_merge_fn visit, void *context)
{
    if (!visit)
        return ZJD_ERR_ARGUMENT;
    zjd_status status = zje_wait(batch, NULL);
    if (status != ZJD_OK)
        return status;
    const zje_slot *slots = batch->pool->storage.slots + batch->first;
    for (size_t i = 0; i < batch->count; ++i) {
        zjd_state state = slots[i].state;
        visit(context, i, state, state == ZJD_SUCCEEDED ? &batch->work.results[i] : NULL);
    }
    return ZJD_OK;
}

zjd_status zje_release(zje_batch *batch)
{
    if (!batch || !batch->pool)
        return ZJD_ERR_ARGUMENT;
    zje_pool *pool = batch->pool;
    mtx_lock(&pool->lock);
    if (batch->remaining) {
        mtx_unlock(&pool->lock);
        return ZJD_ERR_STATE;
    }
    for (size_t i = 0; i < batch->count; ++i)
        pool->storage.slots[batch->first + i].batch = NULL;
    batch->pool = NULL;
    mtx_unlock(&pool->lock);
    return ZJD_OK;
}
