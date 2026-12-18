/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "schedule.h"
#include <time.h>

#define NO_JOB UINT32_MAX

uint64_t zje_now_ns(void)
{
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC || now.tv_sec < 0)
        return 0;
    uint64_t seconds = (uint64_t)now.tv_sec;
    uint64_t nanos = (uint64_t)now.tv_nsec;
    if (seconds > (UINT64_MAX - nanos) / UINT64_C(1000000000))
        return 0;
    return seconds * UINT64_C(1000000000) + nanos;
}

void zje_batch_finished(zje_batch *batch)
{
    uint64_t end = zje_now_ns();
    if (batch->started && end >= batch->started)
        batch->report.elapsed_ns = end - batch->started;
    if (batch->pool->storage.profile)
        (void)zprof_frame_push(batch->pool->storage.profile, batch->report.elapsed_ns);
}

/* The ring can hold every admitted slot. Each slot is enqueued once, so the
 * owner can always push. Atomic entries protect speculative thief reads
 * across ring reuse. All deque accesses are sequentially consistent. */
static void push(zje_deque *deque, uint32_t index)
{
    uint64_t bottom = atomic_load(&deque->bottom);
    atomic_store(&deque->items[bottom & deque->mask], index);
    atomic_store(&deque->bottom, bottom + 1);
}

static uint32_t pop(zje_deque *deque)
{
    uint64_t bottom = atomic_load(&deque->bottom) - 1;
    atomic_store(&deque->bottom, bottom);
    uint64_t top = atomic_load(&deque->top);
    uint64_t distance = bottom - top;
    if (distance <= deque->mask && distance != 0)
        return atomic_load(&deque->items[bottom & deque->mask]);
    uint32_t index = NO_JOB;
    if (distance == 0) {
        index = atomic_load(&deque->items[bottom & deque->mask]);
        if (!atomic_compare_exchange_strong(&deque->top, &top, top + 1))
            index = NO_JOB;
    }
    atomic_store(&deque->bottom, bottom + 1);
    return index;
}

static uint32_t steal(zje_deque *deque)
{
    uint64_t top = atomic_load(&deque->top);
    for (;;) {
        uint64_t distance = atomic_load(&deque->bottom) - top;
        if (!distance || distance > (uint64_t)deque->mask + 1)
            return NO_JOB;
        uint32_t index = atomic_load(&deque->items[top & deque->mask]);
        if (atomic_compare_exchange_strong(&deque->top, &top, top + 1))
            return index;
    }
}

void zje_enqueue(zje_pool *pool, zje_worker *owner, uint32_t index)
{
    uint64_t mask = pool->storage.slots[index].affinity;
    if (!mask && owner) {
        push(&owner->deque, index);
        return;
    }
    zconc_mpmc *queue = &pool->ingress;
    if (mask) {
        unsigned worker = index % pool->storage.worker_count;
        while (!(mask & (UINT64_C(1) << worker)))
            worker = (worker + 1) % pool->storage.worker_count;
        queue = &pool->storage.workers[worker].inbox;
    }
    /* All producers hold the mutex, and each queue fits every live slot. */
    while (!zconc_mpmc_push(queue, index))
        thrd_yield();
}

static uint32_t receive(zconc_mpmc *queue)
{
    uint64_t tail;
    do {
        tail = atomic_load(&queue->tail);
        uint32_t index;
        if (zconc_mpmc_pop(queue, &index))
            return index;
    } while (tail != atomic_load(&queue->tail));
    return NO_JOB;
}

static uint32_t find_job(zje_worker *worker, bool *stolen)
{
    zje_pool *pool = worker->pool;
    *stolen = false;
    uint32_t index = receive(&worker->inbox);
    if (index != NO_JOB)
        return index;
    index = pop(&worker->deque);
    if (index != NO_JOB)
        return index;
    unsigned count = pool->storage.worker_count;
    for (unsigned i = 1; i < count; ++i) {
        zje_worker *victim = &pool->storage.workers[(worker->id + i) % count];
        index = steal(&victim->deque);
        if (index != NO_JOB) {
            *stolen = true;
            return index;
        }
    }
    return receive(&pool->ingress);
}

static bool release_successors(zje_worker *worker, zje_slot *slot,
                               zjd_state state)
{
    zje_batch *batch = slot->batch;
    const zjd_graph *graph = batch->graph;
    if (!graph)
        return false;
    zje_slot *base = worker->pool->storage.slots + batch->first;
    bool ready = false;
    for (size_t e = graph->nodes[slot - base].first_out; e != ZJD_NOT_FOUND;
         e = graph->edges[e].next_out) {
        size_t next = graph->edges[e].successor;
        if (state != ZJD_SUCCEEDED)
            atomic_store(&base[next].cancelled, true);
        if (atomic_fetch_sub(&base[next].predecessors, 1) == 1) {
            zje_enqueue(worker->pool, worker, (uint32_t)(batch->first + next));
            ready = true;
        }
    }
    return ready;
}

static void complete(zje_worker *worker, zje_slot *slot, bool succeeded)
{
    zje_pool *pool = worker->pool;
    zje_batch *batch = slot->batch;
    mtx_lock(&pool->lock);
    if (atomic_load(&slot->cancelled)) {
        slot->state = ZJD_CANCELLED;
        ++batch->report.cancelled;
    } else if (succeeded) {
        slot->state = ZJD_SUCCEEDED;
        ++batch->report.succeeded;
    } else {
        slot->state = ZJD_FAILED;
        ++batch->report.failed;
    }
    if (release_successors(worker, slot, slot->state))
        cnd_broadcast(&pool->work_ready);
    if (--batch->remaining == 0)
        zje_batch_finished(batch);
    --pool->outstanding;
    cnd_broadcast(&pool->changed);
    mtx_unlock(&pool->lock);
}

static bool execute(zje_worker *worker, zje_slot *slot, uint32_t index, bool stolen)
{
    if (atomic_load(&slot->cancelled))
        return false;
    zje_pool *pool = worker->pool;
    unsigned active = atomic_fetch_add(&pool->active, 1) + 1;
    unsigned peak = atomic_load(&pool->peak);
    while (peak < active && !atomic_compare_exchange_weak(&pool->peak, &peak, active)) {
    }
    zje_batch *batch = slot->batch;
    size_t local = index - batch->first;
    zje_job_info info = {local, slot->begin, slot->end, worker->id, batch->graph,
                         batch->work.results, &slot->cancelled};
    bool ok = batch->work.run(batch->work.context, &info, &batch->work.results[local]);
    atomic_fetch_sub(&pool->active, 1);
    atomic_fetch_add(&worker->executed, 1);
    if (stolen)
        atomic_fetch_add(&worker->stolen, 1);
    return ok;
}

static uint32_t wait_for_work(zje_worker *worker, bool *stolen)
{
    zje_pool *pool = worker->pool;
    mtx_lock(&pool->lock);
    uint32_t index = find_job(worker, stolen);
    while (index == NO_JOB && !pool->stopping) {
        cnd_wait(&pool->work_ready, &pool->lock);
        index = find_job(worker, stolen);
    }
    mtx_unlock(&pool->lock);
    return index;
}

static int worker_main(void *argument)
{
    zje_worker *worker = argument;
    for (;;) {
        bool stolen;
        uint32_t index = find_job(worker, &stolen);
        if (index == NO_JOB)
            index = wait_for_work(worker, &stolen);
        if (index == NO_JOB)
            return 0;
        zje_slot *slot = &worker->pool->storage.slots[index];
        bool ok = execute(worker, slot, index, stolen);
        complete(worker, slot, ok);
    }
}

static void stop_workers(zje_pool *pool, unsigned count)
{
    mtx_lock(&pool->lock);
    pool->stopping = true;
    cnd_broadcast(&pool->work_ready);
    mtx_unlock(&pool->lock);
    for (unsigned i = 0; i < count; ++i)
        thrd_join(pool->storage.workers[i].thread, NULL);
    cnd_destroy(&pool->changed);
    cnd_destroy(&pool->work_ready);
    mtx_destroy(&pool->lock);
}

static bool valid_storage(const zje_storage *s)
{
    return s && s->workers && s->deques && s->inboxes && s->slots &&
           s->worker_count && s->worker_count <= ZJE_MAX_WORKERS &&
           s->slot_count && s->queue_capacity >= s->slot_count &&
           s->queue_capacity >= 2 && !(s->queue_capacity & (s->queue_capacity - 1)) &&
           s->queue_capacity <= SIZE_MAX / sizeof(*s->inboxes) / (s->worker_count + 1);
}

static bool init_workers(zje_pool *pool, const zje_storage *s)
{
    uint32_t capacity = s->queue_capacity;
    for (unsigned i = 0; i < s->worker_count; ++i) {
        zje_worker *w = &s->workers[i];
        size_t offset = (size_t)i * capacity;
        w->pool = pool;
        w->id = i;
        atomic_init(&w->executed, 0);
        atomic_init(&w->stolen, 0);
        atomic_init(&w->deque.top, 0);
        atomic_init(&w->deque.bottom, 0);
        w->deque.items = s->deques + offset;
        w->deque.mask = capacity - 1;
        for (uint32_t j = 0; j < capacity; ++j)
            atomic_init(&w->deque.items[j], NO_JOB);
        if (!atomic_is_lock_free(&w->deque.top) || !atomic_is_lock_free(&w->deque.bottom) ||
            !atomic_is_lock_free(w->deque.items) ||
            !zconc_mpmc_init(&w->inbox, s->inboxes + offset, capacity))
            return false;
    }
    return zconc_mpmc_init(&pool->ingress,
                          s->inboxes + (size_t)s->worker_count * capacity, capacity);
}

static bool init_sync(zje_pool *pool)
{
    if (mtx_init(&pool->lock, mtx_plain) != thrd_success)
        return false;
    if (cnd_init(&pool->work_ready) != thrd_success) {
        mtx_destroy(&pool->lock);
        return false;
    }
    if (cnd_init(&pool->changed) != thrd_success) {
        cnd_destroy(&pool->work_ready);
        mtx_destroy(&pool->lock);
        return false;
    }
    return true;
}

zjd_status zje_init(zje_pool *pool, const zje_storage *storage)
{
    if (!pool || !valid_storage(storage))
        return ZJD_ERR_ARGUMENT;
    pool->storage = *storage;
    pool->stopping = false;
    pool->outstanding = 0;
    atomic_init(&pool->active, 0);
    atomic_init(&pool->peak, 0);
    for (uint32_t i = 0; i < storage->slot_count; ++i)
        storage->slots[i].batch = NULL;
    if (!init_workers(pool, storage) || !init_sync(pool))
        return ZJD_ERR_STATE;
    for (unsigned i = 0; i < storage->worker_count; ++i) {
        zje_worker *w = &storage->workers[i];
        if (thrd_create(&w->thread, worker_main, w) != thrd_success) {
            stop_workers(pool, i);
            return ZJD_ERR_STATE;
        }
    }
    return ZJD_OK;
}

void zje_destroy(zje_pool *pool)
{
    mtx_lock(&pool->lock);
    while (pool->outstanding)
        cnd_wait(&pool->changed, &pool->lock);
    mtx_unlock(&pool->lock);
    stop_workers(pool, pool->storage.worker_count);
}

unsigned zje_peak_active(const zje_pool *pool)
{
    return atomic_load(&pool->peak);
}

bool zje_get_worker_stats(const zje_pool *pool, unsigned worker, zje_worker_stats *stats)
{
    if (!pool || !stats || worker >= pool->storage.worker_count)
        return false;
    const zje_worker *w = &pool->storage.workers[worker];
    *stats = (zje_worker_stats){atomic_load(&w->executed), atomic_load(&w->stolen)};
    return true;
}
