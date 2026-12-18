/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zconc/zconc.h"

static bool valid_capacity(uint32_t n)
{
    return n >= 2 && (n & (n - 1)) == 0;
}

bool zconc_spsc_init(zconc_spsc *q, uint32_t *storage, uint32_t capacity)
{
    if (!q || !storage || !valid_capacity(capacity))
        return false;
    atomic_init(&q->head, 0);
    atomic_init(&q->tail, 0);
    q->slots = storage;
    q->mask = capacity - 1;
    return true;
}

uint32_t zconc_spsc_push_batch(zconc_spsc *q, const uint32_t *values, uint32_t count)
{
    uint32_t head = atomic_load_explicit(&q->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    uint32_t room = q->mask + 1 - (uint32_t)(head - tail);
    if (count > room)
        count = room;
    for (uint32_t i = 0; i < count; ++i)
        q->slots[(head + i) & q->mask] = values[i];
    if (count)
        atomic_store_explicit(&q->head, head + count, memory_order_release);
    return count;
}

uint32_t zconc_spsc_pop_batch(zconc_spsc *q, uint32_t *out, uint32_t count)
{
    uint32_t tail = atomic_load_explicit(&q->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&q->head, memory_order_acquire);
    uint32_t available = head - tail;
    if (count > available)
        count = available;
    for (uint32_t i = 0; i < count; ++i)
        out[i] = q->slots[(tail + i) & q->mask];
    if (count)
        atomic_store_explicit(&q->tail, tail + count, memory_order_release);
    return count;
}

bool zconc_spsc_push(zconc_spsc *q, uint32_t value)
{
    return zconc_spsc_push_batch(q, &value, 1) == 1;
}

bool zconc_spsc_pop(zconc_spsc *q, uint32_t *out)
{
    return zconc_spsc_pop_batch(q, out, 1) == 1;
}

bool zconc_mpmc_init(zconc_mpmc *q, zconc_mpmc_slot *storage, uint32_t capacity)
{
    if (!q || !storage || !valid_capacity(capacity))
        return false;
    atomic_init(&q->head, 0);
    atomic_init(&q->tail, 0);
    q->slots = storage;
    q->mask = capacity - 1;
    for (uint32_t i = 0; i < capacity; ++i)
        atomic_init(&storage[i].sequence, i);
    return true;
}

/* Tickets reserve positions. Only the slot sequence transfers ownership
 * of the non-atomic value between producers and consumers. */
bool zconc_mpmc_push(zconc_mpmc *q, uint32_t value)
{
    uint64_t pos = atomic_load_explicit(&q->head, memory_order_relaxed);
    zconc_mpmc_slot *slot = &q->slots[pos & q->mask];
    if (atomic_load_explicit(&slot->sequence, memory_order_acquire) != pos)
        return false;
    if (!atomic_compare_exchange_strong_explicit(&q->head, &pos, pos + 1,
                                                 memory_order_relaxed, memory_order_relaxed))
        return false;
    slot->value = value;
    atomic_store_explicit(&slot->sequence, pos + 1, memory_order_release);
    return true;
}

bool zconc_mpmc_pop(zconc_mpmc *q, uint32_t *out)
{
    uint64_t pos = atomic_load_explicit(&q->tail, memory_order_relaxed);
    zconc_mpmc_slot *slot = &q->slots[pos & q->mask];
    if (atomic_load_explicit(&slot->sequence, memory_order_acquire) != pos + 1)
        return false;
    if (!atomic_compare_exchange_strong_explicit(&q->tail, &pos, pos + 1,
                                                 memory_order_relaxed, memory_order_relaxed))
        return false;
    *out = slot->value;
    atomic_store_explicit(&slot->sequence, pos + q->mask + 1, memory_order_release);
    return true;
}

void zconc_seqlock_init(zconc_seqlock *lock)
{
    atomic_init(&lock->generation, 0);
}

bool zconc_seqlock_write_begin(zconc_seqlock *lock)
{
    uint64_t gen = atomic_load(&lock->generation);
    return !(gen & 1) && atomic_compare_exchange_strong(&lock->generation, &gen, gen + 1);
}

void zconc_seqlock_write_end(zconc_seqlock *lock)
{
    atomic_fetch_add(&lock->generation, 1);
}

uint64_t zconc_seqlock_read_begin(const zconc_seqlock *lock)
{
    return atomic_load(&lock->generation);
}

bool zconc_seqlock_read_retry(const zconc_seqlock *lock, uint64_t start)
{
    return (start & 1) || atomic_load(&lock->generation) != start;
}
