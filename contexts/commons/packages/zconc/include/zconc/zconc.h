/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCONC_H
#define ZCONC_H

#include <stdatomic.h>
#include <stdint.h>

/* Call init on one thread before other threads share the queue.
 * capacity is a power of two and at least 2. The ring stores one item
 * in every slot. Keep the storage allocation live while any user still runs. */
typedef struct {
    _Atomic uint32_t head, tail;
    uint32_t mask;
    uint32_t *slots;
} zconc_spsc;

bool zconc_spsc_init(zconc_spsc *q, uint32_t *storage, uint32_t capacity);
bool zconc_spsc_push(zconc_spsc *q, uint32_t value);
bool zconc_spsc_pop(zconc_spsc *q, uint32_t *out);
/* Copies a leading run of values and reports how many moved.
 * Caller buffers sit outside the queue slot array. */
uint32_t zconc_spsc_push_batch(zconc_spsc *q, const uint32_t *values, uint32_t count);
uint32_t zconc_spsc_pop_batch(zconc_spsc *q, uint32_t *out, uint32_t count);

typedef struct {
    _Atomic uint64_t sequence;
    uint32_t value;
} zconc_mpmc_slot;

typedef struct {
    _Atomic uint64_t head, tail;
    uint32_t mask;
    zconc_mpmc_slot *slots;
} zconc_mpmc;

bool zconc_mpmc_init(zconc_mpmc *q, zconc_mpmc_slot *storage, uint32_t capacity);
/* An unfinished push is a slot sequence that does not match the ticket,
 * or a head compare-exchange that did not commit. */
bool zconc_mpmc_push(zconc_mpmc *q, uint32_t value);
bool zconc_mpmc_pop(zconc_mpmc *q, uint32_t *out);

typedef struct {
    _Atomic uint64_t generation;
} zconc_seqlock;

void zconc_seqlock_init(zconc_seqlock *lock);
/* write_begin reports success when it advances an even generation by one.
 * The same writer stores the payload, then calls write_end.
 * Shared fields use sequentially consistent memory accesses. */
bool zconc_seqlock_write_begin(zconc_seqlock *lock);
void zconc_seqlock_write_end(zconc_seqlock *lock);
uint64_t zconc_seqlock_read_begin(const zconc_seqlock *lock);
bool zconc_seqlock_read_retry(const zconc_seqlock *lock, uint64_t start);

#endif
