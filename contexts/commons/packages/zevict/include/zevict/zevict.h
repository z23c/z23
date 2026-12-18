/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: bounded adaptive replacement policy with byte accounting,
 *          priority tiers and pin protection. The caller owns all storage;
 *          the engine never allocates.
 *
 * Four lists share one caller-provided slot array:
 *   T1  resident entries used once              (recency)
 *   T2  resident entries used twice or more     (frequency)
 *   B1  ids of entries evicted from T1          (ghost, no payload)
 *   B2  ids of entries evicted from T2          (ghost, no payload)
 * target splits byte_budget between the resident lists: T1 may grow to
 * target bytes before it supplies victims; beyond that T2 does. Promoting
 * a B1 ghost raises target (recency deserved more room), promoting a B2
 * ghost lowers it (frequency did). A stream of one-shot items therefore
 * churns through T1 alone and leaves a repeatedly used T2 set in place.
 *
 * Guarantees:
 *  - resident_bytes equals the sum of resident entry sizes and never
 *    exceeds byte_budget after a successful zevict_admit.
 *  - An entry with pins > 0 is never chosen as a victim.
 *  - zevict_admit and zevict_evict_for_bytes are transactional: a refusal
 *    (ZEVICT_ALL_PINNED, ZEVICT_CAPACITY, ZEVICT_DUPLICATE, ZEVICT_OVERSIZE,
 *    ZEVICT_INVALID) leaves every field of the cache exactly as it was.
 *  - No global state, no allocation, no time or randomness: identical
 *    operation sequences yield identical telemetry and zevict_digest.
 *
 * Value types: zevict and zevict_slot are caller-allocated. Lookups scan
 * the slot array, so cost is linear in slot_count per operation.
 */
#ifndef ZEVICT_H
#define ZEVICT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Link end: no neighbor on that side, or no slot at all. */
enum { ZEVICT_NONE = 0xffffffffu };

/* Where an id currently lives. */
typedef enum zevict_where {
    ZEVICT_NOWHERE = 0, /* unknown id; also marks an unused slot */
    ZEVICT_T1 = 1,      /* resident, used once */
    ZEVICT_T2 = 2,      /* resident, used at least twice */
    ZEVICT_B1 = 3,      /* ghost: evicted from T1, id remembered */
    ZEVICT_B2 = 4       /* ghost: evicted from T2, id remembered */
} zevict_where;

/* Outcome of an operation. Touch reports hits and ghosts; every other
 * non-OK value is a refusal that changed nothing. */
typedef enum zevict_status {
    ZEVICT_OK = 0,
    ZEVICT_HIT_T1,     /* resident in T1; promoted to T2 */
    ZEVICT_HIT_T2,     /* resident in T2; moved to its most-recent end */
    ZEVICT_GHOST_B1,   /* not resident; id evicted from T1 recently */
    ZEVICT_GHOST_B2,   /* not resident; id evicted from T2 recently */
    ZEVICT_MISS,       /* not resident and never seen, or forgotten */
    ZEVICT_DUPLICATE,  /* admit: id already resident */
    ZEVICT_OVERSIZE,   /* request above byte_budget: it can never fit */
    ZEVICT_INVALID,    /* NULL argument, zero size, zero slots, aliasing */
    ZEVICT_NOT_PINNED, /* unpin: pin count already zero */
    ZEVICT_OVERFLOW,   /* budget or pin count beyond the supported range */
    ZEVICT_ALL_PINNED, /* nothing can be freed: every resident is pinned */
    ZEVICT_CAPACITY    /* every candidate together free too few bytes */
} zevict_status;

/* One table position. A slot holds a resident entry, a ghost, or nothing. */
typedef struct zevict_slot {
    uint64_t id;
    uint64_t bytes;   /* payload size; ghosts remember the size they had */
    uint32_t prev;    /* neighbor toward the most-recent end */
    uint32_t next;    /* neighbor toward the least-recent end; free link */
    uint32_t pins;    /* reference count; above zero means never evicted */
    uint8_t where;
    uint8_t tier;     /* 0 is evicted first, 255 last */
} zevict_slot;

/* Intrusive doubly-linked list: head is the most-recent end. */
typedef struct zevict_list {
    uint32_t mru;
    uint32_t lru;
    uint32_t count;
    uint64_t bytes;
} zevict_list;

/* Deterministic telemetry; every counter is a plain event count. */
typedef struct zevict_stats {
    uint64_t hits_t1;       /* touches that promoted T1 -> T2 */
    uint64_t hits_t2;       /* touches of T2 entries */
    uint64_t misses;        /* touches of unknown ids */
    uint64_t ghost_hits_b1; /* touches of B1 ghosts (not resident) */
    uint64_t ghost_hits_b2; /* touches of B2 ghosts (not resident) */
    uint64_t admitted_t1;   /* first insertions */
    uint64_t admitted_t2;   /* ghost promotions straight into T2 */
    uint64_t evicted_t1;    /* resident entries removed from T1 */
    uint64_t evicted_t2;    /* resident entries removed from T2 */
    uint64_t evicted_bytes; /* payload bytes those removals freed */
    uint64_t adapted_up;    /* target raised by a B1 promotion */
    uint64_t adapted_down;  /* target lowered by a B2 promotion */
    uint64_t ghosts_dropped;/* ghosts discarded by cap trimming or pressure */
    uint64_t pins;          /* successful pin calls */
    uint64_t unpins;        /* successful unpin calls */
} zevict_stats;

static_assert(sizeof(zevict_stats) % sizeof(uint64_t) == 0,
              "zevict_digest folds the counters as uint64 words");

/* The cache. Initialize with zevict_init before any other call. */
typedef struct zevict {
    zevict_slot *slots;   /* caller-owned array of slot_count entries */
    uint32_t slot_count;
    uint32_t free_count;
    uint32_t free_head;
    uint64_t byte_budget;
    uint64_t target;       /* T1 byte target, always in [0, byte_budget] */
    uint64_t resident_bytes;
    uint64_t pinned_bytes; /* payload bytes of entries with pins > 0 */
    uint32_t pinned_count;
    zevict_list t1, t2, b1, b2;
    zevict_stats stats;
} zevict;

/* Prepare a cache over slots. byte_budget must be in [1, UINT64_MAX / 2]
 * and slot_count at least 1; slots must not overlap *cache. target starts
 * at half the budget. */
zevict_status zevict_init(zevict *cache, zevict_slot *slots,
                          uint32_t slot_count, uint64_t byte_budget);

/* Insert id with payload size bytes and a tier. A fresh id enters T1. An
 * id found in B1 or B2 is promoted into T2 and moves target by one step
 * of byte_budget / slot_count bytes times the ghost-count ratio. Victims
 * are chosen transactionally: each resident list offers its
 * least-recently-used unpinned entry, the lower tier loses, equal tiers
 * follow target. On success resident_bytes + bytes <= byte_budget. */
zevict_status zevict_admit(zevict *cache, uint64_t id, uint64_t bytes,
                           uint8_t tier);

/* Look up id: T1 entries are promoted to T2, T2 entries move to the
 * most-recent end, ghosts are reported without any change. */
zevict_status zevict_touch(zevict *cache, uint64_t id);

/* Evict in policy order until at least bytes are free. *freed_bytes
 * receives the payload bytes actually removed: the smallest prefix of
 * victims that reaches the request. Already-free space counts toward it. */
zevict_status zevict_evict_for_bytes(zevict *cache, uint64_t bytes,
                                     uint64_t *freed_bytes);

/* Reference counting. Pinning an id that is not resident is ZEVICT_MISS;
 * unpinning one whose count is already zero is ZEVICT_NOT_PINNED. Neither
 * changes recency or frequency. */
zevict_status zevict_pin(zevict *cache, uint64_t id);
zevict_status zevict_unpin(zevict *cache, uint64_t id);

/* Queries. All accept NULL and return zero / ZEVICT_NOWHERE for it. */
zevict_where zevict_locate(const zevict *cache, uint64_t id);
uint32_t zevict_pin_count(const zevict *cache, uint64_t id);
uint64_t zevict_free_bytes(const zevict *cache);
uint64_t zevict_target(const zevict *cache);
void zevict_telemetry(const zevict *cache, zevict_stats *out);

/* Stable spelling of a status, never NULL. */
const char *zevict_status_name(zevict_status status);

/* FNV-1a-64 over the budget, target, accounting totals, every list in
 * most-recent-first order (id, bytes, pins, tier, place) and the
 * telemetry. Free-slot order is not part of the state. */
uint64_t zevict_digest(const zevict *cache);

/* Recompute every invariant from the slots: link consistency, unique ids,
 * accounting totals, budget and ghost caps. True when all hold. */
bool zevict_check(const zevict *cache);

#endif /* ZEVICT_H */
