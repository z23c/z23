/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: declarations shared by the zevict translation units. */
#ifndef ZEV_INTERNAL_H
#define ZEV_INTERNAL_H

#include "zevict/zevict.h"

/* zevict_list.c: intrusive lists, slot pool, lookup. */
void zev_list_init(zevict_list *list);
void zev_list_push_mru(zevict *cache, zevict_list *list, uint32_t slot);
void zev_list_unlink(zevict *cache, zevict_list *list, uint32_t slot);
void zev_list_move_mru(zevict *cache, zevict_list *from,
                       zevict_list *to, uint32_t slot);
uint32_t zev_slot_take(zevict *cache);
void zev_slot_release(zevict *cache, uint32_t slot);
uint32_t zev_find(const zevict *cache, uint64_t id);
bool zev_resident(const zevict *cache, uint32_t slot);

/* zevict.c */
bool zev_overlaps(const void *a, size_t a_bytes,
                  const void *b, size_t b_bytes);

/* zevict_evict.c: victim order and the transactional room maker. */

/* Walks the victim order without touching the cache: each list offers its
 * least-recently-used unpinned entry from a cursor that only advances. */
typedef struct zev_stepper {
    uint32_t cursor1, cursor2; /* next T1 / T2 position to examine */
    uint64_t bytes1, bytes2;   /* T1 / T2 bytes as the plan sees them */
    bool b2_hit;               /* a B2 promotion biases ties toward T1 */
} zev_stepper;

void zev_stepper_start(zev_stepper *stepper, const zevict *cache,
                       bool b2_hit);
uint32_t zev_next_victim(zevict *cache, zev_stepper *stepper);

/* Make room for a payload of bytes, and for one slot when need_slot is
 * set. Planning mutates nothing; on refusal every field is as it was.
 * *evicted receives the payload bytes removed on success; it may be NULL. */
zevict_status zev_make_room(zevict *cache, uint64_t bytes, bool need_slot,
                            bool b2_hit, uint64_t *evicted);

/* Re-apply both ghost caps after target moved. */
void zev_trim_all(zevict *cache);

/* zevict_admit.c: the target shift for a ghost promotion, by ghost counts. */
uint64_t zev_target_after_b1(const zevict *cache);
uint64_t zev_target_after_b2(const zevict *cache);

#endif /* ZEV_INTERNAL_H */
