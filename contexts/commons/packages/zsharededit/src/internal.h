/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHAREDEDIT_INTERNAL_H
#define ZSHAREDEDIT_INTERNAL_H

#include "zsharededit/zsharededit.h"

#define ZSE_MAGIC_VALUE UINT32_C(0x5a534531)
#define ZSE_PERMISSION_MASK UINT32_C(0x3f)
#define ZSE_NO_ENTITY UINT64_C(0)

typedef struct {
    uintptr_t first, last;
} zse_range;

bool zse_range_make(const void *pointer, size_t count, size_t width,
                    zse_range *range);
bool zse_ranges_overlap(zse_range a, zse_range b);
bool zse_external_ok(const zse_replica *replica, const void *pointer, size_t bytes);
bool zse_runtime_ok(const zse_replica *replica);
zse_status zse_status_from_zwe(zwe_status status);
zse_status zse_status_from_zcrdt(zcrdt_status status);
zse_status zse_session_init(zse_replica *replica, const zse_actor *actor);

uint64_t zse_transaction_id(uint64_t actor, uint32_t sequence);
uint64_t zse_transaction_actor(uint64_t transaction);
uint32_t zse_transaction_sequence(uint64_t transaction);
zse_entity_id zse_automatic_entity(uint64_t actor, uint64_t sequence);

int zse_operation_compare(const zse_operation *a, const zse_operation *b);
void zse_sort_records(void *base, size_t count, size_t size,
                      int (*cmp)(const void *, const void *));
bool zse_operation_equal(const zse_operation *a, const zse_operation *b);
bool zse_transaction_meta_equal(const zse_operation *a, const zse_operation *b);
zse_status zse_operation_validate(const zse_operation *operation);
size_t zse_find_operation(const zse_operation *operations, size_t count,
                          zse_operation_id id);
size_t zse_find_entity(const zse_entity *entities, size_t count, zse_entity_id id,
                       bool live_only);

zse_status zse_revert_target_policy(const zse_actor *actor, const zse_operation *ops,
                                    size_t count, size_t target);
zse_status zse_candidate_operations(zse_replica *replica,
                                    const zse_operation *extra, size_t count,
                                    size_t *result_count);
zse_status zse_reduce(zse_replica *replica, size_t operation_count,
                      size_t *entity_slots, size_t *conflict_count);
void zse_publish(zse_replica *replica, size_t operation_count,
                 size_t entity_slots, size_t conflict_count,
                 const zcrdt_state *clock);
uint64_t zse_entities_digest(const zse_entity *entities, size_t count);

bool zse_handle_ok(const zse_replica *replica, zse_tx tx);
void zse_retire_handle(zse_replica *replica);
zse_status zse_append_staged(zse_replica *replica, const zse_edit *edit,
                             zse_operation_id target, zse_entity_id *created);
zse_status zse_finish_transaction(zse_replica *replica, uint64_t *transaction_id);
zse_status zse_clock_join(zcrdt_state *clock, const zse_operation *operations,
                          size_t count, uint64_t now_ms);

#endif
