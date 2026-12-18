/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHOTLOAD_H
#define ZHOTLOAD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZHOTLOAD_DIGEST_BYTES 32u
#define ZHOTLOAD_NONE SIZE_MAX

typedef enum zhotload_status {
    ZHOTLOAD_OK = 0,
    ZHOTLOAD_ERR_NULL,
    ZHOTLOAD_ERR_INVALID,
    ZHOTLOAD_ERR_NOT_FOUND,
    ZHOTLOAD_ERR_DUPLICATE,
    ZHOTLOAD_ERR_OVERFLOW,
    ZHOTLOAD_ERR_CAPACITY,
    ZHOTLOAD_ERR_ALIAS,
    ZHOTLOAD_ERR_STATE,
    ZHOTLOAD_ERR_STALE,
    ZHOTLOAD_ERR_DEPENDENCY,
    ZHOTLOAD_ERR_VALIDATION,
    ZHOTLOAD_ERR_FENCE
} zhotload_status;

typedef enum zhotload_revision_state {
    ZHOTLOAD_REV_EMPTY = 0,
    ZHOTLOAD_REV_ACTIVE,
    ZHOTLOAD_REV_RETIRING
} zhotload_revision_state;

typedef struct zhotload_dependency {
    uint64_t asset_id;
    uint64_t revision_id;
    uint8_t content_digest[ZHOTLOAD_DIGEST_BYTES];
} zhotload_dependency;

typedef struct zhotload_candidate {
    uint64_t asset_id;
    uint64_t revision_id;
    uint8_t content_digest[ZHOTLOAD_DIGEST_BYTES];
    uint64_t byte_size;
    const zhotload_dependency *dependencies;
    size_t dependency_count;
} zhotload_candidate;

typedef struct zhotload_revision {
    uint64_t asset_id;
    uint64_t revision_id;
    uint8_t content_digest[ZHOTLOAD_DIGEST_BYTES];
    uint64_t byte_size;
    uint64_t retired_at_frame;
    uint64_t retire_fence;
    uint32_t pin_count;
    uint32_t reader_count;
    uint32_t pin_generation;
    uint32_t reader_generation;
    zhotload_revision_state state;
} zhotload_revision;

typedef struct zhotload_slot {
    uint64_t asset_id;
    uint32_t generation;
    size_t active_revision;
    size_t previous_revision;
} zhotload_slot;

typedef enum zhotload_handle_kind {
    ZHOTLOAD_HANDLE_READER = 1,
    ZHOTLOAD_HANDLE_PIN
} zhotload_handle_kind;

/* Release uses the generation of the held references. Use the current view
 * generation for acquisition, which can differ after rollback. */
typedef struct zhotload_handle {
    uint64_t asset_id;
    uint64_t revision_id;
    uint32_t generation;
    zhotload_handle_kind kind;
    size_t revision_index;
} zhotload_handle;

typedef struct zhotload_view {
    uint64_t asset_id;
    uint64_t revision_id;
    uint8_t content_digest[ZHOTLOAD_DIGEST_BYTES];
    uint64_t byte_size;
    uint32_t generation;
    uint32_t pin_count;
    uint32_t reader_count;
} zhotload_view;

typedef bool (*zhotload_validator)(const zhotload_candidate *candidate,
                                   void *context);

typedef struct zhotload {
    zhotload_slot *slots;
    zhotload_revision *revisions;
    zhotload_candidate *staged;
    zhotload_dependency *dependencies;
    size_t slot_capacity;
    size_t revision_capacity;
    size_t staged_capacity;
    size_t dependency_capacity;
    size_t slot_count;
    size_t revision_count;
    size_t staged_count;
    size_t dependency_count;
    uint64_t current_frame;
    uint64_t issued_fence;
    uint64_t completed_fence;
    uint32_t magic;
    bool tx_active;
    bool tx_validated;
} zhotload;

/* All arrays are caller-owned and must be pairwise disjoint, including from
 * the manager. A zero dependency capacity permits a null dependency array. */
zhotload_status zhotload_init(zhotload *manager,
                              zhotload_slot *slots, size_t slot_capacity,
                              zhotload_revision *revisions, size_t revision_capacity,
                              zhotload_candidate *staged, size_t staged_capacity,
                              zhotload_dependency *dependencies,
                              size_t dependency_capacity);

zhotload_status zhotload_tx_begin(zhotload *manager);
zhotload_status zhotload_stage(zhotload *manager,
                               const zhotload_candidate *candidate);
/* Dependencies resolve against the proposed world, so staged references work
 * in any stage order. Any failure aborts every staged candidate. */
zhotload_status zhotload_tx_validate(zhotload *manager,
                                     zhotload_validator validator, void *context);
/* The caller invokes this only at a frame boundary. Frame and fence values
 * must strictly increase. Failure leaves active state unchanged. */
zhotload_status zhotload_tx_commit(zhotload *manager,
                                   uint64_t frame, uint64_t fence);
zhotload_status zhotload_tx_abort(zhotload *manager);

zhotload_status zhotload_lookup(const zhotload *manager, uint64_t asset_id,
                                zhotload_view *out);
zhotload_status zhotload_acquire(zhotload *manager, uint64_t asset_id,
                                 uint32_t generation, zhotload_handle *out);
zhotload_status zhotload_release(zhotload *manager, zhotload_handle *handle);
zhotload_status zhotload_pin(zhotload *manager, uint64_t asset_id,
                             uint32_t generation, zhotload_handle *out);
zhotload_status zhotload_unpin(zhotload *manager, zhotload_handle *handle);

/* Completion is monotonic and may not exceed the latest issued fence. */
zhotload_status zhotload_complete_fence(zhotload *manager,
                                        uint64_t completed_fence);
/* A successful health check releases the one-step fallback for this asset. */
zhotload_status zhotload_accept(zhotload *manager, uint64_t asset_id);
bool zhotload_can_rollback(const zhotload *manager, uint64_t asset_id);
/* Restore the prior active revision at a new frame boundary. The rejected
 * revision then follows ordinary fence and reference retirement. */
zhotload_status zhotload_rollback(zhotload *manager, uint64_t asset_id,
                                  uint64_t frame, uint64_t fence);
size_t zhotload_retiring_count(const zhotload *manager);

/* Canonical active-world fingerprint: asset order, addresses, capacities,
 * generations, fences and transient counts do not affect the result. */
uint64_t zhotload_table_digest(const zhotload *manager);

#ifdef __cplusplus
}
#endif

#endif
