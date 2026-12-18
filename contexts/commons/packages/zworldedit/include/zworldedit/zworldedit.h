/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDEDIT_H
#define ZWORLDEDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t zwe_handle;

#define ZWE_ROOT ((zwe_handle)0)
#define ZWE_ASSET_HASH_BYTES 32u
#define ZWE_FAILED_OP_NONE UINT32_MAX

typedef enum {
    ZWE_OK = 0,
    ZWE_INVALID_ARGUMENT,
    ZWE_ACTIVE,
    ZWE_NOT_ACTIVE,
    ZWE_STALE_HANDLE,
    ZWE_CAPACITY,
    ZWE_PARENT_CYCLE,
    ZWE_HAS_CHILDREN,
    ZWE_INVALID_TRANSFORM,
    ZWE_EMPTY,
    ZWE_NO_UNDO,
    ZWE_NO_REDO,
    ZWE_OVERFLOW,
    ZWE_INVALID_STATE
} zwe_status;

typedef enum {
    ZWE_CREATE = 1,
    ZWE_DELETE,
    ZWE_SET_TRANSFORM,
    ZWE_SET_PARENT,
    ZWE_BIND_ASSET,
    ZWE_SET_TAGS
} zwe_op_type;

typedef struct {
    double position[3];
    double quaternion[4];
    double scale[3];
} zwe_transform;

typedef struct {
    uint8_t hash[ZWE_ASSET_HASH_BYTES];
} zwe_asset;

typedef struct {
    uint32_t generation;
    bool live;
    zwe_handle parent;
    zwe_transform transform;
    zwe_asset asset;
    uint64_t tags;
} zwe_entity;

typedef struct {
    zwe_op_type type;
    zwe_handle entity;
    zwe_handle parent;
    zwe_transform transform;
    zwe_asset asset;
    uint64_t tags;
} zwe_op;

typedef struct {
    uint32_t slot;
    zwe_entity before;
    zwe_entity after;
} zwe_change;

typedef struct {
    uint32_t first;
    uint32_t count;
} zwe_journal_entry;

typedef struct {
    zwe_status status;
    uint32_t failed_op;
    uint32_t created;
    uint32_t modified;
    uint32_t deleted;
    uint64_t before_digest;
    uint64_t after_digest;
} zwe_preview;

typedef struct {
    zwe_entity *entities;
    zwe_entity *staging;
    zwe_change *staged_changes;
    zwe_change *journal_changes;
    zwe_journal_entry *journal;
    uint32_t entity_cap;
    uint32_t transaction_cap;
    uint32_t journal_change_cap;
    uint32_t journal_cap;
    uint32_t tx_count;
    uint32_t failed_op;
    uint32_t journal_head;
    uint32_t journal_len;
    uint32_t journal_pos;
    uint32_t change_head;
    uint32_t change_count;
    bool tx_active;
    zwe_status tx_status;
    uint32_t magic;
} zwe_world;

/* All arrays are supplied by the caller and must be disjoint. The staging
 * entity array has entity_cap elements. Every capacity must be nonzero, and
 * transaction_cap must not exceed journal_change_cap. */
zwe_status zwe_world_init(zwe_world *world,
                          zwe_entity *entities, uint32_t entity_cap,
                          zwe_entity *staging,
                          zwe_change *staged_changes, uint32_t transaction_cap,
                          zwe_change *journal_changes,
                          uint32_t journal_change_cap,
                          zwe_journal_entry *journal, uint32_t journal_cap);

zwe_transform zwe_transform_identity(void);
bool zwe_transform_valid(const zwe_transform *transform);

/* Handles use the high 32 bits for generation and the low 32 bits for slot.
 * Returned entity pointers are read-only views owned by the world. */
const zwe_entity *zwe_world_get(const zwe_world *world, zwe_handle entity);
uint32_t zwe_world_entity_count(const zwe_world *world);
uint64_t zwe_world_digest(const zwe_world *world);

/* Adding operations updates only staging storage. A failed operation marks
 * the transaction failed; commit then fails without changing live entities.
 * Abort discards the staging changes. created may be NULL and is used only by
 * ZWE_CREATE. Output pointers must not overlap runtime storage. */
zwe_status zwe_tx_begin(zwe_world *world);
zwe_status zwe_tx_add(zwe_world *world, const zwe_op *op,
                      zwe_handle *created);
zwe_status zwe_tx_preview(const zwe_world *world, zwe_preview *preview);
zwe_status zwe_tx_commit(zwe_world *world);
zwe_status zwe_tx_abort(zwe_world *world);

/* A new commit after undo discards the redo tail. When full, the journal
 * evicts its oldest transactions. Undo applies before-images in reverse order;
 * redo applies after-images in forward order. */
zwe_status zwe_undo(zwe_world *world);
zwe_status zwe_redo(zwe_world *world);

#ifdef __cplusplus
}
#endif

#endif
