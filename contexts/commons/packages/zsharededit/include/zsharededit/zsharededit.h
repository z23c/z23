/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHAREDEDIT_H
#define ZSHAREDEDIT_H

#include "zcollab/zcollab.h"
#include "zcontract/zcontract.h"
#include "zworldcrdt/zworldcrdt.h"
#include "zworldedit/zworldedit.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZSE_MAX_ACTORS = ZCRDT_WRITERS,
    ZSE_PREVIEW_CONFLICTS = 32,
    ZSE_TX_TYPE_TAG = 0x53
};

typedef uint64_t zse_entity_id;
typedef zcontract_handle zse_tx;

typedef enum {
    ZSE_OK = 0,
    ZSE_INVALID_ARGUMENT,
    ZSE_ACTIVE,
    ZSE_NOT_ACTIVE,
    ZSE_STALE_HANDLE,
    ZSE_NOT_FOUND,
    ZSE_CAPACITY,
    ZSE_EMPTY,
    ZSE_INVALID_TRANSFORM,
    ZSE_POLICY_REJECTED,
    ZSE_DRIFT,
    ZSE_OVERFLOW,
    ZSE_NO_UNDO,
    ZSE_NO_REDO,
    ZSE_INVALID_STATE
} zse_status;

typedef enum { ZSE_HUMAN = 1, ZSE_AI_AGENT = 2 } zse_actor_kind;

typedef enum {
    ZSE_PERM_SPAWN = 1u << 0,
    ZSE_PERM_TRANSFORM = 1u << 1,
    ZSE_PERM_PROPERTY = 1u << 2,
    ZSE_PERM_DELETE = 1u << 3,
    ZSE_PERM_LOCK_OVERRIDE = 1u << 4,
    ZSE_PERM_UNDO = 1u << 5
} zse_permission;

#define ZSE_PERM_ALL (ZSE_PERM_SPAWN | ZSE_PERM_TRANSFORM | \
    ZSE_PERM_PROPERTY | ZSE_PERM_DELETE | ZSE_PERM_LOCK_OVERRIDE | ZSE_PERM_UNDO)

typedef struct {
    uint64_t first, last;
} zse_scope;

typedef struct {
    uint64_t replica_id;
    zse_actor_kind kind;
    uint32_t permissions;
    zse_scope scope;
} zse_actor;

typedef enum {
    ZSE_OP_SPAWN = 1,
    ZSE_OP_SET_TRANSFORM,
    ZSE_OP_SET_PROPERTY,
    ZSE_OP_DELETE,
    ZSE_OP_COMPENSATE
} zse_op_type;

typedef struct {
    zse_op_type type;
    zse_entity_id entity;
    uint64_t cell;
    zwe_transform transform;
    uint64_t property;
    uint64_t lock_owner;
    bool locked;
} zse_edit;

typedef struct {
    uint64_t transaction;
    uint32_t index;
} zse_operation_id;

typedef struct {
    zse_edit edit;
    zse_actor actor;
    zcrdt_hlc stamp;
    uint64_t transaction;
    uint32_t index, transaction_ops;
    uint64_t base_seen[ZSE_MAX_ACTORS];
    zse_operation_id target;
} zse_operation;

typedef struct {
    zse_entity_id id;
    uint64_t cell, property, lock_owner;
    zwe_transform transform;
    bool live, locked;
} zse_entity;

typedef enum {
    ZSE_CONFLICT_NONE = 0,
    ZSE_LWW_RESOLVED,
    ZSE_DELETE_VS_UPDATE,
    ZSE_CONFLICT_POLICY_REJECTED
} zse_conflict_kind;

typedef enum {
    ZSE_FIELD_ENTITY = 0,
    ZSE_FIELD_TRANSFORM,
    ZSE_FIELD_PROPERTY
} zse_field;

typedef struct {
    zse_conflict_kind kind;
    zse_field field;
    zse_entity_id entity;
    zse_operation_id first, second, winner;
} zse_conflict;

typedef struct {
    zse_status status;
    size_t pending_ops, created, modified, deleted, conflicts, recorded;
    uint32_t failed_op;
    uint64_t before_digest, after_digest;
    const zse_conflict *items;
} zse_preview;

typedef struct {
    zse_entity *entities, *next_entities;
    zse_operation *operations, *next_operations, *staged_operations;
    zse_conflict *conflicts, *next_conflicts;
    uint8_t *disabled;
    zwe_entity *edit_entities, *edit_staging;
    zwe_change *edit_staged_change, *edit_journal_change;
    zwe_journal_entry *edit_journal;
    size_t entity_capacity, operation_capacity, transaction_capacity;
    size_t conflict_capacity;
} zse_storage;

typedef struct {
    zse_tx handle;
    uint64_t transaction, now_ms, next_spawn;
    uint64_t base_seen[ZSE_MAX_ACTORS];
    zcrdt_state clock;
    zse_status status;
    uint32_t failed_op;
    size_t count, entity_slots;
    zse_conflict error;
} zse_transaction;

typedef struct {
    uint32_t magic;
    zse_storage storage;
    size_t operation_count, entity_slots, conflict_count;
    uint32_t next_transaction;
    uint64_t next_spawn;
    uint64_t seen[ZSE_MAX_ACTORS];
    bool active;
    zse_transaction transaction;
    zcrdt_state clock;
    zcol_doc session;
    zwe_world editor;
    zse_conflict preview_items[ZSE_PREVIEW_CONFLICTS];
    size_t preview_count;
} zse_replica;

/* Initialize all caller storage. Replica IDs are in 1..ZSE_MAX_ACTORS. */
zse_status zse_replica_init(zse_replica *replica, const zse_actor *actor,
                            uint64_t max_drift_ms, const zse_storage *storage);
zse_status zse_session_set_scope(zse_replica *replica, zse_scope scope);
zse_actor zse_session_actor(const zse_replica *replica);

size_t zse_world_entity_count(const zse_replica *replica);
const zse_entity *zse_world_get(const zse_replica *replica, zse_entity_id id);
uint64_t zse_world_digest(const zse_replica *replica);
size_t zse_conflict_count(const zse_replica *replica);
const zse_conflict *zse_conflict_at(const zse_replica *replica, size_t index);

/* A transaction has one active handle. Stage failures poison only that handle. */
zse_status zse_tx_begin(zse_replica *replica, uint64_t now_ms, zse_tx *out);
zse_status zse_tx_stage(zse_replica *replica, zse_tx tx, const zse_edit *edit,
                        zse_entity_id *created);
zse_status zse_tx_preview(zse_replica *replica, zse_tx tx, zse_preview *out);
zse_status zse_tx_commit(zse_replica *replica, zse_tx tx,
                         uint64_t *transaction_id);
zse_status zse_tx_abort(zse_replica *replica, zse_tx tx);

/* A zero clock exports a full snapshot. Deltas always contain whole transactions. */
bool zse_operation_equal(const zse_operation *a, const zse_operation *b);
zse_status zse_export_delta(const zse_replica *replica, zcrdt_hlc since,
                            zse_operation *out, size_t capacity, size_t *count);
zse_status zse_apply_delta(zse_replica *replica, const zse_operation *operations,
                           size_t count, uint64_t now_ms);

/* Undo and redo append compensating transactions; committed history is retained. */
zse_status zse_undo(zse_replica *replica, uint64_t now_ms, uint64_t transaction_id,
                    uint64_t *compensation_id);
zse_status zse_redo(zse_replica *replica, uint64_t now_ms, uint64_t transaction_id,
                    uint64_t *compensation_id);

const char *zse_status_string(zse_status status);

#ifdef __cplusplus
}
#endif

#endif
