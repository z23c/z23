/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIVEPATCH_H
#define ZLIVEPATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint64_t zlp_handle;

typedef enum {
    ZLP_OK = 0,
    ZLP_ARGUMENT,
    ZLP_CAPACITY,
    ZLP_ALIAS,
    ZLP_DUPLICATE,
    ZLP_STATE,
    ZLP_SCHEMA,
    ZLP_MIGRATION,
    ZLP_HASH,
    ZLP_VALIDATION,
    ZLP_OVERFLOW
} zlp_result;

typedef enum {
    ZLP_SLOT_EMPTY = 0,
    ZLP_SLOT_ACTIVE,
    ZLP_SLOT_RETIRED
} zlp_slot_state;

typedef struct {
    uint64_t key;
    uint64_t content_hash;
    const void *data;
    size_t size;
    uint32_t schema;
    uint32_t generation;
    uint32_t pins;
    zlp_slot_state state;
} zlp_slot;

typedef struct {
    zlp_slot *slots;
    size_t capacity;
    uint64_t frame;
    uint64_t marker;
} zlp_world;

typedef struct {
    zlp_handle handle;
    uint64_t key;
    uint64_t content_hash;
    const void *data;
    size_t size;
    uint32_t schema;
} zlp_view;

typedef bool (*zlp_validate)(const zlp_view *candidate, void *context);
typedef bool (*zlp_migrate)(const zlp_view *old, const void *input,
                            size_t input_size, uint32_t schema, void *output,
                            size_t output_capacity, size_t *written,
                            void *context);

typedef struct {
    uint64_t key;
    uint64_t content_hash;
    const void *content;
    size_t size;
    uint32_t schema;
    void *output;
    size_t output_capacity;
    zlp_validate validate;
    zlp_migrate migrate;
    void *context;
} zlp_candidate;

typedef struct {
    zlp_candidate candidate;
    zlp_view view;
    zlp_handle previous;
    size_t target;
} zlp_staged;

typedef enum {
    ZLP_TXN_EMPTY = 0,
    ZLP_TXN_OPEN,
    ZLP_TXN_COMMITTED,
    ZLP_TXN_FAILED
} zlp_txn_state;

typedef struct {
    zlp_world *world;
    zlp_staged *items;
    size_t capacity;
    size_t count;
    zlp_txn_state state;
    zlp_result result;
    uint64_t marker;
} zlp_txn;

/* Storage and asset bytes remain caller-owned for their entire live lifetime. */
bool zlp_init(zlp_world *world, zlp_slot *slots, size_t capacity);
uint64_t zlp_digest(const void *data, size_t size);

zlp_handle zlp_active(const zlp_world *world, uint64_t key);
bool zlp_get(const zlp_world *world, zlp_handle handle, zlp_view *out);
bool zlp_pin(zlp_world *world, zlp_handle handle);
bool zlp_unpin(zlp_world *world, zlp_handle handle);

/* A transaction writes only its own staging storage until commit succeeds. */
zlp_result zlp_begin(zlp_txn *txn, zlp_world *world, zlp_staged *items,
                     size_t capacity);
zlp_result zlp_stage(zlp_txn *txn, const zlp_candidate *candidate);
zlp_result zlp_commit(zlp_txn *txn);
zlp_result zlp_abort(zlp_txn *txn);

#endif
