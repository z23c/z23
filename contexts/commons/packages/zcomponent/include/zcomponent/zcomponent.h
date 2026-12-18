/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOMPONENT_H
#define ZCOMPONENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zcontract/zcontract.h"
#include "zpersistence/zpersistence.h"
#include "zscene/zscene.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZCOMPONENT_MAX_TYPES 64u
#define ZCOMPONENT_STORE_ALIGNMENT 64u
#define ZCOMPONENT_ENTITY_NULL ((zcomponent_entity)0)

typedef zsc_entity zcomponent_entity;

typedef bool (*zcomponent_validate)(void *context, const void *element);
typedef bool (*zcomponent_serialize)(void *context, const void *element,
                                     zpers_record *out);
typedef bool (*zcomponent_deserialize)(void *context, const zpers_record *record,
                                       void *element_out);

struct zcomponent_schema {
    uint32_t type_id;
    uint32_t schema_version;
    size_t elem_size;
    size_t elem_align;
    zcomponent_validate validate;
    zcomponent_serialize serialize;
    zcomponent_deserialize deserialize;
    const zpers_migrator *migrator;
    void *context;
};

struct zcomponent_slot {
    uint32_t generation;
    uint32_t dense_index;
    uint32_t next_free;
    uint32_t live;
};

struct zcomponent_type {
    struct zcomponent_schema schema;
    unsigned char *elements;
    zcomponent_entity *dense;
    uint32_t *sparse;
    uint64_t *dirty_epochs;
    size_t stride;
    uint32_t count;
    bool registered;
};

struct zcomponent_store {
    struct zcomponent_type types[ZCOMPONENT_MAX_TYPES];
    struct zcomponent_slot *slots;
    zcomponent_entity *entities;
    uint64_t *masks;
    uint64_t epoch;
    uint64_t registered_mask;
    uint32_t capacity;
    uint32_t count;
    uint32_t free_head;
    uint32_t available;
    uint32_t magic;
};

struct zcomponent_view {
    const struct zcomponent_store *store;
    uint64_t required_mask;
    uint64_t excluded_mask;
    uint64_t since_epoch;
    uint32_t cursor;
    uint32_t dirty_type;
    bool dirty_only;
};

/* Element arrays use the smallest aligned stride that holds elem_size. */
size_t zcomponent_element_stride(size_t elem_size, size_t elem_align);
size_t zcomponent_elements_bytes(uint32_t count, size_t elem_size,
                                 size_t elem_align);
size_t zcomponent_store_bytes(uint32_t entity_capacity);
size_t zcomponent_component_bytes(uint32_t entity_capacity, size_t elem_size,
                                  size_t elem_align);

/* Backing storage must remain alive and disjoint from the store and other types. */
enum zcontract_err zcomponent_init(struct zcomponent_store *store, void *backing,
                                   size_t backing_bytes, uint32_t entity_capacity);
enum zcontract_err zcomponent_register(struct zcomponent_store *store,
                                       const struct zcomponent_schema *schema,
                                       void *backing, size_t backing_bytes);

/* Entity handles use the shared packed-handle convention. */
enum zcontract_err zcomponent_spawn(struct zcomponent_store *store,
                                    zcomponent_entity *entity_out);
enum zcontract_err zcomponent_destroy(struct zcomponent_store *store,
                                      zcomponent_entity entity);
bool zcomponent_entity_exists(const struct zcomponent_store *store,
                              zcomponent_entity entity);
uint32_t zcomponent_entity_count(const struct zcomponent_store *store);
uint64_t zcomponent_entity_mask(const struct zcomponent_store *store,
                                zcomponent_entity entity);
uint64_t zcomponent_registered_mask(const struct zcomponent_store *store);
uint64_t zcomponent_epoch(const struct zcomponent_store *store);

/* Attach and set reject duplicate or missing components respectively. */
enum zcontract_err zcomponent_attach(struct zcomponent_store *store,
                                     zcomponent_entity entity, uint32_t type_id,
                                     const void *element, size_t element_bytes);
enum zcontract_err zcomponent_set(struct zcomponent_store *store,
                                  zcomponent_entity entity, uint32_t type_id,
                                  const void *element, size_t element_bytes);
enum zcontract_err zcomponent_get(const struct zcomponent_store *store,
                                  zcomponent_entity entity, uint32_t type_id,
                                  void *element_out, size_t element_bytes);
enum zcontract_err zcomponent_remove(struct zcomponent_store *store,
                                     zcomponent_entity entity, uint32_t type_id);
bool zcomponent_has(const struct zcomponent_store *store,
                    zcomponent_entity entity, uint32_t type_id);

/* Dense indices are unstable across removals; entity handles are stable. */
uint32_t zcomponent_count(const struct zcomponent_store *store, uint32_t type_id);
zcomponent_entity zcomponent_dense_entity(const struct zcomponent_store *store,
                                          uint32_t type_id, uint32_t dense_index);
uint64_t zcomponent_dense_epoch(const struct zcomponent_store *store,
                                uint32_t type_id, uint32_t dense_index);
enum zcontract_err zcomponent_dense_get(const struct zcomponent_store *store,
                                        uint32_t type_id, uint32_t dense_index,
                                        void *element_out, size_t element_bytes);

/* Views return only matches. Dirty views use a strict epoch comparison. */
enum zcontract_err zcomponent_view_init(const struct zcomponent_store *store,
                                        uint64_t required_mask,
                                        uint64_t excluded_mask,
                                        struct zcomponent_view *view_out);
enum zcontract_err zcomponent_dirty_view_init(const struct zcomponent_store *store,
                                              uint32_t type_id,
                                              uint64_t since_epoch,
                                              struct zcomponent_view *view_out);
enum zcontract_err zcomponent_view_next(struct zcomponent_view *view,
                                        zcomponent_entity *entity_out,
                                        bool *has_entity_out);

/* Snapshots contain one type in canonical entity-slot order. */
enum zcontract_err zcomponent_snapshot_encode(const struct zcomponent_store *store,
                                              uint32_t type_id, uint8_t *out,
                                              size_t capacity, size_t *written_out);
/* Scratch holds staged elements and entity indices. Zero means empty or invalid. */
size_t zcomponent_snapshot_scratch_bytes(uint32_t count, size_t elem_size,
                                         size_t elem_align);
/* Scratch must be element-aligned and disjoint from input and store storage. */
enum zcontract_err zcomponent_snapshot_decode(struct zcomponent_store *store,
                                              const uint8_t *bytes, size_t size,
                                              void *scratch, size_t scratch_bytes);

#ifdef __cplusplus
}
#endif

#endif
