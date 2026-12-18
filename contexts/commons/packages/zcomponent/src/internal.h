/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOMPONENT_INTERNAL_H
#define ZCOMPONENT_INTERNAL_H

#include "zcomponent/zcomponent.h"

#define ZCOMPONENT_MAGIC UINT32_C(0x5a434d50)
#define ZCOMPONENT_ENTITY_TAG 1u
#define ZCOMPONENT_NONE UINT32_MAX

static inline bool zc_align_up(size_t value, size_t alignment, size_t *out)
{
    size_t mask = alignment - 1;
    if (!alignment || (alignment & mask) || value > SIZE_MAX - mask)
        return false;
    *out = (value + mask) & ~mask;
    return true;
}

static inline bool zc_reserve(size_t *offset, size_t bytes, size_t alignment,
                              size_t *start)
{
    if (!zc_align_up(*offset, alignment, start) || bytes > SIZE_MAX - *start)
        return false;
    *offset = *start + bytes;
    return true;
}

static inline bool zc_valid_store(const struct zcomponent_store *store)
{
    return store && store->magic == ZCOMPONENT_MAGIC && store->capacity &&
           store->slots && store->entities && store->masks &&
           store->count <= store->capacity && store->available <= store->capacity &&
           store->count + store->available <= store->capacity;
}

static inline const struct zcomponent_type *zc_const_type(
    const struct zcomponent_store *store, uint32_t type_id)
{
    if (!zc_valid_store(store) || type_id >= ZCOMPONENT_MAX_TYPES)
        return NULL;
    const struct zcomponent_type *type = &store->types[type_id];
    return type->registered ? type : NULL;
}

static inline struct zcomponent_type *zc_type(struct zcomponent_store *store,
                                              uint32_t type_id)
{
    if (!zc_valid_store(store) || type_id >= ZCOMPONENT_MAX_TYPES)
        return NULL;
    struct zcomponent_type *type = &store->types[type_id];
    return type->registered ? type : NULL;
}

static inline bool zc_entity_index(const struct zcomponent_store *store,
                                   zcomponent_entity entity, uint32_t *index_out)
{
    if (!zc_valid_store(store) ||
        !zcontract_handle_is_valid((zcontract_handle)entity))
        return false;
    struct zcontract_parts parts = zcontract_handle_unpack((zcontract_handle)entity);
    if (parts.type_tag != ZCOMPONENT_ENTITY_TAG || parts.index >= store->capacity)
        return false;
    const struct zcomponent_slot *slot = &store->slots[parts.index];
    if (!slot->live || slot->generation != parts.generation ||
        slot->dense_index >= store->count)
        return false;
    if (store->entities[slot->dense_index] != entity)
        return false;
    if (index_out)
        *index_out = parts.index;
    return true;
}

static inline unsigned char *zc_element(struct zcomponent_type *type,
                                        uint32_t dense_index)
{
    return type->elements + (size_t)dense_index * type->stride;
}

static inline const unsigned char *zc_const_element(
    const struct zcomponent_type *type, uint32_t dense_index)
{
    return type->elements + (size_t)dense_index * type->stride;
}

static inline enum zcontract_err zc_bump_epoch(struct zcomponent_store *store)
{
    if (store->epoch == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;
    ++store->epoch;
    return ZCONTRACT_OK;
}

void zc_detach_at(struct zcomponent_store *store, struct zcomponent_type *type,
                  uint32_t type_id, uint32_t dense_index);
bool zc_overlaps(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
bool zc_overlaps_store(const struct zcomponent_store *store, const void *bytes,
                       size_t size);

#endif
