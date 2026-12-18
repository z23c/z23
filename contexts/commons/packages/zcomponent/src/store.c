/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static enum zcontract_err lookup(const struct zcomponent_store *store,
                                 uint32_t type_id,
                                 const struct zcomponent_type **type_out)
{
    if (!zc_valid_store(store))
        return ZCONTRACT_INVALID_ARG;
    if (type_id >= ZCOMPONENT_MAX_TYPES)
        return ZCONTRACT_OUT_OF_RANGE;
    const struct zcomponent_type *type = &store->types[type_id];
    if (!type->registered)
        return ZCONTRACT_NOT_FOUND;
    if (type_out)
        *type_out = type;
    return ZCONTRACT_OK;
}

static enum zcontract_err mutable_lookup(struct zcomponent_store *store,
                                         uint32_t type_id,
                                         struct zcomponent_type **type_out)
{
    const struct zcomponent_type *type;
    enum zcontract_err error = lookup(store, type_id, &type);
    if (error == ZCONTRACT_OK)
        *type_out = (struct zcomponent_type *)type;
    return error;
}

static enum zcontract_err dense_index(const struct zcomponent_store *store,
                                      const struct zcomponent_type *type,
                                      uint32_t entity_index, uint32_t type_id,
                                      uint32_t *index_out)
{
    uint64_t bit = UINT64_C(1) << type_id;
    if (!(store->masks[entity_index] & bit))
        return ZCONTRACT_NOT_FOUND;
    uint32_t dense = type->sparse[entity_index];
    if (dense >= type->count || type->dense[dense] != store->entities[
            store->slots[entity_index].dense_index])
        return ZCONTRACT_CORRUPT;
    if (index_out)
        *index_out = dense;
    return ZCONTRACT_OK;
}

static enum zcontract_err prepare(const struct zcomponent_store *store,
                                  zcomponent_entity entity, uint32_t type_id,
                                  const void *element, size_t element_bytes,
                                  const struct zcomponent_type **type_out,
                                  uint32_t *entity_index)
{
    if (!element)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err error = lookup(store, type_id, type_out);
    if (error != ZCONTRACT_OK)
        return error;
    if (!zc_entity_index(store, entity, entity_index))
        return ZCONTRACT_STALE_HANDLE;
    if (element_bytes != (*type_out)->schema.elem_size)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zcomponent_attach(struct zcomponent_store *store,
                                     zcomponent_entity entity, uint32_t type_id,
                                     const void *element, size_t element_bytes)
{
    const struct zcomponent_type *constant_type;
    uint32_t entity_index;
    enum zcontract_err error = prepare(store, entity, type_id, element,
                                       element_bytes, &constant_type, &entity_index);
    if (error != ZCONTRACT_OK)
        return error;
    struct zcomponent_type *type = (struct zcomponent_type *)constant_type;
    if (store->masks[entity_index] & (UINT64_C(1) << type_id))
        return ZCONTRACT_DENIED;
    if (type->count == store->capacity)
        return ZCONTRACT_CAPACITY;
    if (type->schema.validate && !type->schema.validate(type->schema.context, element))
        return ZCONTRACT_DENIED;
    if (store->epoch == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;

    uint32_t dense = type->count;
    unsigned char *destination = zc_element(type, dense);
    if (zc_bump_epoch(store) != ZCONTRACT_OK)
        return ZCONTRACT_OVERFLOW;
    memset(destination, 0, type->stride);
    memcpy(destination, element, type->schema.elem_size);
    type->dense[dense] = entity;
    type->dirty_epochs[dense] = store->epoch;
    type->sparse[entity_index] = dense;
    ++type->count;
    store->masks[entity_index] |= UINT64_C(1) << type_id;
    return ZCONTRACT_OK;
}

enum zcontract_err zcomponent_set(struct zcomponent_store *store,
                                  zcomponent_entity entity, uint32_t type_id,
                                  const void *element, size_t element_bytes)
{
    const struct zcomponent_type *constant_type;
    uint32_t entity_index;
    enum zcontract_err error = prepare(store, entity, type_id, element,
                                       element_bytes, &constant_type, &entity_index);
    if (error != ZCONTRACT_OK)
        return error;
    struct zcomponent_type *type = (struct zcomponent_type *)constant_type;
    uint32_t dense;
    error = dense_index(store, type, entity_index, type_id, &dense);
    if (error != ZCONTRACT_OK)
        return error;
    if (type->schema.validate && !type->schema.validate(type->schema.context, element))
        return ZCONTRACT_DENIED;

    unsigned char *destination = zc_element(type, dense);
    if (!memcmp(destination, element, type->schema.elem_size))
        return ZCONTRACT_OK;
    if (store->epoch == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;
    if (zc_bump_epoch(store) != ZCONTRACT_OK)
        return ZCONTRACT_OVERFLOW;
    memcpy(destination, element, type->schema.elem_size);
    type->dirty_epochs[dense] = store->epoch;
    return ZCONTRACT_OK;
}

enum zcontract_err zcomponent_get(const struct zcomponent_store *store,
                                  zcomponent_entity entity, uint32_t type_id,
                                  void *element_out, size_t element_bytes)
{
    const struct zcomponent_type *type;
    uint32_t entity_index;
    enum zcontract_err error = prepare(store, entity, type_id, element_out,
                                       element_bytes, &type, &entity_index);
    if (error != ZCONTRACT_OK)
        return error;
    uint32_t dense;
    error = dense_index(store, type, entity_index, type_id, &dense);
    if (error != ZCONTRACT_OK)
        return error;
    memcpy(element_out, zc_const_element(type, dense), type->schema.elem_size);
    return ZCONTRACT_OK;
}

bool zcomponent_has(const struct zcomponent_store *store,
                    zcomponent_entity entity, uint32_t type_id)
{
    const struct zcomponent_type *type;
    uint32_t entity_index;
    return lookup(store, type_id, &type) == ZCONTRACT_OK &&
           zc_entity_index(store, entity, &entity_index) &&
           dense_index(store, type, entity_index, type_id, NULL) == ZCONTRACT_OK;
}

void zc_detach_at(struct zcomponent_store *store, struct zcomponent_type *type,
                  uint32_t type_id, uint32_t dense_index)
{
    uint32_t last = type->count - 1;
    zcomponent_entity removed = type->dense[dense_index];
    uint32_t removed_index = (uint32_t)removed;
    if (dense_index != last) {
        zcomponent_entity moved = type->dense[last];
        memcpy(zc_element(type, dense_index), zc_element(type, last), type->stride);
        type->dense[dense_index] = moved;
        type->dirty_epochs[dense_index] = type->dirty_epochs[last];
        type->sparse[(uint32_t)moved] = dense_index;
    }
    memset(zc_element(type, last), 0, type->stride);
    type->dense[last] = ZCOMPONENT_ENTITY_NULL;
    type->dirty_epochs[last] = 0;
    type->sparse[removed_index] = ZCOMPONENT_NONE;
    --type->count;
    store->masks[removed_index] &= ~(UINT64_C(1) << type_id);
}

enum zcontract_err zcomponent_remove(struct zcomponent_store *store,
                                     zcomponent_entity entity, uint32_t type_id)
{
    struct zcomponent_type *type;
    enum zcontract_err error = mutable_lookup(store, type_id, &type);
    if (error != ZCONTRACT_OK)
        return error;
    uint32_t entity_index;
    if (!zc_entity_index(store, entity, &entity_index))
        return ZCONTRACT_STALE_HANDLE;
    uint32_t dense;
    error = dense_index(store, type, entity_index, type_id, &dense);
    if (error != ZCONTRACT_OK)
        return error;
    if (store->epoch == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;
    if (zc_bump_epoch(store) != ZCONTRACT_OK)
        return ZCONTRACT_OVERFLOW;
    zc_detach_at(store, type, type_id, dense);
    return ZCONTRACT_OK;
}

uint32_t zcomponent_count(const struct zcomponent_store *store, uint32_t type_id)
{
    const struct zcomponent_type *type = zc_const_type(store, type_id);
    return type ? type->count : 0;
}

zcomponent_entity zcomponent_dense_entity(const struct zcomponent_store *store,
                                          uint32_t type_id, uint32_t dense_index)
{
    const struct zcomponent_type *type = zc_const_type(store, type_id);
    return type && dense_index < type->count ? type->dense[dense_index]
                                             : ZCOMPONENT_ENTITY_NULL;
}

uint64_t zcomponent_dense_epoch(const struct zcomponent_store *store,
                                uint32_t type_id, uint32_t dense_index)
{
    const struct zcomponent_type *type = zc_const_type(store, type_id);
    return type && dense_index < type->count ? type->dirty_epochs[dense_index] : 0;
}

enum zcontract_err zcomponent_dense_get(const struct zcomponent_store *store,
                                        uint32_t type_id, uint32_t dense_index,
                                        void *element_out, size_t element_bytes)
{
    const struct zcomponent_type *type;
    enum zcontract_err error = lookup(store, type_id, &type);
    if (error != ZCONTRACT_OK)
        return error;
    if (!element_out)
        return ZCONTRACT_INVALID_ARG;
    if (element_bytes != type->schema.elem_size)
        return ZCONTRACT_OUT_OF_RANGE;
    if (dense_index >= type->count)
        return ZCONTRACT_NOT_FOUND;
    memcpy(element_out, zc_const_element(type, dense_index), type->schema.elem_size);
    return ZCONTRACT_OK;
}
