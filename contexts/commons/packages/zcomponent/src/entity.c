/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zcomponent_entity_exists(const struct zcomponent_store *store,
                              zcomponent_entity entity)
{
    return zc_entity_index(store, entity, NULL);
}

uint32_t zcomponent_entity_count(const struct zcomponent_store *store)
{
    return zc_valid_store(store) ? store->count : 0;
}

uint64_t zcomponent_entity_mask(const struct zcomponent_store *store,
                                zcomponent_entity entity)
{
    uint32_t index;
    return zc_entity_index(store, entity, &index) ? store->masks[index] : 0;
}

uint64_t zcomponent_registered_mask(const struct zcomponent_store *store)
{
    return zc_valid_store(store) ? store->registered_mask : 0;
}

uint64_t zcomponent_epoch(const struct zcomponent_store *store)
{
    return zc_valid_store(store) ? store->epoch : 0;
}

enum zcontract_err zcomponent_spawn(struct zcomponent_store *store,
                                    zcomponent_entity *entity_out)
{
    if (!zc_valid_store(store) || !entity_out)
        return ZCONTRACT_INVALID_ARG;
    if (!store->available)
        return ZCONTRACT_CAPACITY;
    if (store->free_head >= store->capacity || store->epoch == UINT64_MAX)
        return store->epoch == UINT64_MAX ? ZCONTRACT_OVERFLOW : ZCONTRACT_CORRUPT;

    uint32_t index = store->free_head;
    struct zcomponent_slot *slot = &store->slots[index];
    zcomponent_entity entity = (zcomponent_entity)zcontract_handle_pack(
        index, slot->generation, ZCOMPONENT_ENTITY_TAG);
    if (!entity || slot->live)
        return ZCONTRACT_CORRUPT;
    if (zc_bump_epoch(store) != ZCONTRACT_OK)
        return ZCONTRACT_OVERFLOW;

    store->free_head = slot->next_free;
    --store->available;
    slot->dense_index = store->count;
    slot->next_free = ZCOMPONENT_NONE;
    slot->live = 1;
    store->entities[store->count++] = entity;
    store->masks[index] = 0;
    *entity_out = entity;
    return ZCONTRACT_OK;
}

static void remove_entity_dense(struct zcomponent_store *store, uint32_t index)
{
    struct zcomponent_slot *slot = &store->slots[index];
    uint32_t dense = slot->dense_index;
    uint32_t last = --store->count;
    if (dense != last) {
        zcomponent_entity moved = store->entities[last];
        store->entities[dense] = moved;
        store->slots[(uint32_t)moved].dense_index = dense;
    }
    store->entities[last] = ZCOMPONENT_ENTITY_NULL;
    slot->dense_index = ZCOMPONENT_NONE;
    slot->live = 0;
}

static void recycle_slot(struct zcomponent_store *store, uint32_t index,
                         zcomponent_entity entity)
{
    struct zcomponent_slot *slot = &store->slots[index];
    zcontract_handle handle = (zcontract_handle)entity;
    store->masks[index] = 0;
    if (zcontract_handle_advance(&handle) != ZCONTRACT_OK) {
        slot->generation = 0;
        slot->next_free = ZCOMPONENT_NONE;
        return;
    }
    slot->generation = zcontract_handle_unpack(handle).generation;
    slot->next_free = store->free_head;
    store->free_head = index;
    ++store->available;
}

static bool can_detach(const struct zcomponent_store *store,
                       zcomponent_entity entity, uint32_t index, uint32_t type_id)
{
    const struct zcomponent_type *type = &store->types[type_id];
    if (!type->registered || type->count > store->capacity)
        return false;
    uint32_t dense = type->sparse[index];
    if (dense >= type->count || type->dense[dense] != entity)
        return false;
    uint32_t last = type->count - 1;
    if (dense == last)
        return true;
    uint32_t moved;
    return zc_entity_index(store, type->dense[last], &moved) &&
           type->sparse[moved] == last &&
           (store->masks[moved] & (UINT64_C(1) << type_id));
}

enum zcontract_err zcomponent_destroy(struct zcomponent_store *store,
                                      zcomponent_entity entity)
{
    if (!zc_valid_store(store))
        return ZCONTRACT_INVALID_ARG;
    uint32_t index;
    if (!zc_entity_index(store, entity, &index))
        return ZCONTRACT_STALE_HANDLE;
    if (store->epoch == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;

    uint32_t last = store->count - 1;
    uint32_t last_index;
    if (!zc_entity_index(store, store->entities[last], &last_index) ||
        store->slots[last_index].dense_index != last)
        return ZCONTRACT_CORRUPT;

    uint64_t mask = store->masks[index];
    for (uint32_t type_id = 0; type_id < ZCOMPONENT_MAX_TYPES; ++type_id) {
        if ((mask & (UINT64_C(1) << type_id)) &&
            !can_detach(store, entity, index, type_id))
            return ZCONTRACT_CORRUPT;
    }

    ++store->epoch;
    for (uint32_t type_id = 0; type_id < ZCOMPONENT_MAX_TYPES; ++type_id) {
        if (!(mask & (UINT64_C(1) << type_id)))
            continue;
        struct zcomponent_type *type = &store->types[type_id];
        zc_detach_at(store, type, type_id, type->sparse[index]);
    }
    remove_entity_dense(store, index);
    recycle_slot(store, index, entity);
    return ZCONTRACT_OK;
}
