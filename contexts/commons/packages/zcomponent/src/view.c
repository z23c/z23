/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum zcontract_err zcomponent_view_init(const struct zcomponent_store *store,
                                        uint64_t required_mask,
                                        uint64_t excluded_mask,
                                        struct zcomponent_view *view_out)
{
    if (!view_out)
        return ZCONTRACT_INVALID_ARG;
    *view_out = (struct zcomponent_view){0};
    if (!zc_valid_store(store))
        return ZCONTRACT_INVALID_ARG;
    *view_out = (struct zcomponent_view){
        .store = store,
        .required_mask = required_mask,
        .excluded_mask = excluded_mask,
        .dirty_type = ZCOMPONENT_MAX_TYPES
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zcomponent_dirty_view_init(const struct zcomponent_store *store,
                                              uint32_t type_id,
                                              uint64_t since_epoch,
                                              struct zcomponent_view *view_out)
{
    if (!view_out)
        return ZCONTRACT_INVALID_ARG;
    *view_out = (struct zcomponent_view){0};
    if (!zc_valid_store(store))
        return ZCONTRACT_INVALID_ARG;
    if (type_id >= ZCOMPONENT_MAX_TYPES)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!store->types[type_id].registered)
        return ZCONTRACT_NOT_FOUND;
    *view_out = (struct zcomponent_view){
        .store = store,
        .required_mask = UINT64_C(1) << type_id,
        .since_epoch = since_epoch,
        .dirty_type = type_id,
        .dirty_only = true
    };
    return ZCONTRACT_OK;
}

static bool mask_matches(const struct zcomponent_view *view, uint64_t mask)
{
    return (mask & view->required_mask) == view->required_mask &&
           !(mask & view->excluded_mask);
}

static bool dirty_matches(const struct zcomponent_view *view, uint32_t entity_index)
{
    if (!view->dirty_only)
        return true;
    const struct zcomponent_type *type = &view->store->types[view->dirty_type];
    uint32_t dense = type->sparse[entity_index];
    return dense < type->count && type->dirty_epochs[dense] > view->since_epoch;
}

enum zcontract_err zcomponent_view_next(struct zcomponent_view *view,
                                        zcomponent_entity *entity_out,
                                        bool *has_entity_out)
{
    if (!view || !entity_out || !has_entity_out || !zc_valid_store(view->store))
        return ZCONTRACT_INVALID_ARG;
    *entity_out = ZCOMPONENT_ENTITY_NULL;
    *has_entity_out = false;
    if (view->cursor > view->store->count ||
        view->dirty_type > ZCOMPONENT_MAX_TYPES ||
        view->dirty_only != (view->dirty_type < ZCOMPONENT_MAX_TYPES))
        return ZCONTRACT_CORRUPT;

    while (view->cursor < view->store->count) {
        zcomponent_entity entity = view->store->entities[view->cursor++];
        uint32_t index;
        if (!zc_entity_index(view->store, entity, &index))
            return ZCONTRACT_STALE_HANDLE;
        if (!mask_matches(view, view->store->masks[index]) ||
            !dirty_matches(view, index))
            continue;
        *entity_out = entity;
        *has_entity_out = true;
        return ZCONTRACT_OK;
    }
    return ZCONTRACT_OK;
}
