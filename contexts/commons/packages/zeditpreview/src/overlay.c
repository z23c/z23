/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

uint32_t zep_resolve(const zep_slot *slots, uint32_t cap, bool preview,
                     zwe_handle handle)
{
    uint32_t slot = (uint32_t)handle;
    uint32_t generation = (uint32_t)(handle >> 32);
    if (!slots || !handle || slot >= cap || !generation)
        return cap;
    const zwe_entity *entity = preview ? &slots[slot].current : &slots[slot].base;
    return entity->live && entity->generation == generation ? slot : cap;
}

zwe_handle zep_handle_at(const zwe_entity *entity, uint32_t slot)
{
    if (!entity || !entity->live || !entity->generation)
        return ZWE_ROOT;
    return ((zwe_handle)entity->generation << 32) | slot;
}

bool zep_same_state(const zwe_entity *a, const zwe_entity *b)
{
    return a->parent == b->parent && a->tags == b->tags &&
        !memcmp(a->transform.position, b->transform.position,
                sizeof a->transform.position) &&
        !memcmp(a->transform.quaternion, b->transform.quaternion,
                sizeof a->transform.quaternion) &&
        !memcmp(a->transform.scale, b->transform.scale, sizeof a->transform.scale) &&
        !memcmp(a->asset.hash, b->asset.hash, sizeof a->asset.hash);
}

bool zep_same_entity(const zwe_entity *a, const zwe_entity *b)
{
    return a->live == b->live && a->generation == b->generation &&
        zep_same_state(a, b);
}

static bool scene_transform_valid(const zwe_transform *transform)
{
    if (!zwe_transform_valid(transform))
        return false;
    for (unsigned i = 0; i < 3; ++i) {
        float position = (float)transform->position[i];
        float scale = (float)transform->scale[i];
        if (!isfinite(position) || !isfinite(scale) || scale <= 0.0f)
            return false;
    }
    for (unsigned i = 0; i < 4; ++i) {
        if (!isfinite((float)transform->quaternion[i]))
            return false;
    }
    return true;
}

static enum zcontract_err create(zep_slot *slots, uint32_t cap,
                                 const zwe_op *op, zwe_handle *created)
{
    if (!scene_transform_valid(&op->transform))
        return ZCONTRACT_OUT_OF_RANGE;
    if (op->parent && zep_resolve(slots, cap, true, op->parent) == cap)
        return ZCONTRACT_STALE_HANDLE;
    uint32_t slot = 0;
    while (slot < cap && (slots[slot].current.live ||
                          !slots[slot].current.generation))
        ++slot;
    if (slot == cap)
        return ZCONTRACT_CAPACITY;
    zwe_entity *entity = &slots[slot].current;
    entity->live = true;
    entity->parent = op->parent;
    entity->transform = op->transform;
    entity->asset = op->asset;
    entity->tags = op->tags;
    slots[slot].preview_scene = ZSCENE_NODE_NULL;
    if (created)
        *created = zep_handle_at(entity, slot);
    return ZCONTRACT_OK;
}

static enum zcontract_err remove_entity(zep_slot *slots, uint32_t cap,
                                        zwe_handle handle)
{
    uint32_t slot = zep_resolve(slots, cap, true, handle);
    if (slot == cap)
        return ZCONTRACT_STALE_HANDLE;
    for (uint32_t i = 0; i < cap; ++i) {
        if (slots[i].current.live && slots[i].current.parent == handle)
            return ZCONTRACT_DENIED;
    }
    zwe_entity *entity = &slots[slot].current;
    uint32_t generation = entity->generation;
    memset(entity, 0, sizeof *entity);
    entity->generation = generation == UINT32_MAX ? 0 : generation + 1;
    slots[slot].preview_scene = ZSCENE_NODE_NULL;
    return ZCONTRACT_OK;
}

static enum zcontract_err set_property(zep_slot *slots, uint32_t cap,
                                       const zwe_op *op)
{
    uint32_t slot = zep_resolve(slots, cap, true, op->entity);
    if (slot == cap)
        return ZCONTRACT_STALE_HANDLE;
    zwe_entity *entity = &slots[slot].current;
    if (op->type == ZWE_SET_TRANSFORM) {
        if (!scene_transform_valid(&op->transform))
            return ZCONTRACT_OUT_OF_RANGE;
        entity->transform = op->transform;
    } else if (op->type == ZWE_BIND_ASSET) {
        entity->asset = op->asset;
    } else if (op->type == ZWE_SET_TAGS) {
        entity->tags = op->tags;
    } else {
        return ZCONTRACT_UNSUPPORTED;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zep_apply(zep_slot *slots, uint32_t cap,
                             const zwe_op *op, zwe_handle *created)
{
    if (op->type == ZWE_CREATE)
        return create(slots, cap, op, created);
    if (op->type == ZWE_DELETE)
        return remove_entity(slots, cap, op->entity);
    return set_property(slots, cap, op);
}

enum zcontract_err zep_rebuild(zep_session *session)
{
    for (uint32_t i = 0; i < session->slot_cap; ++i) {
        session->slots[i].current = session->slots[i].base;
        session->slots[i].preview_scene = session->slots[i].base_scene;
    }
    for (uint32_t i = 0; i < session->step_count; ++i) {
        enum zcontract_err status = zep_apply(session->slots, session->slot_cap,
                                              &session->steps[i], NULL);
        if (status != ZCONTRACT_OK)
            return status;
    }
    return ZCONTRACT_OK;
}

static bool operation_supported(zwe_op_type type)
{
    return type == ZWE_CREATE || type == ZWE_DELETE ||
        type == ZWE_SET_TRANSFORM || type == ZWE_BIND_ASSET ||
        type == ZWE_SET_TAGS;
}

enum zcontract_err zep_stage(zep_session *session, const zwe_op *op,
                             zwe_handle *created)
{
    if (!session || !op)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_active(session))
        return ZCONTRACT_DENIED;
    if (zep_session_range(session, op, sizeof *op) ||
        (created && !zep_output_ok(session, created, sizeof *created)) ||
        (created && zep_ranges_overlap(
            (zep_range){(uintptr_t)op, (uintptr_t)op + sizeof *op},
            (zep_range){(uintptr_t)created, (uintptr_t)created + sizeof *created})))
        return ZCONTRACT_INVALID_ARG;
    if (!operation_supported(op->type))
        return ZCONTRACT_UNSUPPORTED;
    if (session->step_count == session->step_cap)
        return ZCONTRACT_CAPACITY;
    zwe_op copy = *op;
    zwe_handle handle = ZWE_ROOT;
    enum zcontract_err status = zep_apply(session->slots, session->slot_cap,
                                          &copy, &handle);
    if (status != ZCONTRACT_OK)
        return status;
    if (copy.type == ZWE_CREATE)
        copy.entity = handle;
    session->steps[session->step_count++] = copy;
    if (created)
        *created = handle;
    return ZCONTRACT_OK;
}

enum zcontract_err zep_undo_step(zep_session *session)
{
    if (!session)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_active(session))
        return ZCONTRACT_DENIED;
    if (!session->step_count)
        return ZCONTRACT_NOT_FOUND;
    --session->step_count;
    enum zcontract_err status = zep_rebuild(session);
    if (status != ZCONTRACT_OK) {
        ++session->step_count;
        (void)zep_rebuild(session);
    }
    return status;
}

static void make_view(const zep_slot *slot, uint32_t index, bool preview,
                      zwe_handle handle, zep_entity_view *out)
{
    out->handle = handle;
    out->state = preview ? slot->current : slot->base;
    out->scene_node = preview ? slot->preview_scene : slot->base_scene;
    (void)index;
}

enum zcontract_err zep_get(const zep_session *session, zep_view view,
                           zwe_handle handle, zep_entity_view *out)
{
    if (!session || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_view_valid(view))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zep_output_ok(session, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    bool preview = view == ZEP_VIEW_PREVIEW;
    uint32_t slot = zep_resolve(session->slots, session->slot_cap, preview, handle);
    if (slot == session->slot_cap)
        return ZCONTRACT_STALE_HANDLE;
    zep_entity_view result;
    make_view(&session->slots[slot], slot, preview, handle, &result);
    *out = result;
    return ZCONTRACT_OK;
}

enum zcontract_err zep_next(const zep_session *session, zep_view view,
                            uint32_t *cursor, zep_entity_view *out)
{
    if (!session || !cursor || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_view_valid(view))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zep_output_ok(session, cursor, sizeof *cursor) ||
        !zep_output_ok(session, out, sizeof *out) ||
        zep_ranges_overlap((zep_range){(uintptr_t)cursor, (uintptr_t)cursor + sizeof *cursor},
                           (zep_range){(uintptr_t)out, (uintptr_t)out + sizeof *out}))
        return ZCONTRACT_INVALID_ARG;
    if (*cursor > session->slot_cap)
        return ZCONTRACT_OUT_OF_RANGE;
    bool preview = view == ZEP_VIEW_PREVIEW;
    for (uint32_t i = *cursor; i < session->slot_cap; ++i) {
        const zwe_entity *entity = preview ? &session->slots[i].current :
            &session->slots[i].base;
        if (!entity->live)
            continue;
        zep_entity_view result;
        zwe_handle handle = zep_handle_at(entity, i);
        make_view(&session->slots[i], i, preview, handle, &result);
        *out = result;
        *cursor = i + 1;
        return ZCONTRACT_OK;
    }
    *cursor = session->slot_cap;
    return ZCONTRACT_NOT_FOUND;
}
