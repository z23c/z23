/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static bool creates(const zep_slot *slot)
{
    return slot->current.live && (!slot->base.live ||
        slot->base.generation != slot->current.generation);
}

static bool deletes(const zep_slot *slot)
{
    return slot->base.live && (!slot->current.live ||
        slot->base.generation != slot->current.generation);
}

static bool modifies(const zep_slot *slot)
{
    return slot->base.live && slot->current.live &&
        slot->base.generation == slot->current.generation &&
        !zep_same_state(&slot->base, &slot->current);
}

static unsigned prop_state(const struct zscene *scene, zscene_node_t node,
                           const char *name)
{
    union zscene_prop_value value;
    if (zscene_prop_get(scene, node, name, ZSCENE_PROP_STR, &value))
        return 1;
    const enum zscene_prop_type types[] = {
        ZSCENE_PROP_BOOL, ZSCENE_PROP_I64, ZSCENE_PROP_F32, ZSCENE_PROP_VEC3
    };
    for (unsigned i = 0; i < sizeof types / sizeof types[0]; ++i) {
        if (zscene_prop_get(scene, node, name, types[i], &value))
            return 2;
    }
    return 0;
}

static bool existing_node_ok(const struct zscene *scene, zscene_node_t node,
                             uint32_t *new_props)
{
    if (!zscene_node_exists(scene, node))
        return false;
    unsigned asset = prop_state(scene, node, ZEP_SCENE_ASSET_PROP);
    unsigned tags = prop_state(scene, node, ZEP_SCENE_TAGS_PROP);
    if (asset == 2 || tags == 2)
        return false;
    *new_props += !asset + !tags;
    return true;
}

static enum zcontract_err preflight_slot(const zep_session *session,
                                         uint32_t index, uint32_t *new_props,
                                         uint32_t *edit_count)
{
    const zep_slot *slot = &session->slots[index];
    if (deletes(slot) && (!zscene_node_exists(session->scene, slot->base_scene) ||
        zscene_node_first_child(session->scene, slot->base_scene) != ZSCENE_NODE_NULL))
        return ZCONTRACT_STALE_HANDLE;
    if (modifies(slot) && !existing_node_ok(session->scene, slot->base_scene,
                                            new_props))
        return ZCONTRACT_STALE_HANDLE;
    if (creates(slot)) {
        *new_props += 2;
        *edit_count += 3;
    } else if (modifies(slot)) {
        *edit_count += 3;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zep_scene_preflight(zep_session *session, bool *structural,
                                       bool *nonstructural)
{
    uint32_t create_count = 0, delete_count = 0, new_props = 0, edits = 0;
    for (uint32_t i = 0; i < session->slot_cap; ++i) {
        create_count += creates(&session->slots[i]);
        delete_count += deletes(&session->slots[i]);
        enum zcontract_err status = preflight_slot(session, i, &new_props, &edits);
        if (status != ZCONTRACT_OK)
            return status;
    }
    *structural = create_count != 0 || delete_count != 0;
    *nonstructural = edits != 0;
    struct zscene *scene = session->scene;
    if (delete_count > scene->live_nodes ||
        create_count > scene->max_nodes - (scene->live_nodes - delete_count))
        return ZCONTRACT_CAPACITY;
    if (new_props > scene->max_props -
        (scene->live_props < scene->max_props ? scene->live_props : scene->max_props))
        return ZCONTRACT_CAPACITY;
    if (*nonstructural) {
        uint32_t used = *structural ? 0 : scene->undo_pos;
        if (used > scene->max_undo || edits > scene->max_undo - used)
            return ZCONTRACT_CAPACITY;
    }
    return ZCONTRACT_OK;
}

static char hex_digit(unsigned value)
{
    return (char)(value < 10 ? '0' + (int)value : 'a' + (int)(value - 10));
}

static void hex_byte(char *out, unsigned char value)
{
    out[0] = hex_digit(value >> 4);
    out[1] = hex_digit(value & 15u);
}

static void node_name(uint32_t slot, uint32_t generation, char out[22])
{
    memcpy(out, "zep-", 4);
    for (unsigned i = 0; i < 4; ++i)
        hex_byte(out + 4 + i * 2, (unsigned char)(slot >> (24 - i * 8)));
    out[12] = '-';
    for (unsigned i = 0; i < 4; ++i)
        hex_byte(out + 13 + i * 2, (unsigned char)(generation >> (24 - i * 8)));
    out[21] = 0;
}

static zscene_node_t parent_node(const zep_session *session,
                                 const zep_slot *slot)
{
    zwe_handle parent = slot->current.parent;
    if (!parent)
        return session->scene_root;
    uint32_t index = zep_resolve(session->slots, session->slot_cap, true, parent);
    if (index == session->slot_cap)
        return ZSCENE_NODE_NULL;
    return session->slots[index].preview_scene;
}

static bool create_nodes(zep_session *session)
{
    for (uint32_t i = 0; i < session->step_count; ++i) {
        const zwe_op *op = &session->steps[i];
        if (op->type != ZWE_CREATE)
            continue;
        uint32_t slot = zep_resolve(session->slots, session->slot_cap, true,
                                    op->entity);
        if (slot == session->slot_cap)
            continue;
        zep_slot *entry = &session->slots[slot];
        if (!creates(entry))
            return false;
        char name[22];
        node_name(slot, entry->current.generation, name);
        zscene_node_t node = zscene_node_create(session->scene, name,
                                                parent_node(session, entry));
        if (node == ZSCENE_NODE_NULL)
            return false;
        entry->preview_scene = node;
    }
    return true;
}

static bool delete_nodes(zep_session *session)
{
    for (uint32_t i = 0; i < session->slot_cap; ++i) {
        zep_slot *slot = &session->slots[i];
        if (deletes(slot) && !zscene_node_destroy(session->scene, slot->base_scene))
            return false;
    }
    return true;
}

static bool set_transform(zep_session *session, zscene_node_t node,
                          const zwe_transform *transform)
{
    float position[3], rotation[4], scale[3];
    for (unsigned i = 0; i < 3; ++i) {
        position[i] = (float)transform->position[i];
        scale[i] = (float)transform->scale[i];
    }
    for (unsigned i = 0; i < 4; ++i)
        rotation[i] = (float)transform->quaternion[i];
    return zscene_node_set_local_trs(session->scene, node, position, rotation, scale);
}

static bool set_asset(zep_session *session, zscene_node_t node,
                      const zwe_asset *asset)
{
    union zscene_prop_value value = {0};
    for (unsigned i = 0; i < ZWE_ASSET_HASH_BYTES; ++i)
        hex_byte(value.str + i * 2, asset->hash[i]);
    value.str[ZWE_ASSET_HASH_BYTES * 2] = 0;
    return zscene_prop_set(session->scene, node, ZEP_SCENE_ASSET_PROP,
                           ZSCENE_PROP_STR, &value);
}

static bool set_tags(zep_session *session, zscene_node_t node, uint64_t tags)
{
    union zscene_prop_value value = {0};
    for (unsigned i = 0; i < 8; ++i)
        hex_byte(value.str + i * 2, (unsigned char)(tags >> (56 - i * 8)));
    value.str[16] = 0;
    return zscene_prop_set(session->scene, node, ZEP_SCENE_TAGS_PROP,
                           ZSCENE_PROP_STR, &value);
}

static bool sync_nodes(zep_session *session)
{
    for (uint32_t i = 0; i < session->slot_cap; ++i) {
        zep_slot *slot = &session->slots[i];
        if (!creates(slot) && !modifies(slot))
            continue;
        zscene_node_t node = creates(slot) ? slot->preview_scene : slot->base_scene;
        if (!set_transform(session, node, &slot->current.transform) ||
            !set_asset(session, node, &slot->current.asset) ||
            !set_tags(session, node, slot->current.tags))
            return false;
    }
    return true;
}

static enum zcontract_err sync_scene(zep_session *session, bool nonstructural)
{
    if (!nonstructural)
        return ZCONTRACT_OK;
    if (!zscene_tx_begin(session->scene))
        return ZCONTRACT_CAPACITY;
    if (!sync_nodes(session)) {
        if (session->scene->tx_active)
            (void)zscene_tx_rollback(session->scene);
        return ZCONTRACT_CORRUPT;
    }
    return zscene_tx_commit(session->scene) ? ZCONTRACT_OK : ZCONTRACT_DENIED;
}

enum zcontract_err zep_scene_apply(zep_session *session, bool structural,
                                   bool nonstructural)
{
    if (structural && !delete_nodes(session))
        return ZCONTRACT_STALE_HANDLE;
    if (structural && !create_nodes(session))
        return ZCONTRACT_OUT_OF_RANGE;
    if (structural) {
        session->scene->root_first = (uint32_t)session->scene_root;
        session->scene->root_last = (uint32_t)session->scene_root;
    }
    enum zcontract_err status = sync_scene(session, nonstructural);
    if (status != ZCONTRACT_OK)
        return status;
    if ((structural || nonstructural) &&
        !zscene_update_world_transforms(session->scene))
        return ZCONTRACT_OVERFLOW;
    return ZCONTRACT_OK;
}

void zep_scene_publish_nodes(zep_session *session)
{
    for (uint32_t i = 0; i < session->slot_cap; ++i) {
        if (deletes(&session->slots[i]))
            session->scene_nodes[i] = ZSCENE_NODE_NULL;
        if (creates(&session->slots[i]))
            session->scene_nodes[i] = session->slots[i].preview_scene;
    }
}
