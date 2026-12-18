/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

typedef struct {
    bool seen[ZPE_MAX_NODES];
    bool existing_only;
} live_walk;

zpe_status zpe_world_status(zwe_status status)
{
    switch (status) {
    case ZWE_OK: return ZCONTRACT_OK;
    case ZWE_STALE_HANDLE: return ZCONTRACT_STALE_HANDLE;
    case ZWE_CAPACITY: return ZCONTRACT_CAPACITY;
    case ZWE_INVALID_TRANSFORM: return ZCONTRACT_OUT_OF_RANGE;
    case ZWE_ACTIVE: return ZCONTRACT_DENIED;
    case ZWE_OVERFLOW: return ZCONTRACT_OVERFLOW;
    default: return ZCONTRACT_CORRUPT;
    }
}

static uint32_t link_id(uint32_t owner, uint32_t index)
{
    return 1 + owner * ZPE_MAX_CHILDREN + index;
}

static zpe_status new_node(zpe_editor *editor, uint32_t prefab, zpe_handle parent,
                            uint32_t link, const double offset[3], uint32_t *index)
{
    zpe_node *nodes = editor->draft->nodes;
    uint32_t id = 0;
    while (id < ZPE_MAX_NODES && nodes[id].handle)
        ++id;
    if (id == ZPE_MAX_NODES)
        return ZCONTRACT_CAPACITY;
    zpe_handle handle = zpe_new_handle(editor, id, ZPE_NODE_TAG);
    if (!handle)
        return ZCONTRACT_OVERFLOW;
    nodes[id] = (zpe_node){.handle = handle, .parent = parent, .prefab = prefab,
                          .link = link, .offset = {offset[0], offset[1], offset[2]}};
    *index = id;
    return ZCONTRACT_OK;
}

zpe_status zpe_instantiate(zpe_editor *editor, zpe_handle prefab,
                           const double offset[3], zpe_handle *out)
{
    zpe_state *state = zpe_draft(editor);
    if (!state || !out || !zpe_offset_valid(offset))
        return ZCONTRACT_INVALID_ARG;
    uint32_t id = zpe_prefab_index(state, prefab);
    if (id == ZPE_NONE)
        return ZCONTRACT_STALE_HANDLE;
    uint32_t node;
    zpe_status status = new_node(editor, id, 0, 0, offset, &node);
    if (status == ZCONTRACT_OK)
        *out = state->nodes[node].handle;
    return status;
}

static uint32_t find_child(const zpe_state *state, zpe_handle parent, uint32_t link)
{
    for (uint32_t i = 0; i < ZPE_MAX_NODES; ++i) {
        const zpe_node *node = &state->nodes[i];
        if (node->handle && node->parent == parent && node->link == link)
            return i;
    }
    return ZPE_NONE;
}

zpe_status zpe_child(const zpe_editor *editor, zpe_handle node, zpe_handle declaring_prefab,
                     uint32_t child_index, zpe_handle *out)
{
    const zpe_state *state = zpe_current(editor);
    if (!state || !out)
        return ZCONTRACT_INVALID_ARG;
    uint32_t owner = zpe_prefab_index(state, declaring_prefab);
    if (owner == ZPE_NONE || zpe_node_index(state, node) == ZPE_NONE)
        return ZCONTRACT_STALE_HANDLE;
    if (child_index >= state->prefabs[owner].child_count)
        return ZCONTRACT_NOT_FOUND;
    uint32_t index = find_child(state, node, link_id(owner, child_index));
    if (index == ZPE_NONE)
        return ZCONTRACT_NOT_FOUND;
    *out = state->nodes[index].handle;
    return ZCONTRACT_OK;
}

static bool value_at(const zpe_state *state, const zpe_node *node, uint32_t key,
                     double *out)
{
    if (zpe_field_get(&node->overrides, key, out))
        return true;
    if (zpe_field_get(&state->prefabs[node->prefab].effective, key, out))
        return true;
    if (!zpe_position_key(key))
        return false;
    *out = 0;
    return true;
}

zpe_status zpe_get(const zpe_editor *editor, zpe_handle node, uint32_t key, double *out)
{
    const zpe_state *state = zpe_current(editor);
    if (!state || !key || !out)
        return ZCONTRACT_INVALID_ARG;
    uint32_t index = zpe_node_index(state, node);
    if (index == ZPE_NONE || !zwe_world_get(editor->world, state->nodes[index].entity))
        return ZCONTRACT_STALE_HANDLE;
    return value_at(state, &state->nodes[index], key, out) ? ZCONTRACT_OK : ZCONTRACT_NOT_FOUND;
}

zpe_status zpe_entity(const zpe_editor *editor, zpe_handle node, zwe_handle *out)
{
    const zpe_state *state = zpe_current(editor);
    if (!state || !out)
        return ZCONTRACT_INVALID_ARG;
    uint32_t index = zpe_node_index(state, node);
    if (index == ZPE_NONE || !zwe_world_get(editor->world, state->nodes[index].entity))
        return ZCONTRACT_STALE_HANDLE;
    *out = state->nodes[index].entity;
    return ZCONTRACT_OK;
}

static zpe_status visit(zpe_editor *editor, live_walk *walk, uint32_t id, uint32_t depth);

static zpe_status visit_links(zpe_editor *editor, live_walk *walk, uint32_t id,
                               uint32_t owner, uint32_t depth)
{
    const zpe_prefab *p = &editor->draft->prefabs[owner];
    zpe_handle parent = editor->draft->nodes[id].handle;
    if (p->parent != ZPE_NONE) {
        zpe_status status = visit_links(editor, walk, id, p->parent, depth);
        if (status != ZCONTRACT_OK)
            return status;
    }
    for (uint32_t i = 0; i < p->child_count; ++i) {
        const zpe_link *link = &p->children[i];
        uint32_t slot = link_id(owner, i);
        uint32_t child = find_child(editor->draft, parent, slot);
        if (child == ZPE_NONE) {
            if (walk->existing_only)
                continue;
            zpe_status status = new_node(editor, link->target, parent, slot, link->offset, &child);
            if (status != ZCONTRACT_OK)
                return status;
        }
        zpe_status status = visit(editor, walk, child, depth + 1);
        if (status != ZCONTRACT_OK)
            return status;
    }
    return ZCONTRACT_OK;
}

static zpe_status validate_overrides(const zpe_state *state, const zpe_node *node)
{
    const zpe_fields *fields = &state->prefabs[node->prefab].effective;
    for (uint32_t i = 0; i < node->overrides.count; ++i) {
        uint32_t key = node->overrides.items[i].key;
        double ignored;
        if (!zpe_position_key(key) && !zpe_field_get(fields, key, &ignored))
            return ZCONTRACT_NOT_FOUND;
    }
    return ZCONTRACT_OK;
}

static zpe_status visit(zpe_editor *editor, live_walk *walk, uint32_t id, uint32_t depth)
{
    zpe_node *node = &editor->draft->nodes[id];
    zpe_status status = validate_overrides(editor->draft, node);
    if (status != ZCONTRACT_OK)
        return status;
    walk->seen[id] = true;
    if (!walk->existing_only)
        editor->draft->node_order[editor->draft->node_count++] = id;
    node->depth = depth;
    return visit_links(editor, walk, id, node->prefab, depth);
}

static zpe_status prune(zpe_editor *editor, const live_walk *walk)
{
    for (uint32_t level = ZPE_MAX_DEPTH + 1; level > 0; --level) {
        for (uint32_t i = 0; i < ZPE_MAX_NODES; ++i) {
            zpe_node *node = &editor->draft->nodes[i];
            if (!node->handle || walk->seen[i] || node->depth != level - 1)
                continue;
            if (node->overrides.count)
                return ZCONTRACT_DENIED;
            zwe_op op = {.type = ZWE_DELETE, .entity = node->entity};
            zwe_status status = zwe_tx_add(editor->world, &op, nullptr);
            if (status != ZWE_OK)
                return zpe_world_status(status);
            *node = (zpe_node){0};
        }
    }
    return ZCONTRACT_OK;
}

static zpe_status sync_node(zpe_editor *editor, zpe_node *node)
{
    zwe_transform transform = zwe_transform_identity();
    for (uint32_t i = 0; i < 3; ++i) {
        double value;
        value_at(editor->draft, node, ZPE_POSITION_X + i, &value);
        transform.position[i] = node->offset[i] + value;
    }
    if (node->entity) {
        const zwe_entity *live = zwe_world_get(editor->world, node->entity);
        if (!live)
            return ZCONTRACT_STALE_HANDLE;
        if (!memcmp(live->transform.position, transform.position, sizeof transform.position))
            return ZCONTRACT_OK;
        zwe_op op = {.type = ZWE_SET_TRANSFORM, .entity = node->entity, .transform = transform};
        return zpe_world_status(zwe_tx_add(editor->world, &op, nullptr));
    }
    uint32_t parent = zpe_node_index(editor->draft, node->parent);
    zwe_op op = {.type = ZWE_CREATE, .transform = transform};
    if (parent != ZPE_NONE)
        op.parent = editor->draft->nodes[parent].entity;
    return zpe_world_status(zwe_tx_add(editor->world, &op, &node->entity));
}

static zpe_status walk_roots(zpe_editor *editor, live_walk *walk)
{
    for (uint32_t i = 0; i < ZPE_MAX_NODES; ++i) {
        const zpe_node *node = &editor->draft->nodes[i];
        if (node->handle && !node->parent) {
            zpe_status status = visit(editor, walk, i, 0);
            if (status != ZCONTRACT_OK)
                return status;
        }
    }
    return ZCONTRACT_OK;
}

static zpe_status stage_world(zpe_editor *editor, live_walk *walk)
{
    zpe_status status = prune(editor, walk);
    if (status != ZCONTRACT_OK)
        return status;
    walk->existing_only = false;
    editor->draft->node_count = 0;
    status = walk_roots(editor, walk);
    for (uint32_t i = 0; status == ZCONTRACT_OK && i < editor->draft->node_count; ++i)
        status = sync_node(editor, &editor->draft->nodes[editor->draft->node_order[i]]);
    if (status != ZCONTRACT_OK || !editor->world->tx_count)
        return status;
    status = zpe_world_status(zwe_tx_commit(editor->world));
    editor->draft->world_step = status == ZCONTRACT_OK;
    return status;
}

zpe_status zpe_live_commit(zpe_editor *editor)
{
    live_walk walk = {.existing_only = true};
    zpe_status status = walk_roots(editor, &walk);
    if (status != ZCONTRACT_OK)
        return status;
    zwe_status begin = zwe_tx_begin(editor->world);
    if (begin != ZWE_OK)
        return zpe_world_status(begin);
    status = stage_world(editor, &walk);
    if (!editor->draft->world_step)
        zwe_tx_abort(editor->world);
    return status;
}
