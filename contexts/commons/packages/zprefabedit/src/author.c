/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

bool zpe_name_valid(const char *name)
{
    if (!name || !name[0])
        return false;
    for (uint32_t i = 0; i <= ZPE_NAME_MAX; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!c)
            return true;
        if (c < 32 || c > 126)
            return false;
    }
    return false;
}

bool zpe_offset_valid(const double offset[3])
{
    return offset && isfinite(offset[0]) && isfinite(offset[1]) && isfinite(offset[2]);
}

zpe_status zpe_create(zpe_editor *editor, const char *name, zpe_handle parent,
                      zpe_handle *out)
{
    zpe_state *state = zpe_draft(editor);
    if (!state || !out || !zpe_name_valid(name))
        return ZCONTRACT_INVALID_ARG;
    uint32_t ancestor = zpe_prefab_index(state, parent);
    if (parent && ancestor == ZPE_NONE)
        return ZCONTRACT_STALE_HANDLE;
    uint32_t id = state->prefab_count;
    if (id == ZPE_MAX_PREFABS)
        return ZCONTRACT_CAPACITY;
    zpe_prefab prefab = {.parent = ancestor};
    memcpy(prefab.name, name, strlen(name) + 1);
    state->prefabs[state->prefab_count++] = prefab;
    zpe_status status = zpe_graph(state, false);
    if (status == ZCONTRACT_OK) {
        prefab.handle = zpe_new_handle(editor, id, ZPE_TEMPLATE_TAG);
        if (!prefab.handle)
            status = ZCONTRACT_OVERFLOW;
    }
    if (status != ZCONTRACT_OK) {
        --state->prefab_count;
        return status;
    }
    state->prefabs[id].handle = prefab.handle;
    *out = prefab.handle;
    return ZCONTRACT_OK;
}

zpe_status zpe_set_parent(zpe_editor *editor, zpe_handle prefab, zpe_handle parent)
{
    zpe_state *state = zpe_draft(editor);
    if (!state)
        return ZCONTRACT_INVALID_ARG;
    uint32_t id = zpe_prefab_index(state, prefab);
    uint32_t next = zpe_prefab_index(state, parent);
    if (id == ZPE_NONE || (parent && next == ZPE_NONE))
        return ZCONTRACT_STALE_HANDLE;
    uint32_t prior = state->prefabs[id].parent;
    state->prefabs[id].parent = next;
    zpe_status status = zpe_graph(state, false);
    if (status != ZCONTRACT_OK)
        state->prefabs[id].parent = prior;
    return status;
}

zpe_status zpe_add_child(zpe_editor *editor, zpe_handle prefab, zpe_handle child,
                         const double offset[3])
{
    zpe_state *state = zpe_draft(editor);
    if (!state || !zpe_offset_valid(offset))
        return ZCONTRACT_INVALID_ARG;
    uint32_t id = zpe_prefab_index(state, prefab);
    uint32_t target = zpe_prefab_index(state, child);
    if (id == ZPE_NONE || target == ZPE_NONE)
        return ZCONTRACT_STALE_HANDLE;
    zpe_prefab *p = &state->prefabs[id];
    if (p->child_count == ZPE_MAX_CHILDREN)
        return ZCONTRACT_CAPACITY;
    p->children[p->child_count++] = (zpe_link){target, {offset[0], offset[1], offset[2]}};
    zpe_status status = zpe_graph(state, false);
    if (status != ZCONTRACT_OK)
        --p->child_count;
    return status;
}

zpe_status zpe_prefab_at(const zpe_editor *editor, uint32_t index, zpe_handle *out)
{
    const zpe_state *state = zpe_current(editor);
    if (!state || !out)
        return ZCONTRACT_INVALID_ARG;
    if (index >= state->prefab_count)
        return ZCONTRACT_NOT_FOUND;
    *out = state->prefabs[index].handle;
    return ZCONTRACT_OK;
}

static bool known_field(const zpe_state *state, uint32_t prefab, uint32_t key)
{
    if (zpe_position_key(key))
        return true;
    for (uint32_t i = prefab; i != ZPE_NONE; i = state->prefabs[i].parent) {
        double ignored;
        if (zpe_field_get(&state->prefabs[i].local, key, &ignored))
            return true;
    }
    return false;
}

static zpe_status edit_field(zpe_editor *editor, zpe_handle prefab, uint32_t key,
                             double value, bool define)
{
    zpe_state *state = zpe_draft(editor);
    if (!state || !key || !isfinite(value))
        return ZCONTRACT_INVALID_ARG;
    uint32_t id = zpe_prefab_index(state, prefab);
    if (id == ZPE_NONE)
        return ZCONTRACT_STALE_HANDLE;
    if (known_field(state, id, key) == define)
        return define ? ZCONTRACT_DENIED : ZCONTRACT_NOT_FOUND;
    return zpe_field_set(&state->prefabs[id].local, key, value);
}

zpe_status zpe_define(zpe_editor *editor, zpe_handle prefab, uint32_t key, double value)
{
    return edit_field(editor, prefab, key, value, true);
}

zpe_status zpe_set(zpe_editor *editor, zpe_handle prefab, uint32_t key, double value)
{
    return edit_field(editor, prefab, key, value, false);
}

zpe_status zpe_override(zpe_editor *editor, zpe_handle node, uint32_t key, double value)
{
    zpe_state *state = zpe_draft(editor);
    if (!state || !key || !isfinite(value))
        return ZCONTRACT_INVALID_ARG;
    uint32_t id = zpe_node_index(state, node);
    if (id == ZPE_NONE)
        return ZCONTRACT_STALE_HANDLE;
    zpe_node *n = &state->nodes[id];
    if (!known_field(state, n->prefab, key))
        return ZCONTRACT_NOT_FOUND;
    return zpe_field_set(&n->overrides, key, value);
}

static zpe_status finish_override(zpe_editor *editor, zpe_handle node,
                                   uint32_t key, bool apply)
{
    zpe_state *state = zpe_draft(editor);
    if (!state || !key)
        return ZCONTRACT_INVALID_ARG;
    uint32_t id = zpe_node_index(state, node);
    if (id == ZPE_NONE)
        return ZCONTRACT_STALE_HANDLE;
    zpe_node *n = &state->nodes[id];
    double value;
    if (!zpe_field_get(&n->overrides, key, &value))
        return ZCONTRACT_NOT_FOUND;
    if (apply) {
        zpe_prefab *prefab = &state->prefabs[n->prefab];
        zpe_status status = zpe_set(editor, prefab->handle, key, value);
        if (status != ZCONTRACT_OK)
            return status;
    }
    zpe_field_clear(&n->overrides, key);
    return ZCONTRACT_OK;
}

zpe_status zpe_apply_override(zpe_editor *editor, zpe_handle node, uint32_t key)
{
    return finish_override(editor, node, key, true);
}

zpe_status zpe_revert_override(zpe_editor *editor, zpe_handle node, uint32_t key)
{
    return finish_override(editor, node, key, false);
}
