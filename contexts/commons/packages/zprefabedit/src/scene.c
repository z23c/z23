/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>

static zpe_status add_node(const zpe_editor *editor, const zpe_state *state,
                            uint32_t id, zpe_scene_view *view)
{
    const zpe_node *node = &state->nodes[id];
    const zwe_entity *entity = zwe_world_get(editor->world, node->entity);
    if (!entity)
        return ZCONTRACT_STALE_HANDLE;
    uint32_t parent = zpe_node_index(state, node->parent);
    zscene_node_t scene_parent = parent == ZPE_NONE ? ZSCENE_NODE_NULL : view->bindings[parent].node;
    zscene_node_t scene_node = zscene_node_create(&view->scene,
                                state->prefabs[node->prefab].name, scene_parent);
    if (!scene_node)
        return ZCONTRACT_CAPACITY;
    const float rotation[4] = {0, 0, 0, 1}, scale[3] = {1, 1, 1};
    float position[3];
    for (uint32_t i = 0; i < 3; ++i) {
        double value = entity->transform.position[i];
        if (value < -FLT_MAX || value > FLT_MAX)
            return ZCONTRACT_OUT_OF_RANGE;
        position[i] = (float)value;
    }
    if (!zscene_node_set_local_trs(&view->scene, scene_node, position, rotation, scale))
        return ZCONTRACT_OUT_OF_RANGE;
    view->bindings[id] = (zpe_scene_binding){node->handle, scene_node};
    return ZCONTRACT_OK;
}

zpe_status zpe_scene_snapshot(const zpe_editor *editor, zpe_scene_view *out,
                              void *mem, size_t bytes)
{
    const zpe_state *state = zpe_current(editor);
    if (!state || !out || !mem)
        return ZCONTRACT_INVALID_ARG;
    uint32_t count = state->node_count;
    zpe_scene_view snapshot = {0};
    if (!zscene_init(&snapshot.scene, mem, bytes, count ? count : 1, 0, 0))
        return ZCONTRACT_CAPACITY;
    for (uint32_t i = 0; i < count; ++i) {
        zpe_status status = add_node(editor, state, state->node_order[i], &snapshot);
        if (status != ZCONTRACT_OK)
            return status;
    }
    if (!zscene_update_world_transforms(&snapshot.scene))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = snapshot;
    return ZCONTRACT_OK;
}

zpe_status zpe_scene_lookup(const zpe_scene_view *view, zpe_handle occurrence,
                            zscene_node_t *out)
{
    if (!view || !out)
        return ZCONTRACT_INVALID_ARG;
    uint32_t id = zcontract_handle_unpack(occurrence).index;
    if (!occurrence || id >= ZPE_MAX_NODES || view->bindings[id].occurrence != occurrence)
        return ZCONTRACT_STALE_HANDLE;
    *out = view->bindings[id].node;
    return ZCONTRACT_OK;
}
