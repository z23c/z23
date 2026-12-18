/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zattachment_internal.h"

#include <float.h>
#include <math.h>

static enum zatt_err scene_local(const zatt_registry *reg, zatt_host_id item,
                                 zatt_pose *out)
{
    const zatt_host *host = &reg->hosts[item];
    if (!host->attachment) {
        *out = host->root_pose;
        return ZATT_OK;
    }
    uint32_t index = zcontract_handle_unpack(host->attachment).index;
    const zatt_binding_slot *slot = &reg->bindings[index];
    return zatt_pose_compose(reg->sockets[slot->socket].local, slot->local, out);
}

static bool float_finite(double value)
{
    return isfinite(value) && fabs(value) <= FLT_MAX;
}

static bool scene_pose_floats(zatt_pose p)
{
    return zatt_pose_is_valid(p) && float_finite(p.position.x) &&
           float_finite(p.position.y) && float_finite(p.position.z) &&
           float_finite(p.rotation.w) && float_finite(p.rotation.x) &&
           float_finite(p.rotation.y) && float_finite(p.rotation.z) &&
           float_finite(p.scale);
}

static enum zatt_err preflight_host(const zatt_registry *reg, struct zscene *scene,
                                    const zscene_node_t *nodes, uint32_t item)
{
    if (!reg->hosts[item].used)
        return ZATT_CORRUPT;
    if (!zscene_node_exists(scene, nodes[item]))
        return ZATT_NOT_FOUND;
    for (uint32_t i = 0; i < item; ++i)
        if (nodes[item] == nodes[i])
            return ZATT_INVALID_ARG;
    zatt_pose local, world;
    enum zatt_err error = zatt_eval_world(reg, item, &world);
    if (error != ZATT_OK)
        return error;
    error = scene_local(reg, item, &local);
    if (error != ZATT_OK)
        return error;
    return scene_pose_floats(local) && scene_pose_floats(world)
           ? ZATT_OK : ZATT_NON_FINITE;
}

static enum zatt_err preflight(const zatt_registry *reg, struct zscene *scene,
                               const zscene_node_t *nodes, size_t node_count)
{
    if (!zatt_registry_ok(reg) || !scene || !nodes ||
        node_count < reg->host_count || scene->tx_active)
        return ZATT_INVALID_ARG;
    if (scene->undo_pos > scene->max_undo ||
        reg->host_count > (scene->max_undo - scene->undo_pos) / 3u)
        return ZATT_CAPACITY;
    for (uint32_t i = 0; i < reg->host_count; ++i) {
        enum zatt_err error = preflight_host(reg, scene, nodes, i);
        if (error != ZATT_OK)
            return error;
    }
    return ZATT_OK;
}

static enum zatt_err scene_set(const zatt_registry *reg, struct zscene *scene,
                               const zscene_node_t *nodes, zatt_host_id item)
{
    zatt_pose p;
    enum zatt_err error = scene_local(reg, item, &p);
    if (error != ZATT_OK)
        return error;
    float pos[3] = {(float)p.position.x, (float)p.position.y, (float)p.position.z};
    float rot[4] = {(float)p.rotation.x, (float)p.rotation.y,
                    (float)p.rotation.z, (float)p.rotation.w};
    float scale[3] = {(float)p.scale, (float)p.scale, (float)p.scale};
    zscene_node_t parent = ZSCENE_NODE_NULL;
    if (reg->hosts[item].attachment) {
        uint32_t index = zcontract_handle_unpack(reg->hosts[item].attachment).index;
        parent = nodes[reg->sockets[reg->bindings[index].socket].host];
    }
    if (!zscene_node_reparent(scene, nodes[item], parent) ||
        !zscene_node_set_local_trs(scene, nodes[item], pos, rot, scale))
        return ZATT_CORRUPT;
    return ZATT_OK;
}

static enum zatt_err undo_scene(struct zscene *scene, enum zatt_err error)
{
    if (!zscene_tx_rollback(scene))
        return ZATT_INVALID_STATE;
    return zscene_update_world_transforms(scene) ? error : ZATT_CORRUPT;
}

enum zatt_err zatt_sync_scene(const zatt_registry *reg, struct zscene *scene,
                              const zscene_node_t *nodes, size_t node_count)
{
    enum zatt_err error = preflight(reg, scene, nodes, node_count);
    if (error != ZATT_OK)
        return error;
    if (!zscene_tx_begin(scene))
        return ZATT_CAPACITY;
    for (uint32_t i = 0; i < reg->host_count; ++i)
        if (!zscene_node_reparent(scene, nodes[i], ZSCENE_NODE_NULL))
            return undo_scene(scene, ZATT_CORRUPT);
    for (uint32_t i = 0; i < reg->host_count; ++i) {
        error = scene_set(reg, scene, nodes, i);
        if (error != ZATT_OK)
            return undo_scene(scene, error);
    }
    if (!zscene_update_world_transforms(scene))
        return undo_scene(scene, ZATT_NON_FINITE);
    if (!zscene_tx_commit(scene))
        return undo_scene(scene, ZATT_CORRUPT);
    return ZATT_OK;
}
