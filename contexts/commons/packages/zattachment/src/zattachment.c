/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zattachment_internal.h"

#include <math.h>

static const zatt_host *host_get(const zatt_registry *reg, zatt_host_id id)
{
    return id < reg->host_count && reg->hosts[id].used ? &reg->hosts[id] : NULL;
}

static enum zatt_err binding_at(const zatt_registry *reg, zatt_binding handle,
                                uint32_t *out_index)
{
    if (!zcontract_handle_is_valid(handle))
        return ZATT_INVALID_ARG;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZATT_BINDING_TAG)
        return ZATT_INVALID_ARG;
    if (parts.index >= reg->binding_capacity)
        return ZATT_STALE_HANDLE;
    const zatt_binding_slot *slot = &reg->bindings[parts.index];
    if (!slot->live || slot->handle != handle)
        return ZATT_STALE_HANDLE;
    *out_index = parts.index;
    return ZATT_OK;
}

static enum zatt_err parent_of(const zatt_registry *reg, zatt_host_id item,
                               zatt_host_id *out_parent, zatt_socket_id *out_socket)
{
    const zatt_host *host = host_get(reg, item);
    if (!host || !host->attachment)
        return ZATT_INVALID_STATE;
    uint32_t index;
    enum zatt_err error = binding_at(reg, host->attachment, &index);
    if (error != ZATT_OK)
        return error;
    const zatt_binding_slot *slot = &reg->bindings[index];
    if (slot->item != item || slot->socket >= reg->socket_count ||
        !reg->sockets[slot->socket].used)
        return ZATT_CORRUPT;
    zatt_host_id parent = reg->sockets[slot->socket].host;
    if (!host_get(reg, parent))
        return ZATT_CORRUPT;
    *out_parent = parent;
    if (out_socket)
        *out_socket = slot->socket;
    return ZATT_OK;
}

static enum zatt_err distance_to(const zatt_registry *reg, zatt_host_id start,
                                 zatt_host_id root, uint32_t *out_distance)
{
    zatt_host_id current = start;
    uint32_t distance = 0;
    while (current != root) {
        const zatt_host *host = host_get(reg, current);
        if (!host)
            return ZATT_CORRUPT;
        if (!host->attachment)
            return ZATT_NOT_FOUND;
        if (distance == ZATT_MAX_DEPTH)
            return ZATT_DEPTH;
        enum zatt_err error = parent_of(reg, current, &current, NULL);
        if (error != ZATT_OK)
            return error;
        distance++;
    }
    *out_distance = distance;
    return ZATT_OK;
}

static enum zatt_err subtree_info(const zatt_registry *reg, zatt_host_id root,
                                  bool include_root, double *out_mass,
                                  uint32_t *out_height)
{
    if (!host_get(reg, root))
        return ZATT_NOT_FOUND;
    double mass = 0.0;
    uint32_t height = 0;
    for (uint32_t i = 0; i < reg->host_count; ++i) {
        if (!reg->hosts[i].used)
            continue;
        uint32_t distance;
        enum zatt_err error = distance_to(reg, i, root, &distance);
        if (error == ZATT_NOT_FOUND)
            continue;
        if (error != ZATT_OK)
            return error;
        if (distance > height)
            height = distance;
        if (i == root && !include_root)
            continue;
        if (!isfinite(reg->hosts[i].mass))
            return ZATT_NON_FINITE;
        if (reg->hosts[i].mass < 0.0)
            return ZATT_MASS;
        mass += reg->hosts[i].mass;
        if (!isfinite(mass))
            return ZATT_OVERFLOW;
    }
    *out_mass = mass;
    *out_height = height;
    return ZATT_OK;
}

static enum zatt_err check_socket(const zatt_registry *reg, zatt_host_id item,
                                  zatt_socket_id socket_id,
                                  const zatt_binding_slot *moving,
                                  const zatt_socket **out)
{
    const zatt_host *host = host_get(reg, item);
    if (!host)
        return ZATT_NOT_FOUND;
    if (socket_id >= reg->socket_count || !reg->sockets[socket_id].used)
        return ZATT_NOT_FOUND;
    const zatt_socket *socket = &reg->sockets[socket_id];
    if (!host->category ||
        (socket->allowed_categories & host->category) != host->category)
        return ZATT_CATEGORY;
    bool same = moving && moving->socket == socket_id;
    if (socket->exclusive && socket->occupancy && !same)
        return ZATT_OCCUPIED;
    if (!same && socket->occupancy == UINT32_MAX)
        return ZATT_OVERFLOW;
    *out = socket;
    return ZATT_OK;
}

static enum zatt_err check_depth(const zatt_registry *reg, zatt_host_id item,
                                 zatt_host_id current, uint32_t height)
{
    uint32_t parent_depth = 0;
    for (;;) {
        if (current == item)
            return ZATT_CYCLE;
        const zatt_host *parent = host_get(reg, current);
        if (!parent)
            return ZATT_CORRUPT;
        if (!parent->attachment)
            break;
        if (parent_depth == ZATT_MAX_DEPTH)
            return ZATT_DEPTH;
        enum zatt_err error = parent_of(reg, current, &current, NULL);
        if (error != ZATT_OK)
            return error;
        parent_depth++;
    }
    if (parent_depth == ZATT_MAX_DEPTH ||
        height > ZATT_MAX_DEPTH - parent_depth - 1u)
        return ZATT_DEPTH;
    return ZATT_OK;
}

static enum zatt_err check_target(const zatt_registry *reg, zatt_host_id item,
                                  zatt_socket_id socket_id,
                                  const zatt_binding_slot *moving)
{
    const zatt_socket *socket;
    enum zatt_err error = check_socket(reg, item, socket_id, moving, &socket);
    if (error != ZATT_OK)
        return error;
    double mass;
    uint32_t height;
    error = subtree_info(reg, item, true, &mass, &height);
    if (error != ZATT_OK)
        return error;
    if (mass > socket->max_mass)
        return ZATT_MASS;
    return check_depth(reg, item, socket->host, height);
}

enum zatt_err zatt_eval_world(const zatt_registry *reg, zatt_host_id item,
                              zatt_pose *out_world_pose)
{
    if (!zatt_registry_ok(reg) || !out_world_pose)
        return ZATT_INVALID_ARG;
    if (!host_get(reg, item))
        return ZATT_NOT_FOUND;
    zatt_pose edges[ZATT_MAX_DEPTH];
    zatt_host_id path[ZATT_MAX_DEPTH + 1u] = {item};
    zatt_host_id current = item;
    uint32_t depth = 0;
    while (host_get(reg, current)->attachment) {
        if (depth == ZATT_MAX_DEPTH)
            return ZATT_DEPTH;
        zatt_host_id parent;
        zatt_socket_id socket_id;
        enum zatt_err error = parent_of(reg, current, &parent, &socket_id);
        if (error != ZATT_OK)
            return error;
        for (uint32_t i = 0; i <= depth; ++i)
            if (path[i] == parent)
                return ZATT_CYCLE;
        uint32_t binding = zcontract_handle_unpack(host_get(reg, current)->attachment).index;
        error = zatt_pose_compose(reg->sockets[socket_id].local,
                                  reg->bindings[binding].local, &edges[depth]);
        if (error != ZATT_OK)
            return error;
        path[++depth] = parent;
        current = parent;
    }
    zatt_pose world;
    enum zatt_err error = zatt_pose_compose(zatt_pose_identity(),
        host_get(reg, current)->root_pose, &world);
    if (error != ZATT_OK)
        return error;
    for (uint32_t i = depth; i > 0; --i) {
        error = zatt_pose_compose(world, edges[i - 1u], &world);
        if (error != ZATT_OK)
            return error;
    }
    *out_world_pose = world;
    return ZATT_OK;
}

enum zatt_err zatt_subtree_mass(const zatt_registry *reg, zatt_host_id host,
                                double *out_attached_mass)
{
    if (!zatt_registry_ok(reg) || !out_attached_mass)
        return ZATT_INVALID_ARG;
    double mass;
    uint32_t height;
    enum zatt_err error = subtree_info(reg, host, false, &mass, &height);
    if (error == ZATT_OK)
        *out_attached_mass = mass;
    return error;
}

enum zatt_err zatt_attach(zatt_registry *reg, zatt_socket_id target_socket,
                          zatt_host_id item, zatt_pose attach_local,
                          zatt_binding *out_binding)
{
    if (!zatt_registry_ok(reg) || !out_binding)
        return ZATT_INVALID_ARG;
    const zatt_host *host = host_get(reg, item);
    if (!host)
        return ZATT_NOT_FOUND;
    if (host->attachment)
        return ZATT_INVALID_STATE;
    if (!zatt_pose_is_valid(attach_local))
        return ZATT_INVALID_ARG;
    enum zatt_err error = check_target(reg, item, target_socket, NULL);
    if (error != ZATT_OK)
        return error;
    uint32_t index = reg->binding_capacity;
    for (uint32_t i = 0; i < reg->binding_capacity; ++i)
        if (!reg->bindings[i].live && !reg->bindings[i].retired) {
            index = i;
            break;
        }
    if (index == reg->binding_capacity)
        return ZATT_CAPACITY;
    zatt_binding_slot *slot = &reg->bindings[index];
    zatt_binding handle = slot->handle;
    if (!handle)
        handle = zcontract_handle_pack(index, 1u, ZATT_BINDING_TAG);
    if (!handle)
        return ZATT_OVERFLOW;
    *slot = (zatt_binding_slot){.local = attach_local, .handle = handle,
        .item = item, .socket = target_socket, .live = true};
    reg->hosts[item].attachment = handle;
    reg->sockets[target_socket].occupancy++;
    reg->binding_count++;
    *out_binding = handle;
    return ZATT_OK;
}

enum zatt_err zatt_transfer(zatt_registry *reg, zatt_binding binding,
                            zatt_socket_id target_socket,
                            zatt_pose new_local_offset)
{
    if (!zatt_registry_ok(reg))
        return ZATT_INVALID_ARG;
    if (!zatt_pose_is_valid(new_local_offset))
        return ZATT_INVALID_ARG;
    uint32_t index;
    enum zatt_err error = binding_at(reg, binding, &index);
    if (error != ZATT_OK)
        return error;
    zatt_binding_slot *slot = &reg->bindings[index];
    zatt_host_id parent;
    zatt_socket_id old_socket;
    error = parent_of(reg, slot->item, &parent, &old_socket);
    if (error != ZATT_OK)
        return error;
    (void)parent;
    error = check_target(reg, slot->item, target_socket, slot);
    if (error != ZATT_OK)
        return error;
    if (!reg->sockets[old_socket].occupancy)
        return ZATT_CORRUPT;
    if (old_socket != target_socket) {
        reg->sockets[old_socket].occupancy--;
        reg->sockets[target_socket].occupancy++;
        slot->socket = target_socket;
    }
    slot->local = new_local_offset;
    return ZATT_OK;
}

enum zatt_err zatt_detach(zatt_registry *reg, zatt_binding binding,
                          zatt_pose *out_world_pose)
{
    if (!zatt_registry_ok(reg) || !out_world_pose)
        return ZATT_INVALID_ARG;
    uint32_t index;
    enum zatt_err error = binding_at(reg, binding, &index);
    if (error != ZATT_OK)
        return error;
    zatt_binding_slot *slot = &reg->bindings[index];
    zatt_pose world;
    error = zatt_eval_world(reg, slot->item, &world);
    if (error != ZATT_OK)
        return error;
    zatt_host_id parent;
    zatt_socket_id socket_id;
    error = parent_of(reg, slot->item, &parent, &socket_id);
    if (error != ZATT_OK || !reg->sockets[socket_id].occupancy)
        return error == ZATT_OK ? ZATT_CORRUPT : error;
    (void)parent;
    zatt_binding next = slot->handle;
    enum zcontract_err advance = zcontract_handle_advance(&next);
    if (advance != ZCONTRACT_OK && advance != ZCONTRACT_OVERFLOW)
        return ZATT_CORRUPT;
    reg->hosts[slot->item].attachment = 0;
    reg->hosts[slot->item].root_pose = world;
    reg->sockets[socket_id].occupancy--;
    reg->binding_count--;
    slot->handle = next;
    slot->live = false;
    slot->retired = advance == ZCONTRACT_OVERFLOW;
    *out_world_pose = world;
    return ZATT_OK;
}
