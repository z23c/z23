/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zattachment_internal.h"

#include <math.h>
#include <string.h>

static bool name_valid(const char *name)
{
    if (!name || !name[0])
        return false;
    for (size_t i = 0; i < ZATT_NAME_CAP; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!c)
            return true;
        if (c < 32u || c == 127u)
            return false;
    }
    return false;
}

static bool name_used_host(const zatt_registry *reg, const char *name)
{
    for (uint32_t i = 0; i < reg->host_count; ++i)
        if (reg->hosts[i].used && strcmp(reg->hosts[i].name, name) == 0)
            return true;
    return false;
}

static bool name_used_socket(const zatt_registry *reg, zatt_host_id host,
                             const char *name)
{
    for (uint32_t i = 0; i < reg->socket_count; ++i)
        if (reg->sockets[i].used && reg->sockets[i].host == host &&
            strcmp(reg->sockets[i].name, name) == 0)
            return true;
    return false;
}

enum zatt_err zatt_registry_init(zatt_registry *reg,
                                 zatt_host *hosts, uint32_t host_capacity,
                                 zatt_socket *sockets, uint32_t socket_capacity,
                                 zatt_binding_slot *bindings, uint32_t binding_capacity)
{
    if (!reg || (host_capacity && !hosts) || (socket_capacity && !sockets) ||
        (binding_capacity && !bindings))
        return ZATT_INVALID_ARG;
    if (host_capacity)
        memset(hosts, 0, (size_t)host_capacity * sizeof *hosts);
    if (socket_capacity)
        memset(sockets, 0, (size_t)socket_capacity * sizeof *sockets);
    if (binding_capacity)
        memset(bindings, 0, (size_t)binding_capacity * sizeof *bindings);
    *reg = (zatt_registry){.hosts = hosts, .sockets = sockets, .bindings = bindings,
        .host_capacity = host_capacity, .socket_capacity = socket_capacity,
        .binding_capacity = binding_capacity, .magic = ZATT_REGISTRY_MAGIC};
    return ZATT_OK;
}

enum zatt_err zatt_host_add(zatt_registry *reg, const char *name,
                            uint64_t category, double mass, zatt_pose world_pose,
                            zatt_host_id *out_host)
{
    if (!zatt_registry_ok(reg) || !out_host || !name_valid(name) || !category)
        return ZATT_INVALID_ARG;
    if (!zatt_pose_is_valid(world_pose))
        return ZATT_INVALID_ARG;
    if (!isfinite(mass))
        return ZATT_NON_FINITE;
    if (mass < 0.0)
        return ZATT_MASS;
    if (reg->host_count == reg->host_capacity)
        return ZATT_CAPACITY;
    if (name_used_host(reg, name))
        return ZATT_INVALID_STATE;
    uint32_t id = reg->host_count;
    reg->hosts[id] = (zatt_host){.root_pose = world_pose, .mass = mass,
                                 .category = category, .used = true};
    memcpy(reg->hosts[id].name, name, strlen(name) + 1u);
    reg->host_count++;
    *out_host = id;
    return ZATT_OK;
}

enum zatt_err zatt_socket_add(zatt_registry *reg, zatt_host_id host,
                              const char *name, uint32_t kind, zatt_pose local,
                              uint64_t allowed_categories, double max_mass,
                              bool exclusive, zatt_socket_id *out_socket)
{
    if (!zatt_registry_ok(reg) || !out_socket || !name_valid(name) ||
        host >= reg->host_count || !reg->hosts[host].used)
        return ZATT_INVALID_ARG;
    if (!zatt_pose_is_valid(local))
        return ZATT_INVALID_ARG;
    if (!isfinite(max_mass))
        return ZATT_NON_FINITE;
    if (max_mass < 0.0)
        return ZATT_MASS;
    if (reg->socket_count == reg->socket_capacity)
        return ZATT_CAPACITY;
    if (name_used_socket(reg, host, name))
        return ZATT_INVALID_STATE;
    uint32_t id = reg->socket_count;
    reg->sockets[id] = (zatt_socket){.local = local, .host = host, .kind = kind,
        .allowed_categories = allowed_categories, .max_mass = max_mass,
        .exclusive = exclusive, .used = true};
    memcpy(reg->sockets[id].name, name, strlen(name) + 1u);
    reg->socket_count++;
    *out_socket = id;
    return ZATT_OK;
}

zatt_host_id zatt_host_find(const zatt_registry *reg, const char *name)
{
    if (!zatt_registry_ok(reg) || !name_valid(name))
        return ZATT_NO_ID;
    for (uint32_t i = 0; i < reg->host_count; ++i)
        if (reg->hosts[i].used && strcmp(reg->hosts[i].name, name) == 0)
            return i;
    return ZATT_NO_ID;
}

zatt_socket_id zatt_socket_find(const zatt_registry *reg, zatt_host_id host,
                                const char *name)
{
    if (!zatt_registry_ok(reg) || !name_valid(name) || host >= reg->host_count)
        return ZATT_NO_ID;
    for (uint32_t i = 0; i < reg->socket_count; ++i)
        if (reg->sockets[i].used && reg->sockets[i].host == host &&
            strcmp(reg->sockets[i].name, name) == 0)
            return i;
    return ZATT_NO_ID;
}

enum zatt_err zatt_host_set_pose(zatt_registry *reg, zatt_host_id host,
                                 zatt_pose world_pose)
{
    if (!zatt_registry_ok(reg) || host >= reg->host_count ||
        !reg->hosts[host].used)
        return ZATT_INVALID_ARG;
    if (!zatt_pose_is_valid(world_pose))
        return ZATT_INVALID_ARG;
    if (reg->hosts[host].attachment)
        return ZATT_INVALID_STATE;
    reg->hosts[host].root_pose = world_pose;
    return ZATT_OK;
}
