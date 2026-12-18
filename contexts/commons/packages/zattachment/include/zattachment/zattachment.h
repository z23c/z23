/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZATTACHMENT_H
#define ZATTACHMENT_H

#include <zcontract/zcontract.h>
#include <zscene/zscene.h>

#include <stdbool.h>
#include <stdint.h>

#define ZATT_NAME_CAP 64u
#define ZATT_MAX_DEPTH 8u
#define ZATT_NO_ID UINT32_MAX

typedef uint32_t zatt_host_id;
typedef uint32_t zatt_socket_id;
typedef zcontract_handle zatt_binding;

typedef struct { double x, y, z; } zatt_vec3;
typedef struct { double w, x, y, z; } zatt_quat;
typedef struct {
    zatt_vec3 position;
    zatt_quat rotation;
    double scale;
} zatt_pose;

enum zatt_err {
    ZATT_OK = 0,
    ZATT_INVALID_ARG,
    ZATT_NON_FINITE,
    ZATT_NOT_FOUND,
    ZATT_STALE_HANDLE,
    ZATT_CAPACITY,
    ZATT_CATEGORY,
    ZATT_MASS,
    ZATT_OCCUPIED,
    ZATT_CYCLE,
    ZATT_DEPTH,
    ZATT_INVALID_STATE,
    ZATT_CORRUPT,
    ZATT_OVERFLOW
};

enum zatt_socket_kind {
    ZATT_SOCKET_GENERIC = 0,
    ZATT_HAND_R,
    ZATT_HAND_L,
    ZATT_HOLSTER,
    ZATT_VEHICLE_SEAT,
    ZATT_CARGO_MOUNT,
    ZATT_FURNITURE_SURFACE
};

enum {
    ZATT_CATEGORY_PROP = 1u << 0,
    ZATT_CATEGORY_TOOL = 1u << 1,
    ZATT_CATEGORY_CHARACTER = 1u << 2,
    ZATT_CATEGORY_VEHICLE = 1u << 3,
    ZATT_CATEGORY_CARGO = 1u << 4,
    ZATT_CATEGORY_FURNITURE = 1u << 5,
    ZATT_CATEGORY_WEAPON = 1u << 6
};

typedef struct {
    char name[ZATT_NAME_CAP];
    zatt_pose root_pose;
    double mass;
    uint64_t category;
    zatt_binding attachment;
    bool used;
} zatt_host;

typedef struct {
    char name[ZATT_NAME_CAP];
    zatt_pose local;
    zatt_host_id host;
    uint64_t allowed_categories;
    double max_mass;
    uint32_t kind;
    uint32_t occupancy;
    bool exclusive;
    bool used;
} zatt_socket;

typedef struct {
    zatt_pose local;
    zatt_binding handle;
    zatt_host_id item;
    zatt_socket_id socket;
    bool live;
    bool retired;
} zatt_binding_slot;

typedef struct {
    zatt_host *hosts;
    zatt_socket *sockets;
    zatt_binding_slot *bindings;
    uint32_t host_capacity, socket_capacity, binding_capacity;
    uint32_t host_count, socket_count, binding_count;
    uint32_t magic;
} zatt_registry;

zatt_pose zatt_pose_identity(void);
bool zatt_pose_is_valid(zatt_pose pose);
enum zatt_err zatt_pose_compose(zatt_pose parent, zatt_pose child,
                                zatt_pose *out);

/* Arrays and all their elements remain caller-owned. Failure leaves reg intact. */
enum zatt_err zatt_registry_init(zatt_registry *reg,
                                 zatt_host *hosts, uint32_t host_capacity,
                                 zatt_socket *sockets, uint32_t socket_capacity,
                                 zatt_binding_slot *bindings, uint32_t binding_capacity);
enum zatt_err zatt_host_add(zatt_registry *reg, const char *name,
                            uint64_t category, double mass, zatt_pose world_pose,
                            zatt_host_id *out_host);
/* Every category bit set on an item must be allowed by the socket's mask:
 * (item_category & allowed_categories) == item_category. */
enum zatt_err zatt_socket_add(zatt_registry *reg, zatt_host_id host,
                              const char *name, uint32_t kind, zatt_pose local,
                              uint64_t allowed_categories, double max_mass,
                              bool exclusive, zatt_socket_id *out_socket);
zatt_host_id zatt_host_find(const zatt_registry *reg, const char *name);
zatt_socket_id zatt_socket_find(const zatt_registry *reg, zatt_host_id host,
                                const char *name);
enum zatt_err zatt_host_set_pose(zatt_registry *reg, zatt_host_id host,
                                 zatt_pose world_pose);

/* The local pose is relative to the socket. An item has at most one incoming
 * binding. Non-exclusive sockets may accept multiple items. */
enum zatt_err zatt_attach(zatt_registry *reg, zatt_socket_id target_socket,
                          zatt_host_id item, zatt_pose attach_local,
                          zatt_binding *out_binding);
enum zatt_err zatt_transfer(zatt_registry *reg, zatt_binding binding,
                            zatt_socket_id target_socket,
                            zatt_pose new_local_offset);
enum zatt_err zatt_detach(zatt_registry *reg, zatt_binding binding,
                          zatt_pose *out_world_pose);
enum zatt_err zatt_eval_world(const zatt_registry *reg, zatt_host_id item,
                              zatt_pose *out_world_pose);

/* Sum descendants only; the host's own mass is excluded. Socket limits include
 * the incoming host's own mass and all its descendants. */
enum zatt_err zatt_subtree_mass(const zatt_registry *reg, zatt_host_id host,
                                double *out_attached_mass);

/* nodes[host_id] supplies scene storage for each host. The scene hierarchy is
 * changed to mirror attachments. Three undo entries per host must be available. */
enum zatt_err zatt_sync_scene(const zatt_registry *reg, struct zscene *scene,
                              const zscene_node_t *nodes, size_t node_count);

#endif
