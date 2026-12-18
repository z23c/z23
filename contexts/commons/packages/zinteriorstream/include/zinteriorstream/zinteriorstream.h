/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZINTERIORSTREAM_H
#define ZINTERIORSTREAM_H

#include <zcontract/zcontract.h>

#define ZIS_MAX_PORTALS 8

typedef enum zis_status {
    ZIS_OK,
    ZIS_ERR_INPUT,
    ZIS_ERR_ALIAS,
    ZIS_ERR_CAPACITY,
    ZIS_ERR_ID,
    ZIS_ERR_STATE,
    ZIS_ERR_PINNED
} zis_status;

typedef enum zis_state {
    ZIS_UNLOADED,
    ZIS_PREFETCHING,
    ZIS_RESIDENT_PROXY,
    ZIS_RESIDENT_FULL,
    ZIS_EVICTING
} zis_state;

typedef struct zis_portal {
    struct zcontract_vec3d center;
    double door_open_factor; /* 0 for closed, positive for open or transparent. */
    bool entry;              /* Proximity alone can trigger prefetch. */
    bool visible;            /* Host-tested line of sight from this frame's view. */
} zis_portal;

typedef struct zis_aabb {
    struct zcontract_vec3d min, max;
} zis_aabb;

typedef struct zis_building {
    uint64_t building_id, interior_byte_cost;
    zis_aabb exterior_aabb;
    size_t portal_count;
    zis_portal portals[ZIS_MAX_PORTALS];
    bool player_inside;
    uint32_t npc_occupants;

    /* Scheduler-owned fields. */
    zis_state state;
    uint64_t last_needed_frame, ticket;
    bool cancelling;
} zis_building;

typedef struct zis_config {
    double load_dist, unload_dist, lookahead_s;
    uint64_t max_bytes;
    size_t max_loads_per_frame;
} zis_config;

typedef struct zis_telemetry {
    uint64_t resident_bytes;
    size_t resident_full, prefetching;
    uint64_t evictions, cancellations, budget_deferrals;
} zis_telemetry;

typedef struct zis_world {
    zis_config config;
    zis_building *buildings;
    size_t building_count;
    uint64_t frame;
    zis_telemetry telemetry;
} zis_world;

typedef struct zis_view {
    struct zcontract_vec3d pos, vel;
} zis_view;

typedef struct zis_cmd {
    uint64_t building_id, ticket;
    bool cancel; /* True on an eviction command that discards a prefetch. */
} zis_cmd;

/* Caller-provided sort workspace, with one item per building. */
typedef struct zis_rank {
    size_t slot;
    double distance;
    unsigned tier;
    bool load, hold;
} zis_rank;

typedef struct zis_plan {
    zis_cmd *load_cmds, *evict_cmds;
    size_t load_capacity, evict_capacity;
    zis_rank *work;
    size_t work_capacity;
    size_t load_count, evict_count;
} zis_plan;

/* A nonempty registry has positive, strictly increasing IDs and byte costs.
 * On success all interiors start unloaded. Serialize operations on each world.
 * Update portal visibility and openness before planning. Keep geometry, sizes
 * and IDs fixed while registered. Use zis_set_occupancy to change pins. */
zis_status zis_world_init(zis_world *world, zis_config config,
                          zis_building *buildings, size_t count);
zis_status zis_set_occupancy(zis_world *world, uint64_t id,
                             bool player_inside, uint32_t npc_occupants);

/* All buffers must be disjoint. Load capacity must cover the smaller of the
 * registry and the load throttle. Evict and work capacities cover the registry.
 * A successful call reserves load bytes and stages evictions. Errors leave
 * world, registry, plan, workspace and commands untouched. */
zis_status zis_plan_frame(zis_world *world, const zis_view *view, zis_plan *plan);

/* Acknowledge proxy then full readiness with the same load ticket. Confirm all
 * bytes have been released before acknowledging cancellation or eviction.
 * An unpinned prefetch may also be cancelled directly after an I/O failure. */
zis_status zis_commit_load(zis_world *world, zis_cmd cmd, zis_state ready);
zis_status zis_cancel_load(zis_world *world, zis_cmd cmd);
zis_status zis_commit_evict(zis_world *world, zis_cmd cmd);

#endif
