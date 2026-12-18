/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZENTITYLIFE_H
#define ZENTITYLIFE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zcell/zcell.h>
#include <zcontract/zcontract.h>
#include <zscene/zscene.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZEL_HANDLE_TYPE UINT8_C(0x65)
#define ZEL_ROOT ((zcontract_handle)0)

typedef enum zel_state {
    ZEL_ALLOCATED = 0,
    ZEL_SPAWNING,
    ZEL_ACTIVE,
    ZEL_DORMANT,
    ZEL_MIGRATING,
    ZEL_DESTROYING,
    ZEL_DEAD
} zel_state_t;

typedef enum zel_event_type {
    ZEL_EVENT_SPAWN = 1,
    ZEL_EVENT_ACTIVATE,
    ZEL_EVENT_DEACTIVATE,
    ZEL_EVENT_MIGRATE,
    ZEL_EVENT_REPARENT,
    ZEL_EVENT_DESTROY,
    ZEL_EVENT_DEAD
} zel_event_type;

typedef struct zel_entity {
    zcontract_handle handle;
    zcontract_handle parent;
    zscene_node_t scene_node;
    zcell_coord cell;
    uint32_t first_child;
    uint32_t last_child;
    uint32_t next_sibling;
    uint32_t prev_sibling;
    uint32_t next_free;
    uint32_t cell_index;
    zel_state_t state;
} zel_entity;

typedef struct zel_cell {
    zcell_coord coord;
    uint64_t migrations_in;
    uint64_t migrations_out;
    uint32_t active_count;
    uint32_t resident_count;
    bool used;
} zel_cell;

typedef struct zel_event {
    uint64_t sequence;
    zcontract_handle entity;
    zcontract_handle parent;
    zscene_node_t scene_node;
    zcell_coord from_cell;
    zcell_coord to_cell;
    zel_state_t state;
    zel_event_type type;
} zel_event;

typedef struct zel_world {
    zel_entity *entities;
    zel_cell *cells;
    uint32_t *destroy_queue;
    zel_event *events;
    uint32_t entity_capacity;
    uint32_t cell_capacity;
    uint32_t destroy_capacity;
    uint32_t event_capacity;
    uint32_t entity_count;
    uint32_t active_count;
    uint32_t cell_count;
    uint32_t free_count;
    uint32_t retired_count;
    uint32_t free_head;
    uint32_t root_first;
    uint32_t root_last;
    uint32_t destroy_head;
    uint32_t destroy_count;
    uint32_t event_head;
    uint32_t event_count;
    uint64_t event_sequence;
    uint64_t event_dropped;
    uint64_t migration_count;
    uint32_t magic;
} zel_world;

typedef struct zel_entity_view {
    zcontract_handle handle;
    zcontract_handle parent;
    zscene_node_t scene_node;
    zcell_coord cell;
    zel_state_t state;
} zel_entity_view;

/* All arrays remain caller-owned and must not overlap the world or each other.
 * destroy_capacity must be at least entity_capacity. The other capacities are
 * nonzero. A world and its handles are valid until the next initialization. */
enum zcontract_err zel_init(zel_world *world, zel_entity *entities,
                            uint32_t entity_capacity, zel_cell *cells,
                            uint32_t cell_capacity, uint32_t *destroy_queue,
                            uint32_t destroy_capacity, zel_event *events,
                            uint32_t event_capacity);

/* Spawn emits SPAWN and leaves the entity in SPAWNING. A zero parent makes a
 * root. Scene nodes are retained as opaque scene-owned handles. */
enum zcontract_err zel_spawn(zel_world *world, zcontract_handle parent,
                             zscene_node_t scene_node, zcell_coord cell,
                             zcontract_handle *out);
/* Activation and deactivation are parent-first subtree operations. Activation
 * changes SPAWNING and DORMANT entries; deactivation changes ACTIVE entries.
 * Entries already marked DESTROYING are skipped. */
enum zcontract_err zel_activate(zel_world *world, zcontract_handle entity);
enum zcontract_err zel_deactivate(zel_world *world, zcontract_handle entity);
/* Reparenting preserves each entity's current lifecycle, cell and scene state;
 * it does not implicitly activate or deactivate the moved subtree.
 * Self-parenting and ancestry cycles are denied without changing the tree. */
enum zcontract_err zel_reparent(zel_world *world, zcontract_handle entity,
                                zcontract_handle new_parent);
/* One entity moves atomically. Its generation, parent and scene node do not
 * change. Active counts move only for an ACTIVE entity. */
enum zcontract_err zel_migrate_cell(zel_world *world, zcontract_handle entity,
                                    zcell_coord destination);
/* Marking emits DESTROY parent-first, immediately removes active entities from
 * active counts, and keeps the whole subtree readable until flushing. */
enum zcontract_err zel_mark_destroy(zel_world *world, zcontract_handle entity);
/* Reclaim in reverse mark order, emitting DEAD deterministically. Advancing a
 * generation retires an exhausted slot instead of ever reusing its handle. */
enum zcontract_err zel_flush_destroyed(zel_world *world, uint32_t *out_count);

enum zcontract_err zel_get(const zel_world *world, zcontract_handle entity,
                           zel_entity_view *out);
enum zcontract_err zel_state(const zel_world *world, zcontract_handle entity,
                             zel_state_t *out);
/* Active count is zero for an untracked cell. */
uint32_t zel_cell_count(const zel_world *world, zcell_coord cell);
uint32_t zel_cell_resident_count(const zel_world *world, zcell_coord cell);
/* List readable entities in ascending slot order. On CAPACITY, out_count is
 * the required capacity and no partial list is written. */
enum zcontract_err zel_list_in_cell(const zel_world *world, zcell_coord cell,
                                    zcontract_handle *out, uint32_t capacity,
                                    uint32_t *out_count);
/* Drain oldest first. A full ring overwrites its oldest event and increments
 * event_dropped. Draining does not change the authoritative state digest. */
enum zcontract_err zel_drain_events(zel_world *world, zel_event *out,
                                    uint32_t capacity, uint32_t *out_count);
/* FNV-1a-64 over canonical explicit-endian fields, excluding addresses and
 * native padding. This is a determinism fingerprint, not authentication. */
uint64_t zel_digest(const zel_world *world);
uint64_t zel_state_digest(const zel_world *world);

#ifdef __cplusplus
}
#endif

#endif
