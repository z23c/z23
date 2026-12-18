/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zentitylife_internal.h"

static enum zcontract_err mutable_entity(const zel_world *world,
                                         zcontract_handle handle,
                                         uint32_t *index)
{
    enum zcontract_err error = zel_resolve(world, handle, index);
    if (error != ZCONTRACT_OK)
        return error;
    zel_state_t state = world->entities[*index].state;
    return state == ZEL_DESTROYING || state == ZEL_MIGRATING
               ? ZCONTRACT_DENIED : ZCONTRACT_OK;
}

enum zcontract_err zel_spawn(zel_world *world, zcontract_handle parent,
                             zscene_node_t scene_node, zcell_coord cell,
                             zcontract_handle *out)
{
    if (!zel_ready(world) || !out)
        return ZCONTRACT_INVALID_ARG;
    *out = ZEL_ROOT;
    if (!world->free_count || world->free_head == ZEL_NONE)
        return ZCONTRACT_CAPACITY;
    uint32_t parent_index = ZEL_NONE;
    if (parent != ZEL_ROOT) {
        enum zcontract_err error = mutable_entity(world, parent, &parent_index);
        if (error != ZCONTRACT_OK)
            return error;
    }
    uint32_t cell_index;
    enum zcontract_err error = zel_cell_acquire(world, cell, &cell_index);
    if (error != ZCONTRACT_OK)
        return error;
    uint32_t index = world->free_head;
    zel_entity *entity = &world->entities[index];
    uint32_t next_free = entity->next_free;
    zcontract_handle handle = entity->handle;
    *entity = (zel_entity){
        .handle = handle, .scene_node = scene_node, .cell = cell,
        .first_child = ZEL_NONE, .last_child = ZEL_NONE,
        .next_sibling = ZEL_NONE, .prev_sibling = ZEL_NONE,
        .next_free = ZEL_NONE, .cell_index = cell_index,
        .state = ZEL_ALLOCATED
    };
    zel_link(world, index, parent_index);
    entity->state = ZEL_SPAWNING;
    world->free_head = next_free;
    --world->free_count;
    ++world->entity_count;
    ++world->cells[cell_index].resident_count;
    zel_emit(world, ZEL_EVENT_SPAWN, entity, (zcell_coord){0}, ZEL_SPAWNING);
    *out = handle;
    return ZCONTRACT_OK;
}

static bool activate_target(const zel_world *world, uint32_t index)
{
    if (world->entities[index].parent == ZEL_ROOT)
        return true;
    uint32_t parent = zcontract_handle_unpack(
        world->entities[index].parent).index;
    return parent < world->entity_capacity &&
           world->entities[parent].state == ZEL_ACTIVE;
}

enum zcontract_err zel_activate(zel_world *world, zcontract_handle handle)
{
    uint32_t root;
    enum zcontract_err error = mutable_entity(world, handle, &root);
    if (error != ZCONTRACT_OK)
        return error;
    if (!activate_target(world, root))
        return ZCONTRACT_DENIED;
    uint32_t index = root;
    while (index != ZEL_NONE) {
        zel_entity *entity = &world->entities[index];
        bool branch = entity->state != ZEL_DESTROYING;
        if (branch && (entity->state == ZEL_SPAWNING ||
                       entity->state == ZEL_DORMANT)) {
            entity->state = ZEL_ACTIVE;
            ++world->active_count;
            ++world->cells[entity->cell_index].active_count;
            zel_emit(world, ZEL_EVENT_ACTIVATE, entity, entity->cell,
                     ZEL_ACTIVE);
        }
        index = zel_next_subtree(world, root, index, branch);
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zel_deactivate(zel_world *world, zcontract_handle handle)
{
    uint32_t root;
    enum zcontract_err error = mutable_entity(world, handle, &root);
    if (error != ZCONTRACT_OK)
        return error;
    uint32_t index = root;
    while (index != ZEL_NONE) {
        zel_entity *entity = &world->entities[index];
        bool branch = entity->state != ZEL_DESTROYING;
        if (branch && entity->state == ZEL_ACTIVE) {
            entity->state = ZEL_DORMANT;
            --world->active_count;
            --world->cells[entity->cell_index].active_count;
            zel_emit(world, ZEL_EVENT_DEACTIVATE, entity, entity->cell,
                     ZEL_DORMANT);
        }
        index = zel_next_subtree(world, root, index, branch);
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err cycle_check(const zel_world *world, uint32_t entity,
                                      uint32_t parent)
{
    uint32_t current = parent;
    uint32_t steps = 0;
    while (current != ZEL_NONE) {
        if (current == entity)
            return ZCONTRACT_DENIED;
        if (current >= world->entity_capacity || steps == world->entity_capacity)
            return ZCONTRACT_CORRUPT;
        zcontract_handle link = world->entities[current].parent;
        current = link == ZEL_ROOT ? ZEL_NONE
                                  : zcontract_handle_unpack(link).index;
        ++steps;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zel_reparent(zel_world *world, zcontract_handle handle,
                                zcontract_handle new_parent)
{
    uint32_t index, parent = ZEL_NONE;
    enum zcontract_err error = mutable_entity(world, handle, &index);
    if (error != ZCONTRACT_OK)
        return error;
    if (new_parent != ZEL_ROOT) {
        error = mutable_entity(world, new_parent, &parent);
        if (error != ZCONTRACT_OK)
            return error;
    }
    if (world->entities[index].parent == new_parent)
        return ZCONTRACT_OK;
    error = cycle_check(world, index, parent);
    if (error != ZCONTRACT_OK)
        return error;
    zel_unlink(world, index);
    zel_link(world, index, parent);
    const zel_entity *entity = &world->entities[index];
    zel_emit(world, ZEL_EVENT_REPARENT, entity, entity->cell, entity->state);
    return ZCONTRACT_OK;
}
