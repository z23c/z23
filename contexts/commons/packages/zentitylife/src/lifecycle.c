/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zentitylife_internal.h"

enum zcontract_err zel_migrate_cell(zel_world *world, zcontract_handle handle,
                                    zcell_coord destination)
{
    if (!zel_ready(world))
        return ZCONTRACT_INVALID_ARG;
    uint32_t index;
    enum zcontract_err error = zel_resolve(world, handle, &index);
    if (error != ZCONTRACT_OK)
        return error;
    zel_entity *entity = &world->entities[index];
    if (entity->state == ZEL_DESTROYING || entity->state == ZEL_MIGRATING)
        return ZCONTRACT_DENIED;
    if (zel_coord_equal(entity->cell, destination))
        return ZCONTRACT_OK;
    if (entity->cell_index >= world->cell_count)
        return ZCONTRACT_CORRUPT;
    uint32_t source_index = entity->cell_index;
    zel_cell *source = &world->cells[source_index];
    zel_state_t resumed = entity->state;
    if (!source->resident_count || (resumed == ZEL_ACTIVE && !source->active_count))
        return ZCONTRACT_CORRUPT;
    uint32_t destination_index;
    error = zel_cell_acquire(world, destination, &destination_index);
    if (error != ZCONTRACT_OK)
        return error;
    zel_cell *target = &world->cells[destination_index];
    zcell_coord previous = entity->cell;
    entity->state = ZEL_MIGRATING;
    --source->resident_count;
    ++target->resident_count;
    if (resumed == ZEL_ACTIVE) {
        --source->active_count;
        ++target->active_count;
    }
    ++source->migrations_out;
    ++target->migrations_in;
    ++world->migration_count;
    entity->cell = destination;
    entity->cell_index = destination_index;
    entity->state = resumed;
    zel_emit(world, ZEL_EVENT_MIGRATE, entity, previous, resumed);
    zel_cell_release(world, source_index);
    return ZCONTRACT_OK;
}

static uint32_t destroy_needed(const zel_world *world, uint32_t root)
{
    uint32_t count = 0;
    uint32_t index = root;
    while (index != ZEL_NONE) {
        bool branch = world->entities[index].state != ZEL_DESTROYING;
        if (branch)
            ++count;
        index = zel_next_subtree(world, root, index, branch);
    }
    return count;
}

static void destroy_apply(zel_world *world, uint32_t root)
{
    uint32_t index = root;
    while (index != ZEL_NONE) {
        zel_entity *entity = &world->entities[index];
        bool branch = entity->state != ZEL_DESTROYING;
        if (branch) {
            if (entity->state == ZEL_ACTIVE) {
                --world->active_count;
                --world->cells[entity->cell_index].active_count;
            }
            entity->state = ZEL_DESTROYING;
            uint32_t at = (world->destroy_head + world->destroy_count) %
                          world->destroy_capacity;
            world->destroy_queue[at] = index;
            ++world->destroy_count;
            zel_emit(world, ZEL_EVENT_DESTROY, entity, entity->cell,
                     ZEL_DESTROYING);
        }
        index = zel_next_subtree(world, root, index, branch);
    }
}

enum zcontract_err zel_mark_destroy(zel_world *world, zcontract_handle handle)
{
    if (!zel_ready(world))
        return ZCONTRACT_INVALID_ARG;
    uint32_t root;
    enum zcontract_err error = zel_resolve(world, handle, &root);
    if (error != ZCONTRACT_OK)
        return error;
    if (world->entities[root].state == ZEL_DESTROYING ||
        world->entities[root].state == ZEL_MIGRATING)
        return ZCONTRACT_DENIED;
    uint32_t needed = destroy_needed(world, root);
    if (needed > world->destroy_capacity - world->destroy_count)
        return ZCONTRACT_CAPACITY;
    destroy_apply(world, root);
    return ZCONTRACT_OK;
}

static enum zcontract_err reclaim(zel_world *world, uint32_t index)
{
    if (index >= world->entity_capacity)
        return ZCONTRACT_CORRUPT;
    zel_entity *entity = &world->entities[index];
    if (entity->state != ZEL_DESTROYING ||
        entity->cell_index >= world->cell_count ||
        !world->cells[entity->cell_index].resident_count)
        return ZCONTRACT_CORRUPT;
    zel_entity old = *entity;
    zel_unlink(world, index);
    --world->cells[old.cell_index].resident_count;
    --world->entity_count;
    entity->state = ZEL_DEAD;
    zel_emit(world, ZEL_EVENT_DEAD, &old, old.cell, ZEL_DEAD);
    enum zcontract_err error = zcontract_handle_advance(&entity->handle);
    if (error != ZCONTRACT_OK && error != ZCONTRACT_OVERFLOW)
        return ZCONTRACT_CORRUPT;
    entity->parent = ZEL_ROOT;
    entity->scene_node = ZSCENE_NODE_NULL;
    entity->cell = (zcell_coord){0};
    entity->first_child = entity->last_child = ZEL_NONE;
    entity->next_sibling = entity->prev_sibling = ZEL_NONE;
    entity->cell_index = ZEL_NONE;
    zel_cell_release(world, old.cell_index);
    if (error == ZCONTRACT_OVERFLOW) {
        ++world->retired_count;
        entity->next_free = ZEL_NONE;
    } else {
        entity->next_free = world->free_head;
        world->free_head = index;
        ++world->free_count;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zel_flush_destroyed(zel_world *world, uint32_t *out_count)
{
    if (!zel_ready(world) || !out_count)
        return ZCONTRACT_INVALID_ARG;
    uint32_t reclaimed = 0;
    while (world->destroy_count) {
        uint32_t at = (world->destroy_head + world->destroy_count - 1u) %
                      world->destroy_capacity;
        uint32_t index = world->destroy_queue[at];
        --world->destroy_count;
        enum zcontract_err error = reclaim(world, index);
        if (error != ZCONTRACT_OK) {
            ++world->destroy_count;
            *out_count = reclaimed;
            return error;
        }
        ++reclaimed;
    }
    world->destroy_head = 0;
    *out_count = reclaimed;
    return ZCONTRACT_OK;
}
