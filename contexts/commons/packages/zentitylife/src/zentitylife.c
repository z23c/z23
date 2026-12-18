/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zentitylife_internal.h"

bool zel_coord_equal(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

bool zel_ready(const zel_world *world)
{
    return world && world->magic == ZEL_MAGIC && world->entities &&
           world->cells && world->destroy_queue && world->events &&
           world->entity_capacity && world->cell_capacity &&
           world->destroy_capacity >= world->entity_capacity &&
           world->event_capacity;
}

enum zcontract_err zel_init(zel_world *world, zel_entity *entities,
                            uint32_t entity_capacity, zel_cell *cells,
                            uint32_t cell_capacity, uint32_t *destroy_queue,
                            uint32_t destroy_capacity, zel_event *events,
                            uint32_t event_capacity)
{
    if (!world || !entities || !cells || !destroy_queue || !events ||
        !entity_capacity || !cell_capacity || !event_capacity ||
        destroy_capacity < entity_capacity)
        return ZCONTRACT_INVALID_ARG;
    for (uint32_t i = 0; i < entity_capacity; ++i) {
        entities[i] = (zel_entity){
            .handle = zcontract_handle_pack(i, 1, ZEL_HANDLE_TYPE),
            .first_child = ZEL_NONE, .last_child = ZEL_NONE,
            .next_sibling = ZEL_NONE, .prev_sibling = ZEL_NONE,
            .next_free = i + 1u, .cell_index = ZEL_NONE,
            .state = ZEL_DEAD
        };
        destroy_queue[i] = 0;
    }
    entities[entity_capacity - 1u].next_free = ZEL_NONE;
    for (uint32_t i = 0; i < cell_capacity; ++i)
        cells[i] = (zel_cell){0};
    for (uint32_t i = 0; i < event_capacity; ++i)
        events[i] = (zel_event){0};
    *world = (zel_world){
        .entities = entities, .cells = cells, .destroy_queue = destroy_queue,
        .events = events, .entity_capacity = entity_capacity,
        .cell_capacity = cell_capacity, .destroy_capacity = destroy_capacity,
        .event_capacity = event_capacity, .free_count = entity_capacity,
        .free_head = 0, .root_first = ZEL_NONE, .root_last = ZEL_NONE,
        .event_sequence = 1, .magic = ZEL_MAGIC
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zel_resolve(const zel_world *world,
                               zcontract_handle handle, uint32_t *out)
{
    if (!zel_ready(world) || !out)
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZEL_HANDLE_TYPE ||
        zcontract_handle_pack(parts.index, parts.generation,
                              parts.type_tag) != handle ||
        parts.index >= world->entity_capacity)
        return ZCONTRACT_STALE_HANDLE;
    const zel_entity *entity = &world->entities[parts.index];
    if (entity->state == ZEL_DEAD || entity->handle != handle)
        return ZCONTRACT_STALE_HANDLE;
    *out = parts.index;
    return ZCONTRACT_OK;
}

uint32_t zel_cell_find(const zel_world *world, zcell_coord coord)
{
    for (uint32_t i = 0; i < world->cell_count; ++i) {
        if (world->cells[i].used &&
            zel_coord_equal(world->cells[i].coord, coord))
            return i;
    }
    return ZEL_NONE;
}

enum zcontract_err zel_cell_acquire(zel_world *world, zcell_coord coord,
                                    uint32_t *out)
{
    uint32_t index = zel_cell_find(world, coord);
    if (index != ZEL_NONE) {
        *out = index;
        return ZCONTRACT_OK;
    }
    if (world->cell_count == world->cell_capacity)
        return ZCONTRACT_CAPACITY;
    index = world->cell_count++;
    world->cells[index] = (zel_cell){.coord = coord, .used = true};
    *out = index;
    return ZCONTRACT_OK;
}

void zel_cell_release(zel_world *world, uint32_t index)
{
    if (world->cells[index].resident_count)
        return;
    uint32_t last = --world->cell_count;
    if (index != last) {
        world->cells[index] = world->cells[last];
        for (uint32_t i = 0; i < world->entity_capacity; ++i) {
            zel_entity *entity = &world->entities[i];
            if (entity->state != ZEL_DEAD && entity->cell_index == last)
                entity->cell_index = index;
        }
    }
    world->cells[last] = (zel_cell){0};
}

void zel_link(zel_world *world, uint32_t index, uint32_t parent)
{
    zel_entity *entity = &world->entities[index];
    uint32_t *first = parent == ZEL_NONE ? &world->root_first
                                        : &world->entities[parent].first_child;
    uint32_t *last = parent == ZEL_NONE ? &world->root_last
                                       : &world->entities[parent].last_child;
    entity->parent = parent == ZEL_NONE ? ZEL_ROOT
                                       : world->entities[parent].handle;
    entity->prev_sibling = *last;
    entity->next_sibling = ZEL_NONE;
    if (*last == ZEL_NONE)
        *first = index;
    else
        world->entities[*last].next_sibling = index;
    *last = index;
}

void zel_unlink(zel_world *world, uint32_t index)
{
    zel_entity *entity = &world->entities[index];
    uint32_t parent = entity->parent == ZEL_ROOT ? ZEL_NONE
        : zcontract_handle_unpack(entity->parent).index;
    if (parent != ZEL_NONE && parent >= world->entity_capacity)
        return;
    uint32_t *first = parent == ZEL_NONE ? &world->root_first
                                        : &world->entities[parent].first_child;
    uint32_t *last = parent == ZEL_NONE ? &world->root_last
                                       : &world->entities[parent].last_child;
    if (entity->prev_sibling == ZEL_NONE) {
        if (*first == index)
            *first = entity->next_sibling;
    } else {
        world->entities[entity->prev_sibling].next_sibling =
            entity->next_sibling;
    }
    if (entity->next_sibling == ZEL_NONE) {
        if (*last == index)
            *last = entity->prev_sibling;
    } else {
        world->entities[entity->next_sibling].prev_sibling =
            entity->prev_sibling;
    }
    entity->parent = ZEL_ROOT;
    entity->prev_sibling = entity->next_sibling = ZEL_NONE;
}

uint32_t zel_next_subtree(const zel_world *world, uint32_t root,
                          uint32_t current, bool include_children)
{
    const zel_entity *entity = &world->entities[current];
    if (include_children && entity->first_child != ZEL_NONE)
        return entity->first_child;
    while (current != root) {
        entity = &world->entities[current];
        if (entity->next_sibling != ZEL_NONE)
            return entity->next_sibling;
        if (entity->parent == ZEL_ROOT)
            return ZEL_NONE;
        current = zcontract_handle_unpack(entity->parent).index;
        if (current >= world->entity_capacity)
            return ZEL_NONE;
    }
    return ZEL_NONE;
}

void zel_emit(zel_world *world, zel_event_type type,
              const zel_entity *entity, zcell_coord from, zel_state_t state)
{
    if (world->event_count == world->event_capacity) {
        world->event_head = (world->event_head + 1u) % world->event_capacity;
        --world->event_count;
        ++world->event_dropped;
    }
    uint32_t at = (world->event_head + world->event_count) %
                  world->event_capacity;
    world->events[at] = (zel_event){
        .sequence = world->event_sequence++, .entity = entity->handle,
        .parent = entity->parent, .scene_node = entity->scene_node,
        .from_cell = from, .to_cell = entity->cell, .state = state, .type = type
    };
    ++world->event_count;
}

enum zcontract_err zel_get(const zel_world *world, zcontract_handle handle,
                           zel_entity_view *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    uint32_t index;
    enum zcontract_err error = zel_resolve(world, handle, &index);
    if (error != ZCONTRACT_OK)
        return error;
    const zel_entity *entity = &world->entities[index];
    *out = (zel_entity_view){entity->handle, entity->parent,
                             entity->scene_node, entity->cell, entity->state};
    return ZCONTRACT_OK;
}

enum zcontract_err zel_state(const zel_world *world, zcontract_handle handle,
                             zel_state_t *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    uint32_t index;
    enum zcontract_err error = zel_resolve(world, handle, &index);
    if (error == ZCONTRACT_OK)
        *out = world->entities[index].state;
    return error;
}

uint32_t zel_cell_count(const zel_world *world, zcell_coord coord)
{
    if (!zel_ready(world))
        return 0;
    uint32_t index = zel_cell_find(world, coord);
    return index == ZEL_NONE ? 0 : world->cells[index].active_count;
}

uint32_t zel_cell_resident_count(const zel_world *world, zcell_coord coord)
{
    if (!zel_ready(world))
        return 0;
    uint32_t index = zel_cell_find(world, coord);
    return index == ZEL_NONE ? 0 : world->cells[index].resident_count;
}

enum zcontract_err zel_list_in_cell(const zel_world *world, zcell_coord cell,
                                    zcontract_handle *out, uint32_t capacity,
                                    uint32_t *out_count)
{
    if (!zel_ready(world) || !out_count || (!out && capacity))
        return ZCONTRACT_INVALID_ARG;
    uint32_t needed = 0;
    for (uint32_t i = 0; i < world->entity_capacity; ++i) {
        if (world->entities[i].state != ZEL_DEAD &&
            zel_coord_equal(world->entities[i].cell, cell))
            ++needed;
    }
    *out_count = needed;
    if (needed > capacity)
        return ZCONTRACT_CAPACITY;
    uint32_t at = 0;
    for (uint32_t i = 0; i < world->entity_capacity; ++i) {
        if (world->entities[i].state != ZEL_DEAD &&
            zel_coord_equal(world->entities[i].cell, cell))
            out[at++] = world->entities[i].handle;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zel_drain_events(zel_world *world, zel_event *out,
                                    uint32_t capacity, uint32_t *out_count)
{
    if (!zel_ready(world) || !out_count || (!out && capacity))
        return ZCONTRACT_INVALID_ARG;
    uint32_t count = world->event_count < capacity ? world->event_count
                                                   : capacity;
    for (uint32_t i = 0; i < count; ++i)
        out[i] = world->events[(world->event_head + i) %
                               world->event_capacity];
    world->event_head = (world->event_head + count) % world->event_capacity;
    world->event_count -= count;
    if (!world->event_count)
        world->event_head = 0;
    *out_count = count;
    return ZCONTRACT_OK;
}
