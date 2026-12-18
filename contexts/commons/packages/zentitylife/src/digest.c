/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zentitylife_internal.h"

static void digest_bytes(struct zcontract_digest *digest, uint64_t value,
                         uint32_t bytes)
{
    unsigned char encoded[8];
    for (uint32_t i = 0; i < bytes; ++i)
        encoded[i] = (unsigned char)(value >> (i * 8u));
    (void)zcontract_digest_update(digest, encoded, bytes);
}

static void digest_entity(struct zcontract_digest *digest, const zel_entity *entity)
{
    digest_bytes(digest, entity->handle, 8);
    digest_bytes(digest, entity->parent, 8);
    digest_bytes(digest, entity->scene_node, 8);
    digest_bytes(digest, (uint64_t)entity->cell.x, 8);
    digest_bytes(digest, (uint64_t)entity->cell.y, 8);
    digest_bytes(digest, (uint64_t)entity->cell.z, 8);
    digest_bytes(digest, entity->first_child, 4);
    digest_bytes(digest, entity->last_child, 4);
    digest_bytes(digest, entity->next_sibling, 4);
    digest_bytes(digest, entity->prev_sibling, 4);
    digest_bytes(digest, entity->next_free, 4);
    digest_bytes(digest, entity->cell_index, 4);
    digest_bytes(digest, (uint32_t)entity->state, 1);
}

static void digest_cell(struct zcontract_digest *digest, const zel_cell *cell)
{
    digest_bytes(digest, (uint64_t)cell->coord.x, 8);
    digest_bytes(digest, (uint64_t)cell->coord.y, 8);
    digest_bytes(digest, (uint64_t)cell->coord.z, 8);
    digest_bytes(digest, cell->migrations_in, 8);
    digest_bytes(digest, cell->migrations_out, 8);
    digest_bytes(digest, cell->active_count, 4);
    digest_bytes(digest, cell->resident_count, 4);
    digest_bytes(digest, cell->used, 1);
}

uint64_t zel_digest(const zel_world *world)
{
    if (!zel_ready(world))
        return 0;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    digest_bytes(&digest, world->entity_count, 4);
    digest_bytes(&digest, world->active_count, 4);
    digest_bytes(&digest, world->free_head, 4);
    digest_bytes(&digest, world->root_first, 4);
    digest_bytes(&digest, world->root_last, 4);
    digest_bytes(&digest, world->destroy_count, 4);
    digest_bytes(&digest, world->migration_count, 8);
    digest_bytes(&digest, world->retired_count, 4);
    for (uint32_t i = 0; i < world->entity_capacity; ++i)
        digest_entity(&digest, &world->entities[i]);
    for (uint32_t i = 0; i < world->cell_count; ++i)
        digest_cell(&digest, &world->cells[i]);
    for (uint32_t i = 0; i < world->destroy_count; ++i) {
        uint32_t at = (world->destroy_head + i) % world->destroy_capacity;
        digest_bytes(&digest, world->destroy_queue[at], 4);
    }
    return zcontract_digest_finish(&digest);
}

uint64_t zel_state_digest(const zel_world *world)
{
    return zel_digest(world);
}
