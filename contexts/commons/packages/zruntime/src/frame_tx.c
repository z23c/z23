/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * All-or-nothing command batches.  Commands are applied to a shadow copy;
 * the live slots are written only after every command has been accepted.
 */
#include "zruntime/zruntime.h"
#include "zrt_internal.h"

#include <math.h>
#include <stddef.h>
#include <string.h>

zrt_status zrt_world_init(zrt_world *world, zrt_entity *storage,
                          uint32_t capacity)
{
    if (!world || !storage || capacity == 0)
        return ZRT_ERR_ARG;
    memset(storage, 0, (size_t)capacity * sizeof *storage);
    *world = (zrt_world){ .entities = storage, .capacity = capacity };
    return ZRT_OK;
}

static zrt_entity *zrt_slot(zrt_entity *slots, uint32_t capacity,
                            uint32_t entity_id)
{
    for (uint32_t i = 0; i < capacity; i++)
        if (slots[i].entity_id == entity_id)
            return &slots[i];
    return NULL;
}

const zrt_entity *zrt_world_find(const zrt_world *world, uint32_t entity_id)
{
    if (!world || entity_id == 0)
        return NULL;
    return zrt_slot(world->entities, world->capacity, entity_id);
}

static uint64_t zrt_mix_floats(uint64_t hash, const float *values, int count)
{
    for (int i = 0; i < count; i++) {
        uint32_t bits;
        memcpy(&bits, &values[i], sizeof bits);
        hash = zrt_mix(hash, bits);
    }
    return hash;
}

uint64_t zrt_world_digest(const zrt_world *world)
{
    uint64_t hash = zrt_mix_seed;
    if (!world)
        return hash;
    hash = zrt_mix(hash, world->revision);
    hash = zrt_mix(hash, world->live_count);
    for (uint32_t i = 0; i < world->capacity; i++) {
        const zrt_entity *e = &world->entities[i];
        hash = zrt_mix(hash, e->entity_id);
        hash = zrt_mix(hash, e->asset_id);
        hash = zrt_mix_floats(hash, e->xf.position, 3);
        hash = zrt_mix_floats(hash, e->xf.rotation, 4);
        hash = zrt_mix_floats(hash, e->xf.scale, 3);
    }
    return hash;
}

zrt_status zrt_tx_init(zrt_tx *tx, zrt_command *storage, uint32_t capacity)
{
    if (!tx || !storage || capacity == 0)
        return ZRT_ERR_ARG;
    *tx = (zrt_tx){ .items = storage, .capacity = capacity };
    return ZRT_OK;
}

zrt_status zrt_tx_push(zrt_tx *tx, const zrt_command *command)
{
    if (!tx || !command)
        return ZRT_ERR_ARG;
    if (tx->count >= tx->capacity) {
        tx->overflowed = true;
        return ZRT_ERR_FULL;
    }
    tx->items[tx->count++] = *command;
    return ZRT_OK;
}

void zrt_tx_discard(zrt_tx *tx)
{
    if (!tx)
        return;
    tx->count = 0;
    tx->overflowed = false;
}

static bool zrt_transform_valid(const zrt_transform *xf)
{
    double norm = 0.0;
    for (int i = 0; i < 4; i++) {
        if (!isfinite(xf->rotation[i]))
            return false;
        norm += (double)xf->rotation[i] * (double)xf->rotation[i];
    }
    for (int i = 0; i < 3; i++)
        if (!isfinite(xf->position[i]) || !isfinite(xf->scale[i]) ||
            xf->scale[i] == 0.0f)
            return false;
    return norm > 1e-12;
}

static zrt_status zrt_apply_spawn(zrt_world *shadow, const zrt_command *cmd)
{
    if (zrt_slot(shadow->entities, shadow->capacity, cmd->entity_id))
        return ZRT_ERR_EXISTS;
    if (cmd->asset_id == 0 || !zrt_transform_valid(&cmd->xf))
        return ZRT_ERR_VALUE;
    zrt_entity *slot = zrt_slot(shadow->entities, shadow->capacity, 0);
    if (!slot)
        return ZRT_ERR_FULL;
    *slot = (zrt_entity){ .entity_id = cmd->entity_id,
                          .asset_id = cmd->asset_id, .xf = cmd->xf };
    shadow->live_count++;
    return ZRT_OK;
}

static zrt_status zrt_apply_edit(zrt_world *shadow, const zrt_command *cmd)
{
    zrt_entity *slot = zrt_slot(shadow->entities, shadow->capacity,
                                cmd->entity_id);
    if (!slot)
        return ZRT_ERR_MISSING;
    switch (cmd->type) {
    case ZRT_CMD_DESPAWN:
        memset(slot, 0, sizeof *slot);
        shadow->live_count--;
        return ZRT_OK;
    case ZRT_CMD_SET_TRANSFORM:
        if (!zrt_transform_valid(&cmd->xf))
            return ZRT_ERR_VALUE;
        slot->xf = cmd->xf;
        return ZRT_OK;
    case ZRT_CMD_SWAP_ASSET:
        if (cmd->asset_id == 0)
            return ZRT_ERR_VALUE;
        slot->asset_id = cmd->asset_id;
        return ZRT_OK;
    default:
        return ZRT_ERR_VALUE;
    }
}

static zrt_status zrt_apply(zrt_world *shadow, const zrt_command *cmd)
{
    if (cmd->entity_id == 0)
        return ZRT_ERR_ARG;
    if (cmd->type == ZRT_CMD_SPAWN)
        return zrt_apply_spawn(shadow, cmd);
    return zrt_apply_edit(shadow, cmd);
}

static zrt_status zrt_tx_stage(const zrt_tx *tx, zrt_world *shadow,
                               uint32_t *failed_index)
{
    if (tx->overflowed) {
        *failed_index = tx->count;
        return ZRT_ERR_FULL;
    }
    for (uint32_t i = 0; i < tx->count; i++) {
        zrt_status status = zrt_apply(shadow, &tx->items[i]);
        if (status != ZRT_OK) {
            *failed_index = i;
            return status;
        }
    }
    return ZRT_OK;
}

zrt_status zrt_tx_commit(zrt_tx *tx, zrt_world *world, zrt_entity *scratch,
                         uint32_t *failed_index)
{
    if (!tx || !world || !scratch || !failed_index ||
        scratch == world->entities)
        return ZRT_ERR_ARG;
    *failed_index = 0;
    if (tx->count == 0 && !tx->overflowed)
        return ZRT_OK;
    size_t bytes = (size_t)world->capacity * sizeof *scratch;
    memcpy(scratch, world->entities, bytes);
    zrt_world shadow = *world;
    shadow.entities = scratch;
    zrt_status status = zrt_tx_stage(tx, &shadow, failed_index);
    if (status == ZRT_OK) {
        memcpy(world->entities, scratch, bytes);
        world->live_count = shadow.live_count;
        world->revision++;
    }
    zrt_tx_discard(tx);
    return status;
}
