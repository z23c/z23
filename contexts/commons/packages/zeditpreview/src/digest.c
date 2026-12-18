/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

uint64_t zep_fold(uint64_t hash, uint64_t value, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash = (hash ^ (value & 255u)) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

uint64_t zep_fold_double(uint64_t hash, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return zep_fold(hash, bits, 8);
}

static uint64_t fold_bytes(uint64_t hash, const void *bytes, size_t size)
{
    const unsigned char *data = bytes;
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ data[i]) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t fold_entity(uint64_t hash, const zwe_entity *entity,
                            uint32_t slot)
{
    if (!entity->live)
        return hash;
    hash = zep_fold(hash, 1, 1);
    hash = zep_fold(hash, slot, 4);
    hash = zep_fold(hash, entity->generation, 4);
    hash = zep_fold(hash, entity->parent, 8);
    for (unsigned i = 0; i < 3; ++i)
        hash = zep_fold_double(hash, entity->transform.position[i]);
    for (unsigned i = 0; i < 4; ++i)
        hash = zep_fold_double(hash, entity->transform.quaternion[i]);
    for (unsigned i = 0; i < 3; ++i)
        hash = zep_fold_double(hash, entity->transform.scale[i]);
    for (unsigned i = 0; i < ZWE_ASSET_HASH_BYTES; ++i)
        hash = zep_fold(hash, entity->asset.hash[i], 1);
    return zep_fold(hash, entity->tags, 8);
}

uint64_t zep_table_digest(const zwe_entity *table, uint32_t cap)
{
    if (!table || !cap)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < cap; ++i)
        hash = fold_entity(hash, &table[i], i);
    return hash;
}

static uint64_t slots_digest(const zep_slot *slots, uint32_t cap, bool preview)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < cap; ++i) {
        const zwe_entity *entity = preview ? &slots[i].current : &slots[i].base;
        hash = fold_entity(hash, entity, i);
    }
    return hash;
}

uint64_t zep_epoch(const zwe_world *world)
{
    if (!zep_world_valid(world))
        return 0;
    uint64_t hash = zwe_world_digest(world);
    hash = fold_bytes(hash, world->entities,
                      (size_t)world->entity_cap * sizeof *world->entities);
    hash = fold_bytes(hash, world->journal,
                      (size_t)world->journal_cap * sizeof *world->journal);
    hash = fold_bytes(hash, world->journal_changes,
                      (size_t)world->journal_change_cap * sizeof *world->journal_changes);
    hash = zep_fold(hash, world->journal_head, 4);
    hash = zep_fold(hash, world->journal_len, 4);
    hash = zep_fold(hash, world->journal_pos, 4);
    hash = zep_fold(hash, world->change_head, 4);
    return zep_fold(hash, world->change_count, 4);
}

enum zcontract_err zep_digest(const zep_session *session, zep_view view,
                              uint64_t *out)
{
    if (!session || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_view_valid(view))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zep_output_ok(session, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    uint64_t digest = slots_digest(session->slots, session->slot_cap,
                                   view == ZEP_VIEW_PREVIEW);
    *out = digest;
    return ZCONTRACT_OK;
}
