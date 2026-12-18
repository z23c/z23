/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Generational material and texture registry over caller-owned slots. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

#include <stdint.h>
#include <string.h>

bool zmdb_internal_db_ok(const zmdb_db *db)
{
    return db && db->materials && db->textures && db->material_cap > 0
        && db->texture_cap > 0;
}

zmdb_status zmdb_db_init(zmdb_db *db, zmdb_material_slot *materials,
                         uint32_t material_cap, zmdb_texture_slot *textures,
                         uint32_t texture_cap)
{
    if (!db)
        return ZMDB_ERR_ARGS;
    *db = (zmdb_db){0};
    if (!materials || !textures || material_cap == 0 || texture_cap == 0)
        return ZMDB_ERR_ARGS;
    memset(materials, 0, (size_t)material_cap * sizeof *materials);
    memset(textures, 0, (size_t)texture_cap * sizeof *textures);
    *db = (zmdb_db){materials, textures, material_cap, texture_cap};
    return ZMDB_OK;
}

zmdb_material_slot *zmdb_internal_material_slot(const zmdb_db *db,
                                                zmdb_handle handle)
{
    if (!zmdb_internal_db_ok(db) || handle.index >= db->material_cap)
        return NULL;
    zmdb_material_slot *slot = &db->materials[handle.index];
    if (!slot->live || slot->generation != handle.generation)
        return NULL;
    return slot;
}

zmdb_texture_slot *zmdb_internal_texture_slot(const zmdb_db *db,
                                              zmdb_handle handle)
{
    if (!zmdb_internal_db_ok(db) || handle.index >= db->texture_cap)
        return NULL;
    zmdb_texture_slot *slot = &db->textures[handle.index];
    if (!slot->live || slot->generation != handle.generation)
        return NULL;
    return slot;
}

zmdb_status zmdb_texture_create(zmdb_db *db, const zmdb_texture_desc *desc,
                                zmdb_handle *out)
{
    if (out)
        *out = (zmdb_handle){0};
    if (!zmdb_internal_db_ok(db) || !out)
        return ZMDB_ERR_ARGS;
    zmdb_status status = zmdb_internal_texture_check(desc);
    if (status != ZMDB_OK)
        return status;
    for (uint32_t i = 0; i < db->texture_cap; ++i) {
        zmdb_texture_slot *slot = &db->textures[i];
        /* A slot whose generation is exhausted is retired, never wrapped. */
        if (slot->live || slot->generation == UINT32_MAX)
            continue;
        slot->desc = *desc;
        slot->vram_bytes = zmdb_internal_texture_bytes(desc);
        slot->revision = 1;
        slot->generation += 1;
        slot->live = true;
        *out = (zmdb_handle){i, slot->generation};
        return ZMDB_OK;
    }
    return ZMDB_ERR_FULL;
}

zmdb_status zmdb_texture_destroy(zmdb_db *db, zmdb_handle handle)
{
    zmdb_texture_slot *slot = zmdb_internal_texture_slot(db, handle);
    if (!slot)
        return ZMDB_ERR_STALE;
    if (zmdb_texture_users(db, handle, NULL, 0) > 0)
        return ZMDB_ERR_IN_USE;
    slot->live = false;
    return ZMDB_OK;
}

zmdb_status zmdb_texture_get(const zmdb_db *db, zmdb_handle handle,
                             zmdb_texture_info *out)
{
    if (!out)
        return ZMDB_ERR_ARGS;
    *out = (zmdb_texture_info){0};
    const zmdb_texture_slot *slot = zmdb_internal_texture_slot(db, handle);
    if (!slot)
        return ZMDB_ERR_STALE;
    out->desc = slot->desc;
    out->vram_bytes = slot->vram_bytes;
    out->revision = slot->revision;
    return ZMDB_OK;
}

zmdb_status zmdb_material_create(zmdb_db *db, const zmdb_asset *asset,
                                 zmdb_handle *out)
{
    if (out)
        *out = (zmdb_handle){0};
    if (!zmdb_internal_db_ok(db) || !out)
        return ZMDB_ERR_ARGS;
    zmdb_status status = zmdb_internal_asset_check(db, asset);
    if (status != ZMDB_OK)
        return status;
    for (uint32_t i = 0; i < db->material_cap; ++i) {
        zmdb_material_slot *slot = &db->materials[i];
        if (slot->live || slot->generation == UINT32_MAX)
            continue;
        slot->asset = *asset;
        slot->revision = 1;
        slot->generation += 1;
        slot->live = true;
        *out = (zmdb_handle){i, slot->generation};
        return ZMDB_OK;
    }
    return ZMDB_ERR_FULL;
}

zmdb_status zmdb_material_destroy(zmdb_db *db, zmdb_handle handle)
{
    zmdb_material_slot *slot = zmdb_internal_material_slot(db, handle);
    if (!slot)
        return ZMDB_ERR_STALE;
    slot->live = false;
    return ZMDB_OK;
}

zmdb_status zmdb_material_get(const zmdb_db *db, zmdb_handle handle,
                              zmdb_asset *out, uint64_t *out_revision)
{
    if (out_revision)
        *out_revision = 0;
    if (!out)
        return ZMDB_ERR_ARGS;
    memset(out, 0, sizeof *out);
    const zmdb_material_slot *slot = zmdb_internal_material_slot(db, handle);
    if (!slot)
        return ZMDB_ERR_STALE;
    *out = slot->asset;
    if (out_revision)
        *out_revision = slot->revision;
    return ZMDB_OK;
}
