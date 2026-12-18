/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * All-or-nothing hot swap and texture reverse lookup. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

static bool asset_uses(const zmdb_asset *asset, zmdb_handle texture)
{
    for (int i = 0; i < ZMDB_TEX_SLOTS; ++i) {
        if (asset->textures[i].index == texture.index
            && asset->textures[i].generation == texture.generation)
            return true;
    }
    return false;
}

zmdb_status zmdb_material_swap(zmdb_db *db, zmdb_handle handle,
                               const zmdb_asset *asset)
{
    zmdb_material_slot *slot = zmdb_internal_material_slot(db, handle);
    if (!slot)
        return ZMDB_ERR_STALE;
    if (!asset)
        return ZMDB_ERR_ARGS;
    /* Validate a private copy so the live slot is written only on success,
     * even when the caller's pointer aliases it. */
    const zmdb_asset staged = *asset;
    zmdb_status status = zmdb_internal_asset_check(db, &staged);
    if (status != ZMDB_OK)
        return status;
    slot->asset = staged;
    slot->revision += 1;
    return ZMDB_OK;
}

uint32_t zmdb_texture_users(const zmdb_db *db, zmdb_handle texture,
                            zmdb_handle *out, uint32_t cap)
{
    if (!zmdb_internal_texture_slot(db, texture))
        return 0;
    uint32_t found = 0;
    for (uint32_t i = 0; i < db->material_cap; ++i) {
        const zmdb_material_slot *slot = &db->materials[i];
        if (!slot->live || !asset_uses(&slot->asset, texture))
            continue;
        if (out && found < cap)
            out[found] = (zmdb_handle){i, slot->generation};
        ++found;
    }
    return found;
}

zmdb_status zmdb_texture_swap(zmdb_db *db, zmdb_handle texture,
                              const zmdb_texture_desc *desc,
                              uint32_t *out_notified)
{
    zmdb_texture_slot *slot = zmdb_internal_texture_slot(db, texture);
    if (!slot)
        return ZMDB_ERR_STALE;
    if (!desc)
        return ZMDB_ERR_ARGS;
    const zmdb_texture_desc staged = *desc;
    zmdb_status status = zmdb_internal_texture_check(&staged);
    if (status != ZMDB_OK)
        return status;
    slot->desc = staged;
    slot->vram_bytes = zmdb_internal_texture_bytes(&staged);
    slot->revision += 1;
    uint32_t notified = 0;
    for (uint32_t i = 0; i < db->material_cap; ++i) {
        zmdb_material_slot *material = &db->materials[i];
        if (material->live && asset_uses(&material->asset, texture)) {
            material->revision += 1;
            ++notified;
        }
    }
    if (out_notified)
        *out_notified = notified;
    return ZMDB_OK;
}
