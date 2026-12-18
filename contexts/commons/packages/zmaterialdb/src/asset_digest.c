/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * FNV-1a-64 determinism checksum over live registry state. It is not a
 * cryptographic hash and authenticates nothing. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

#include <string.h>

static uint64_t mix_byte(uint64_t hash, unsigned char byte)
{
    return (hash ^ byte) * UINT64_C(1099511628211);
}

static uint64_t mix_bytes(uint64_t hash, const void *data, size_t size)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < size; ++i)
        hash = mix_byte(hash, bytes[i]);
    return hash;
}

static uint64_t mix_u64(uint64_t hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        hash = mix_byte(hash, (unsigned char)(value >> (i * 8)));
    return hash;
}

static uint64_t mix_floats(uint64_t hash, const float *values, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uint32_t bits;
        static_assert(sizeof bits == sizeof values[i]);
        memcpy(&bits, &values[i], sizeof bits);
        hash = mix_u64(hash, bits);
    }
    return hash;
}

static uint64_t mix_asset(uint64_t hash, const zmdb_asset *asset)
{
    const zmdb_pbr *pbr = &asset->pbr;
    const zmdb_surface_phys *phys = &asset->physics;
    const float scalars[] = {
        pbr->base_color[0], pbr->base_color[1], pbr->base_color[2],
        pbr->base_color[3], pbr->metallic, pbr->roughness, pbr->clearcoat,
        pbr->ior, phys->static_friction, phys->dynamic_friction,
        phys->restitution, phys->density_kg_m3, asset->acoustic.absorption,
    };
    /* Only the text up to the terminator: trailing bytes are not state. */
    for (size_t i = 0; i < sizeof asset->name && asset->name[i]; ++i)
        hash = mix_byte(hash, (unsigned char)asset->name[i]);
    hash = mix_byte(hash, 0);
    hash = mix_floats(hash, scalars, sizeof scalars / sizeof scalars[0]);
    hash = mix_u64(hash, (uint64_t)asset->acoustic.sound_class);
    for (int i = 0; i < ZMDB_TEX_SLOTS; ++i) {
        hash = mix_u64(hash, asset->textures[i].index);
        hash = mix_u64(hash, asset->textures[i].generation);
    }
    return hash;
}

static uint64_t mix_texture(uint64_t hash, const zmdb_texture_slot *slot)
{
    hash = mix_u64(hash, slot->desc.width);
    hash = mix_u64(hash, slot->desc.height);
    hash = mix_u64(hash, slot->desc.mip_count);
    hash = mix_u64(hash, (uint64_t)slot->desc.format);
    hash = mix_u64(hash, slot->desc.srgb ? 1 : 0);
    hash = mix_bytes(hash, slot->desc.content_hash,
                     sizeof slot->desc.content_hash);
    return mix_u64(hash, slot->vram_bytes);
}

uint64_t zmdb_digest(const zmdb_db *db)
{
    if (!zmdb_internal_db_ok(db))
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < db->texture_cap; ++i) {
        const zmdb_texture_slot *slot = &db->textures[i];
        if (!slot->live)
            continue;
        hash = mix_byte(hash, 'T');
        hash = mix_u64(hash, i);
        hash = mix_u64(hash, slot->generation);
        hash = mix_u64(hash, slot->revision);
        hash = mix_texture(hash, slot);
    }
    for (uint32_t i = 0; i < db->material_cap; ++i) {
        const zmdb_material_slot *slot = &db->materials[i];
        if (!slot->live)
            continue;
        hash = mix_byte(hash, 'M');
        hash = mix_u64(hash, i);
        hash = mix_u64(hash, slot->generation);
        hash = mix_u64(hash, slot->revision);
        hash = mix_asset(hash, &slot->asset);
    }
    return hash;
}
