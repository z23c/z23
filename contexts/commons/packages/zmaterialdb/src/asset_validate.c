/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Range validation and footprint math for assets and textures. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

typedef struct {
    float value;
    float lo;
    float hi;
} field_range;

/* The negated conjunction rejects NaN as well as out-of-range values. */
static bool all_in_range(const field_range *fields, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!(fields[i].value >= fields[i].lo
              && fields[i].value <= fields[i].hi))
            return false;
    }
    return true;
}

static bool pbr_ok(const zmdb_pbr *pbr)
{
    const field_range fields[] = {
        {pbr->base_color[0], 0.0f, 1.0f}, {pbr->base_color[1], 0.0f, 1.0f},
        {pbr->base_color[2], 0.0f, 1.0f}, {pbr->base_color[3], 0.0f, 1.0f},
        {pbr->metallic, 0.0f, 1.0f},      {pbr->roughness, 0.0f, 1.0f},
        {pbr->clearcoat, 0.0f, 1.0f},     {pbr->ior, 1.0f, 4.0f},
    };
    return all_in_range(fields, sizeof fields / sizeof fields[0]);
}

static bool physics_ok(const zmdb_surface_phys *phys)
{
    const field_range fields[] = {
        {phys->static_friction, 0.0f, 4.0f},
        {phys->dynamic_friction, 0.0f, 4.0f},
        {phys->restitution, 0.0f, 1.0f},
        {phys->density_kg_m3, 1.0f, 30000.0f},
    };
    return all_in_range(fields, sizeof fields / sizeof fields[0])
        && phys->dynamic_friction <= phys->static_friction;
}

static bool acoustic_ok(const zmdb_acoustic *acoustic)
{
    return (unsigned)acoustic->sound_class < (unsigned)ZMDB_SOUND_COUNT
        && acoustic->absorption >= 0.0f && acoustic->absorption <= 1.0f;
}

bool zmdb_surface_phys_valid(const zmdb_surface_phys *phys)
{
    return phys && physics_ok(phys);
}

zmdb_status zmdb_internal_asset_check(const zmdb_db *db,
                                      const zmdb_asset *asset)
{
    if (!asset)
        return ZMDB_ERR_ARGS;
    if (!zmdb_internal_text_ok(asset->name, sizeof asset->name)
        || !pbr_ok(&asset->pbr) || !physics_ok(&asset->physics)
        || !acoustic_ok(&asset->acoustic))
        return ZMDB_ERR_RANGE;
    for (int i = 0; i < ZMDB_TEX_SLOTS; ++i) {
        zmdb_handle bound = asset->textures[i];
        /* {0, 0} is the unbound slot; live generations start at 1. */
        if (bound.index == 0 && bound.generation == 0)
            continue;
        if (!zmdb_internal_texture_slot(db, bound))
            return ZMDB_ERR_STALE;
    }
    return ZMDB_OK;
}

static uint32_t full_mip_count(uint32_t width, uint32_t height)
{
    uint32_t side = width > height ? width : height;
    uint32_t count = 1;
    while (side > 1) {
        side >>= 1;
        ++count;
    }
    return count;
}

zmdb_status zmdb_internal_texture_check(const zmdb_texture_desc *desc)
{
    if (!desc)
        return ZMDB_ERR_ARGS;
    if (desc->width == 0 || desc->width > ZMDB_TEX_DIM_MAX
        || desc->height == 0 || desc->height > ZMDB_TEX_DIM_MAX
        || (unsigned)desc->format >= (unsigned)ZMDB_FORMAT_COUNT
        || desc->mip_count == 0
        || desc->mip_count > full_mip_count(desc->width, desc->height))
        return ZMDB_ERR_RANGE;
    return ZMDB_OK;
}

/* Tightly packed size of the whole mip chain; block formats round each mip
 * up to whole 4x4 blocks. Caller has already validated the descriptor. */
uint64_t zmdb_internal_texture_bytes(const zmdb_texture_desc *desc)
{
    static const struct { uint32_t side; uint32_t bytes; } layout[] = {
        [ZMDB_FORMAT_R8] = {1, 1},     [ZMDB_FORMAT_RG8] = {1, 2},
        [ZMDB_FORMAT_RGBA8] = {1, 4},  [ZMDB_FORMAT_RGBA16F] = {1, 8},
        [ZMDB_FORMAT_BC1] = {4, 8},    [ZMDB_FORMAT_BC5] = {4, 16},
        [ZMDB_FORMAT_BC7] = {4, 16},
    };
    uint32_t side = layout[desc->format].side;
    uint32_t width = desc->width, height = desc->height;
    uint64_t total = 0;
    for (uint32_t mip = 0; mip < desc->mip_count; ++mip) {
        uint64_t across = (width + side - 1) / side;
        uint64_t down = (height + side - 1) / side;
        total += across * down * layout[desc->format].bytes;
        width = width > 1 ? width / 2 : 1;
        height = height > 1 ? height / 2 : 1;
    }
    return total;
}
