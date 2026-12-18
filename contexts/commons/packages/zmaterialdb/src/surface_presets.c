/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Nominal game-surface presets and the symmetric contact combiner. */
#include "zmaterialdb/zmaterialdb.h"
#include "zmdb_internal.h"

#include <math.h>
#include <string.h>

typedef struct {
    char name[32];
    zmdb_pbr pbr;
    zmdb_surface_phys physics;
    zmdb_acoustic acoustic;
} surface_row;

/* Columns: {base rgba}, metallic, roughness, clearcoat, ior;
 * static friction, dynamic friction, restitution, density; sound, absorption.
 * Values are nominal tuning references, not engineering allowables. */
static const surface_row rows[ZMDB_SURFACE_COUNT] = {
    [ZMDB_SURFACE_MAPLE_LANE_OILED] = {"MAPLE_LANE_OILED",
        {{0.62f, 0.43f, 0.22f, 1.0f}, 0.0f, 0.12f, 0.9f, 1.50f},
        {0.08f, 0.05f, 0.55f, 705.0f}, {ZMDB_SOUND_WOOD, 0.07f}},
    [ZMDB_SURFACE_MAPLE_LANE_DRY] = {"MAPLE_LANE_DRY",
        {{0.62f, 0.43f, 0.22f, 1.0f}, 0.0f, 0.30f, 0.6f, 1.50f},
        {0.28f, 0.20f, 0.55f, 705.0f}, {ZMDB_SOUND_WOOD, 0.09f}},
    [ZMDB_SURFACE_WORSTED_BAIZE_CLOTH] = {"WORSTED_BAIZE_CLOTH",
        {{0.02f, 0.25f, 0.10f, 1.0f}, 0.0f, 0.95f, 0.0f, 1.46f},
        {0.30f, 0.20f, 0.50f, 300.0f}, {ZMDB_SOUND_CLOTH, 0.60f}},
    [ZMDB_SURFACE_PHENOLIC_RESIN_BALL] = {"PHENOLIC_RESIN_BALL",
        {{0.80f, 0.78f, 0.70f, 1.0f}, 0.0f, 0.08f, 0.8f, 1.60f},
        {0.08f, 0.05f, 0.93f, 1750.0f}, {ZMDB_SOUND_PLASTIC, 0.03f}},
    [ZMDB_SURFACE_BRUSHED_BRASS_COIN] = {"BRUSHED_BRASS_COIN",
        {{0.89f, 0.79f, 0.43f, 1.0f}, 1.0f, 0.35f, 0.0f, 1.50f},
        {0.35f, 0.28f, 0.40f, 8500.0f}, {ZMDB_SOUND_METAL, 0.03f}},
    [ZMDB_SURFACE_RUBBER_TIRE] = {"RUBBER_TIRE",
        {{0.02f, 0.02f, 0.02f, 1.0f}, 0.0f, 0.90f, 0.0f, 1.52f},
        {1.00f, 0.80f, 0.75f, 1150.0f}, {ZMDB_SOUND_RUBBER, 0.10f}},
    [ZMDB_SURFACE_WET_ASPHALT] = {"WET_ASPHALT",
        {{0.03f, 0.03f, 0.035f, 1.0f}, 0.0f, 0.15f, 0.7f, 1.33f},
        {0.45f, 0.35f, 0.15f, 2360.0f}, {ZMDB_SOUND_STONE, 0.02f}},
    [ZMDB_SURFACE_GLASS] = {"GLASS",
        {{0.95f, 0.96f, 0.96f, 0.15f}, 0.0f, 0.02f, 0.0f, 1.52f},
        {0.90f, 0.40f, 0.65f, 2500.0f}, {ZMDB_SOUND_GLASS, 0.03f}},
    [ZMDB_SURFACE_STEEL] = {"STEEL",
        {{0.56f, 0.57f, 0.58f, 1.0f}, 1.0f, 0.30f, 0.0f, 2.50f},
        {0.60f, 0.42f, 0.60f, 7850.0f}, {ZMDB_SOUND_METAL, 0.02f}},
    [ZMDB_SURFACE_WOOD] = {"WOOD",
        {{0.43f, 0.27f, 0.13f, 1.0f}, 0.0f, 0.65f, 0.0f, 1.50f},
        {0.50f, 0.35f, 0.45f, 600.0f}, {ZMDB_SOUND_WOOD, 0.10f}},
    [ZMDB_SURFACE_SKIN] = {"SKIN",
        {{0.80f, 0.53f, 0.42f, 1.0f}, 0.0f, 0.50f, 0.1f, 1.40f},
        {0.80f, 0.60f, 0.10f, 1100.0f}, {ZMDB_SOUND_SOFT_TISSUE, 0.35f}},
    [ZMDB_SURFACE_FOLIAGE] = {"FOLIAGE",
        {{0.10f, 0.22f, 0.04f, 1.0f}, 0.0f, 0.70f, 0.1f, 1.42f},
        {0.60f, 0.45f, 0.10f, 500.0f}, {ZMDB_SOUND_FOLIAGE, 0.45f}},
};

zmdb_status zmdb_surface_preset(zmdb_surface_id id, zmdb_asset *out)
{
    if (!out)
        return ZMDB_ERR_ARGS;
    memset(out, 0, sizeof *out);
    if ((unsigned)id >= (unsigned)ZMDB_SURFACE_COUNT)
        return ZMDB_ERR_RANGE;
    memcpy(out->name, rows[id].name, sizeof out->name);
    out->pbr = rows[id].pbr;
    out->physics = rows[id].physics;
    out->acoustic = rows[id].acoustic;
    return ZMDB_OK;
}

/* Every operation is symmetric in (a, b), so swapping the arguments gives
 * bit-identical results. The geometric mean keeps dynamic <= static. */
zmdb_contact zmdb_combine_contact(const zmdb_surface_phys *a,
                                  const zmdb_surface_phys *b)
{
    zmdb_contact contact = {0};
    if (!zmdb_surface_phys_valid(a) || !zmdb_surface_phys_valid(b))
        return contact;
    contact.static_friction =
        (float)sqrt((double)a->static_friction * (double)b->static_friction);
    contact.dynamic_friction =
        (float)sqrt((double)a->dynamic_friction * (double)b->dynamic_friction);
    contact.restitution = a->restitution > b->restitution ? a->restitution
                                                          : b->restitution;
    /* max() picks by argument order between -0 and +0; store +0. */
    contact.restitution =
        (contact.restitution == 0.0f) ? 0.0f : contact.restitution;
    contact.valid = true;
    return contact;
}
