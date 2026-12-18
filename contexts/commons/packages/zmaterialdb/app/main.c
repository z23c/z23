/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterialdb/zmaterialdb.h"

#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t hash_bytes(uint64_t hash, const void *data, size_t size)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t hash_u64(uint64_t hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        hash = (hash ^ ((value >> (i * 8)) & UINT64_C(0xff)))
            * UINT64_C(1099511628211);
    return hash;
}

static uint64_t hash_double(uint64_t hash, double value)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof value);
    memcpy(&bits, &value, sizeof bits);
    return hash_u64(hash, bits);
}

static uint64_t hash_material(uint64_t hash, const zmdb_material *material)
{
    hash = hash_u64(hash, (uint64_t)material->id);
    hash = hash_u64(hash, (uint64_t)material->phase);
    hash = hash_bytes(hash, material->name, sizeof material->name);
    hash = hash_double(hash, material->density_kg_m3);
    hash = hash_double(hash, material->youngs_modulus_pa);
    hash = hash_double(hash, material->poisson_ratio);
    hash = hash_double(hash, material->yield_strength_pa);
    hash = hash_double(hash, material->thermal_cond_w_mk);
    hash = hash_double(hash, material->specific_heat_j_kgk);
    hash = hash_double(hash, material->elec_cond_s_m);
    hash = hash_double(hash, material->static_friction_steel);
    hash = hash_double(hash, material->kinetic_friction_steel);
    hash = hash_double(hash, material->temp_min_k);
    hash = hash_double(hash, material->temp_max_k);
    hash = hash_double(hash, material->rel_uncertainty);
    return hash_bytes(hash, material->provenance, sizeof material->provenance);
}

static int surface_demo(void)
{
    static zmdb_material_slot materials[4];
    static zmdb_texture_slot textures[2];
    zmdb_db db;
    zmdb_handle handle;
    zmdb_asset lane, ball;
    uint64_t revision = 0;
    if (zmdb_db_init(&db, materials, 4, textures, 2) != ZMDB_OK
        || zmdb_surface_preset(ZMDB_SURFACE_MAPLE_LANE_OILED, &lane) != ZMDB_OK
        || zmdb_surface_preset(ZMDB_SURFACE_PHENOLIC_RESIN_BALL, &ball) != ZMDB_OK
        || zmdb_material_create(&db, &lane, &handle) != ZMDB_OK)
        return 1;
    zmdb_contact contact = zmdb_combine_contact(&lane.physics, &ball.physics);
    lane.physics.dynamic_friction = 0.04f;
    if (!contact.valid || zmdb_material_swap(&db, handle, &lane) != ZMDB_OK
        || zmdb_material_get(&db, handle, &lane, &revision) != ZMDB_OK)
        return 1;
    printf("contact mu_s=%.3f mu_d=%.3f e=%.2f revision=%" PRIu64
           " digest=%016" PRIx64 "\n", (double)contact.static_friction,
           (double)contact.dynamic_friction, (double)contact.restitution,
           revision, zmdb_digest(&db));
    return 0;
}

int main(void)
{
    const zmdb_query aerospace = {
        .min_yield_pa = 250.0e6, .max_density_kg_m3 = 5000.0,
        .temp_min_k = 250.0, .temp_max_k = 450.0
    };
    const zmdb_material *matches[4];
    uint64_t digest = UINT64_C(14695981039346656037);
    size_t count;
    for (int id = 0; id < ZMDB_BUILTIN_COUNT; ++id) {
        const zmdb_material *material = zmdb_lookup_by_id(NULL, id);
        if (!material)
            return 1;
        digest = hash_material(digest, material);
    }
    count = zmdb_query_filter(NULL, &aerospace, matches, 4);
    printf("materials=%d digest=%016" PRIx64 "\n", ZMDB_BUILTIN_COUNT, digest);
    for (size_t i = 0; i < count; ++i)
        printf("aerospace[%zu]=%s\n", i, matches[i]->name);
    return count == 2 ? surface_demo() : 1;
}
