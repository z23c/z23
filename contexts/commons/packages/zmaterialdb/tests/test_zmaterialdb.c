/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Stale handles, rejection atomicity, reverse lookup, commutativity and
 * determinism; then the engineering catalog checks. */
#include "zmaterialdb/zmaterialdb.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "engineering_checks.h"

static int failures;

static void check(bool ok, const char *what, int line)
{
    if (!ok) {
        fprintf(stderr, "FAIL line %d: %s\n", line, what);
        ++failures;
    }
}

#define CHECK(x) check((x), #x, __LINE__)

typedef struct {
    zmdb_db db;
    zmdb_material_slot materials[4];
    zmdb_texture_slot textures[3];
} fixture;

static zmdb_asset preset(zmdb_surface_id id)
{
    zmdb_asset asset;
    CHECK(zmdb_surface_preset(id, &asset) == ZMDB_OK);
    return asset;
}

static zmdb_texture_desc texture_desc(uint8_t tag)
{
    zmdb_texture_desc desc = {.width = 16, .height = 8, .mip_count = 5,
                              .format = ZMDB_FORMAT_RGBA8, .srgb = true};
    memset(desc.content_hash, tag, sizeof desc.content_hash);
    return desc;
}

static void setup(fixture *f)
{
    CHECK(zmdb_db_init(&f->db, f->materials, 4, f->textures, 3) == ZMDB_OK);
}

static void stale_handles(void)
{
    fixture f;
    zmdb_handle first, second, zero = {0};
    zmdb_asset asset = preset(ZMDB_SURFACE_STEEL), out;
    uint64_t revision = 9;
    setup(&f);
    CHECK(zmdb_material_get(&f.db, zero, &out, &revision) == ZMDB_ERR_STALE);
    CHECK(revision == 0);
    CHECK(zmdb_material_create(&f.db, &asset, &first) == ZMDB_OK);
    CHECK(zmdb_material_destroy(&f.db, first) == ZMDB_OK);
    CHECK(zmdb_material_create(&f.db, &asset, &second) == ZMDB_OK);
    CHECK(second.index == first.index);
    CHECK(second.generation != first.generation);
    CHECK(zmdb_material_get(&f.db, first, &out, NULL) == ZMDB_ERR_STALE);
    CHECK(out.name[0] == '\0');
    CHECK(zmdb_material_swap(&f.db, first, &asset) == ZMDB_ERR_STALE);
    CHECK(zmdb_material_destroy(&f.db, first) == ZMDB_ERR_STALE);
    CHECK(zmdb_material_get(&f.db, second, &out, &revision) == ZMDB_OK);
    CHECK(revision == 1);
    CHECK(strcmp(out.name, "STEEL") == 0);
    /* An exhausted generation retires the slot instead of wrapping. */
    CHECK(zmdb_material_destroy(&f.db, second) == ZMDB_OK);
    f.materials[0].generation = UINT32_MAX;
    CHECK(zmdb_material_create(&f.db, &asset, &second) == ZMDB_OK);
    CHECK(second.index == 1);
}

static void capacity_and_arguments(void)
{
    fixture f;
    zmdb_handle handle;
    zmdb_asset asset = preset(ZMDB_SURFACE_WOOD);
    setup(&f);
    for (int i = 0; i < 4; ++i)
        CHECK(zmdb_material_create(&f.db, &asset, &handle) == ZMDB_OK);
    CHECK(zmdb_material_create(&f.db, &asset, &handle) == ZMDB_ERR_FULL);
    CHECK(handle.generation == 0);
    CHECK(zmdb_material_create(&f.db, NULL, &handle) == ZMDB_ERR_ARGS);
    CHECK(zmdb_db_init(&f.db, f.materials, 0, f.textures, 3)
          == ZMDB_ERR_ARGS);
    CHECK(f.db.materials == NULL);
    CHECK(zmdb_digest(&f.db) == 0);
    CHECK(zmdb_surface_preset(ZMDB_SURFACE_COUNT, &asset) == ZMDB_ERR_RANGE);
}

static void reject_swap(fixture *f, zmdb_handle handle,
                        const zmdb_asset *bad, zmdb_status expected)
{
    zmdb_material_slot before;
    uint64_t digest = zmdb_digest(&f->db);
    memcpy(&before, &f->materials[handle.index], sizeof before);
    CHECK(zmdb_material_swap(&f->db, handle, bad) == expected);
    CHECK(memcmp(&before, &f->materials[handle.index], sizeof before) == 0);
    CHECK(zmdb_digest(&f->db) == digest);
}

static void invalid_parameters(void)
{
    fixture f;
    zmdb_handle handle, extra;
    const zmdb_asset good = preset(ZMDB_SURFACE_GLASS);
    zmdb_asset bad[10];
    setup(&f);
    CHECK(zmdb_material_create(&f.db, &good, &handle) == ZMDB_OK);
    for (int i = 0; i < 10; ++i)
        bad[i] = good;
    bad[0].pbr.roughness = NAN;
    bad[1].pbr.roughness = 1.0001f;
    bad[2].physics.density_kg_m3 = -1.0f;
    bad[3].pbr.ior = 0.999f;
    bad[4].pbr.base_color[2] = INFINITY;
    bad[5].physics.dynamic_friction = bad[5].physics.static_friction + 0.1f;
    bad[6].physics.restitution = -0.01f;
    bad[7].acoustic.absorption = NAN;
    bad[8].acoustic.sound_class = ZMDB_SOUND_COUNT;
    memset(bad[9].name, 'x', sizeof bad[9].name);
    for (int i = 0; i < 10; ++i) {
        reject_swap(&f, handle, &bad[i], ZMDB_ERR_RANGE);
        CHECK(zmdb_material_create(&f.db, &bad[i], &extra) == ZMDB_ERR_RANGE);
    }
    zmdb_asset dangling = good;
    dangling.textures[1] = (zmdb_handle){2, 7};
    reject_swap(&f, handle, &dangling, ZMDB_ERR_STALE);

    zmdb_asset next = preset(ZMDB_SURFACE_SKIN), out;
    uint64_t revision = 0;
    CHECK(zmdb_material_swap(&f.db, handle, &next) == ZMDB_OK);
    CHECK(zmdb_material_get(&f.db, handle, &out, &revision) == ZMDB_OK);
    CHECK(revision == 2);
    CHECK(strcmp(out.name, "SKIN") == 0);
    /* Swapping a slot with itself through an aliased pointer is safe. */
    CHECK(zmdb_material_swap(&f.db, handle, &f.materials[0].asset)
          == ZMDB_OK);
    CHECK(f.materials[0].revision == 3);
}

static void texture_rules(void)
{
    fixture f;
    zmdb_handle texture;
    zmdb_texture_info info;
    zmdb_texture_desc desc = texture_desc(1);
    setup(&f);
    CHECK(zmdb_texture_create(&f.db, &desc, &texture) == ZMDB_OK);
    CHECK(zmdb_texture_get(&f.db, texture, &info) == ZMDB_OK);
    /* 16x8, 8x4, 4x2, 2x1, 1x1 at four bytes per texel. */
    CHECK(info.vram_bytes == (128 + 32 + 8 + 2 + 1) * 4);
    desc.format = ZMDB_FORMAT_BC7;
    CHECK(zmdb_texture_swap(&f.db, texture, &desc, NULL) == ZMDB_OK);
    CHECK(zmdb_texture_get(&f.db, texture, &info) == ZMDB_OK);
    /* 4x2, 2x1, 1x1, 1x1, 1x1 blocks of sixteen bytes. */
    CHECK(info.vram_bytes == (8 + 2 + 1 + 1 + 1) * 16);
    desc.mip_count = 6;
    uint64_t digest = zmdb_digest(&f.db);
    CHECK(zmdb_texture_swap(&f.db, texture, &desc, NULL) == ZMDB_ERR_RANGE);
    desc = texture_desc(1);
    desc.width = 0;
    CHECK(zmdb_texture_swap(&f.db, texture, &desc, NULL) == ZMDB_ERR_RANGE);
    CHECK(zmdb_digest(&f.db) == digest);
}

static void reverse_lookup(void)
{
    fixture f;
    zmdb_handle shared, other, m[4], found[4];
    zmdb_texture_desc desc = texture_desc(1);
    uint32_t notified = 99;
    setup(&f);
    CHECK(zmdb_texture_create(&f.db, &desc, &shared) == ZMDB_OK);
    desc = texture_desc(2);
    CHECK(zmdb_texture_create(&f.db, &desc, &other) == ZMDB_OK);
    zmdb_asset asset = preset(ZMDB_SURFACE_WOOD);
    asset.textures[0] = shared;
    CHECK(zmdb_material_create(&f.db, &asset, &m[0]) == ZMDB_OK);
    asset.textures[0] = other;
    CHECK(zmdb_material_create(&f.db, &asset, &m[1]) == ZMDB_OK);
    asset.textures[3] = shared;
    CHECK(zmdb_material_create(&f.db, &asset, &m[2]) == ZMDB_OK);
    asset.textures[0] = shared;
    CHECK(zmdb_material_create(&f.db, &asset, &m[3]) == ZMDB_OK);

    CHECK(zmdb_texture_users(&f.db, shared, found, 4) == 3);
    CHECK(found[0].index == m[0].index && found[1].index == m[2].index);
    CHECK(found[2].index == m[3].index);
    CHECK(zmdb_texture_users(&f.db, shared, found, 1) == 3);
    CHECK(zmdb_texture_users(&f.db, other, NULL, 0) == 2);
    CHECK(zmdb_texture_destroy(&f.db, shared) == ZMDB_ERR_IN_USE);

    desc = texture_desc(3);
    CHECK(zmdb_texture_swap(&f.db, shared, &desc, &notified) == ZMDB_OK);
    CHECK(notified == 3);
    CHECK(f.materials[m[0].index].revision == 2);
    CHECK(f.materials[m[1].index].revision == 1);
    CHECK(f.materials[m[2].index].revision == 2);
    CHECK(f.materials[m[3].index].revision == 2);

    for (int i = 0; i < 4; ++i)
        CHECK(zmdb_material_destroy(&f.db, m[i]) == ZMDB_OK);
    CHECK(zmdb_texture_destroy(&f.db, shared) == ZMDB_OK);
    CHECK(zmdb_texture_users(&f.db, shared, found, 4) == 0);
    CHECK(zmdb_texture_swap(&f.db, shared, &desc, NULL) == ZMDB_ERR_STALE);
}

static void presets_and_contacts(void)
{
    for (int i = 0; i < ZMDB_SURFACE_COUNT; ++i) {
        fixture f;
        zmdb_handle handle;
        zmdb_asset a = preset((zmdb_surface_id)i);
        setup(&f);
        CHECK(zmdb_material_create(&f.db, &a, &handle) == ZMDB_OK);
        for (int j = 0; j < ZMDB_SURFACE_COUNT; ++j) {
            zmdb_asset b = preset((zmdb_surface_id)j);
            zmdb_contact ab = zmdb_combine_contact(&a.physics, &b.physics);
            zmdb_contact ba = zmdb_combine_contact(&b.physics, &a.physics);
            CHECK(ab.valid && ba.valid);
            CHECK(memcmp(&ab.static_friction, &ba.static_friction,
                         sizeof ab.static_friction) == 0);
            CHECK(memcmp(&ab.dynamic_friction, &ba.dynamic_friction,
                         sizeof ab.dynamic_friction) == 0);
            CHECK(memcmp(&ab.restitution, &ba.restitution,
                         sizeof ab.restitution) == 0);
            CHECK(ab.dynamic_friction <= ab.static_friction);
        }
    }
    zmdb_surface_phys good = preset(ZMDB_SURFACE_GLASS).physics;
    zmdb_surface_phys bad = good;
    bad.static_friction = NAN;
    zmdb_contact refused = zmdb_combine_contact(&good, &bad);
    CHECK(!refused.valid && refused.static_friction == 0.0f);
    CHECK(!zmdb_combine_contact(NULL, &good).valid);
}

static uint64_t scripted_digest(uint8_t tag)
{
    fixture f;
    zmdb_handle texture, handle;
    zmdb_texture_desc desc = texture_desc(tag);
    setup(&f);
    CHECK(zmdb_texture_create(&f.db, &desc, &texture) == ZMDB_OK);
    zmdb_asset asset = preset(ZMDB_SURFACE_RUBBER_TIRE);
    asset.textures[0] = texture;
    CHECK(zmdb_material_create(&f.db, &asset, &handle) == ZMDB_OK);
    return zmdb_digest(&f.db);
}

static void restitution_zero_sign(void)
{
    zmdb_surface_phys a = preset(ZMDB_SURFACE_GLASS).physics, b = a;
    a.restitution = 0.0f;
    b.restitution = -0.0f;
    zmdb_contact ab = zmdb_combine_contact(&a, &b);
    zmdb_contact ba = zmdb_combine_contact(&b, &a);
    CHECK(ab.valid && ba.valid);
    CHECK(memcmp(&ab.restitution, &ba.restitution,
                 sizeof ab.restitution) == 0);
    CHECK(!signbit(ab.restitution) && !signbit(ba.restitution));
}

static void tiny_friction(void)
{
    zmdb_surface_phys a = preset(ZMDB_SURFACE_GLASS).physics;
    a.static_friction = FLT_MIN;
    a.dynamic_friction = FLT_MIN;
    zmdb_contact contact = zmdb_combine_contact(&a, &a);
    CHECK(contact.valid);
    CHECK(contact.static_friction == FLT_MIN);
    CHECK(contact.dynamic_friction == FLT_MIN);
}

/* out_notified may alias live state; a refused swap must not write it. */
static void refused_swap_aliased_count(void)
{
    fixture f;
    zmdb_handle texture;
    zmdb_texture_slot before;
    zmdb_texture_desc desc = texture_desc(1);
    setup(&f);
    CHECK(zmdb_texture_create(&f.db, &desc, &texture) == ZMDB_OK);
    uint32_t *alias = &f.textures[texture.index].desc.width;
    uint64_t digest = zmdb_digest(&f.db);
    memcpy(&before, &f.textures[texture.index], sizeof before);
    desc.mip_count = 99;
    CHECK(zmdb_texture_swap(&f.db, texture, &desc, alias) == ZMDB_ERR_RANGE);
    CHECK(zmdb_texture_swap(&f.db, texture, NULL, alias) == ZMDB_ERR_ARGS);
    zmdb_handle stale = {texture.index, texture.generation + 1};
    CHECK(zmdb_texture_swap(&f.db, stale, &desc, alias) == ZMDB_ERR_STALE);
    CHECK(memcmp(&before, &f.textures[texture.index], sizeof before) == 0);
    CHECK(zmdb_digest(&f.db) == digest);
}

int main(void)
{
    stale_handles();
    capacity_and_arguments();
    invalid_parameters();
    texture_rules();
    reverse_lookup();
    presets_and_contacts();
    restitution_zero_sign();
    tiny_friction();
    refused_swap_aliased_count();
    uint64_t digest = scripted_digest(5);
    CHECK(digest == scripted_digest(5));
    CHECK(digest != scripted_digest(6));
    run_engineering_checks();
    if (failures) {
        fprintf(stderr, "zmaterialdb: %d failure(s)\n", failures);
        return 1;
    }
    printf("zmaterialdb tests passed digest=%016" PRIx64 "\n", digest);
    return 0;
}
