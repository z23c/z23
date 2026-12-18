/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "../app/scenario.h"
#include "../src/snapshot.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

#define GOLDEN_DIGEST UINT64_C(0xecea2146731171cb)

static struct fixture source;
static struct fixture upgraded;
static alignas(64) uint8_t snapshot[DEMO_SNAPSHOT];
static alignas(64) unsigned char scratch[DEMO_STORAGE];

static void populate(void)
{
    for (uint32_t i = 0; i < DEMO_ENTITIES; ++i) {
        struct transform transform = {{(float)i, (float)i + 1, (float)i + 2}};
        assert(zcomponent_attach(&source.store, source.entities[i], TRANSFORM,
                                 &transform, sizeof transform) == ZCONTRACT_OK);
        if (!(i % 2)) {
            struct health health = {100 + i, 0};
            assert(zcomponent_attach(&source.store, source.entities[i], HEALTH,
                                     &health, sizeof health) == ZCONTRACT_OK);
        }
        if (!(i % 4)) {
            struct inventory_ref ref = {1000 + i};
            assert(zcomponent_attach(&source.store, source.entities[i], INVENTORY_REF,
                                     &ref, sizeof ref) == ZCONTRACT_OK);
        }
        if (!(i % 8)) {
            vehicle_tag tag = 700 + i;
            assert(zcomponent_attach(&source.store, source.entities[i], VEHICLE_TAG,
                                     &tag, sizeof tag) == ZCONTRACT_OK);
        }
    }
}

static void check_dense_packing(void)
{
    struct zcomponent_store *store = &source.store;
    assert(zcomponent_remove(store, source.entities[7], TRANSFORM) == ZCONTRACT_OK);
    assert(zcomponent_count(store, TRANSFORM) == 31);
    assert(zcomponent_dense_entity(store, TRANSFORM, 7) == source.entities[31]);
    assert(!zcomponent_has(store, source.entities[7], TRANSFORM));
    for (uint32_t i = 0; i < zcomponent_count(store, TRANSFORM); ++i) {
        zcomponent_entity entity = zcomponent_dense_entity(store, TRANSFORM, i);
        struct transform value;
        assert(zcomponent_get(store, entity, TRANSFORM, &value, sizeof value) ==
               ZCONTRACT_OK);
        assert(value.position[0] == (float)(uint32_t)entity);
        assert(zcomponent_dense_epoch(store, TRANSFORM, i) != 0);
    }

    assert(zcomponent_remove(store, source.entities[14], HEALTH) == ZCONTRACT_OK);
    assert(zcomponent_count(store, HEALTH) == 15);
    assert(zcomponent_dense_entity(store, HEALTH, 7) == source.entities[30]);
    struct health moved;
    assert(zcomponent_get(store, source.entities[30], HEALTH,
                          &moved, sizeof moved) == ZCONTRACT_OK);
    assert(moved.hit_points == 130 && moved.shield == 0);
    assert(zcomponent_dense_get(store, HEALTH, 15, &moved, sizeof moved) ==
           ZCONTRACT_NOT_FOUND);
}

static void check_views(uint64_t *mark_out)
{
    const uint32_t expected[] = {2, 4, 6, 10, 12, 18, 20, 22, 26, 28, 30};
    struct zcomponent_view view;
    assert(zcomponent_view_init(&source.store, (UINT64_C(1) << TRANSFORM) |
                                (UINT64_C(1) << HEALTH),
                                UINT64_C(1) << VEHICLE_TAG, &view) == ZCONTRACT_OK);
    uint32_t matches = 0;
    bool has;
    zcomponent_entity entity;
    while (zcomponent_view_next(&view, &entity, &has) == ZCONTRACT_OK && has) {
        assert(matches < sizeof expected / sizeof *expected);
        assert((uint32_t)entity == expected[matches++]);
    }
    assert(matches == sizeof expected / sizeof *expected && !has && !entity);

    uint64_t mark = zcomponent_epoch(&source.store);
    struct health same = {104, 0};
    assert(zcomponent_set(&source.store, source.entities[4], HEALTH,
                          &same, sizeof same) == ZCONTRACT_OK);
    assert(zcomponent_epoch(&source.store) == mark);
    struct health first = {222, 0};
    struct health second = {333, 0};
    struct transform other = {{99, 1, 2}};
    assert(zcomponent_set(&source.store, source.entities[2], HEALTH,
                          &first, sizeof first) == ZCONTRACT_OK);
    assert(zcomponent_set(&source.store, source.entities[10], HEALTH,
                          &second, sizeof second) == ZCONTRACT_OK);
    assert(zcomponent_set(&source.store, source.entities[3], TRANSFORM,
                          &other, sizeof other) == ZCONTRACT_OK);
    assert(zcomponent_dirty_view_init(&source.store, HEALTH, mark, &view) ==
           ZCONTRACT_OK);
    assert(zcomponent_view_next(&view, &entity, &has) == ZCONTRACT_OK && has &&
           entity == source.entities[2]);
    assert(zcomponent_view_next(&view, &entity, &has) == ZCONTRACT_OK && has &&
           entity == source.entities[10]);
    assert(zcomponent_view_next(&view, &entity, &has) == ZCONTRACT_OK && !has);
    *mark_out = mark;
}

static void check_upgrade(size_t snapshot_bytes)
{
    assert(zcomponent_count(&upgraded.store, HEALTH) == 15);
    for (uint32_t i = 0; i < zcomponent_count(&source.store, HEALTH); ++i) {
        zcomponent_entity entity = zcomponent_dense_entity(&source.store, HEALTH, i);
        struct health before;
        struct health after;
        assert(zcomponent_get(&source.store, entity, HEALTH,
                              &before, sizeof before) == ZCONTRACT_OK);
        assert(zcomponent_get(&upgraded.store, entity, HEALTH,
                              &after, sizeof after) == ZCONTRACT_OK);
        assert(after.hit_points == before.hit_points && after.shield == DEMO_SHIELD);
    }
    size_t needed = zcomponent_snapshot_scratch_bytes(
        15, sizeof(struct health), alignof(struct health));
    assert(needed == 15 * (sizeof(struct health) + sizeof(uint32_t)));
    assert(zcomponent_snapshot_decode(&upgraded.store, snapshot, snapshot_bytes,
                                      scratch, needed - 1) == ZCONTRACT_CAPACITY);
    assert(zcomponent_snapshot_decode(&upgraded.store, snapshot, snapshot_bytes,
                                      scratch + 1, sizeof scratch - 1) ==
           ZCONTRACT_INVALID_ARG);
}

static void check_storage_guards(void)
{
    static alignas(64) unsigned char store_bytes[DEMO_STORAGE];
    static alignas(64) unsigned char column[DEMO_STORAGE];
    struct zcomponent_store store;
    assert(zcomponent_store_bytes(0) == 0);
    assert(zcomponent_elements_bytes(1, 0, 1) == 0);
    assert(zcomponent_element_stride(3, 2) == 4);
    assert(zcomponent_init(&store, store_bytes + 1, sizeof store_bytes - 1, 32) ==
           ZCONTRACT_INVALID_ARG);
    assert(zcomponent_init(&store, store_bytes, 1, 32) == ZCONTRACT_CAPACITY);
    assert(zcomponent_init(&store, store_bytes, sizeof store_bytes, 32) == ZCONTRACT_OK);
    const struct zcomponent_schema schema = {
        .type_id = TRANSFORM, .schema_version = 1,
        .elem_size = sizeof(struct transform), .elem_align = alignof(struct transform)
    };
    size_t needed = zcomponent_component_bytes(32, schema.elem_size, schema.elem_align);
    assert(zcomponent_register(&store, &schema, column + 1, needed - 1) ==
           ZCONTRACT_INVALID_ARG);
    assert(zcomponent_register(&store, &schema, column, needed - 1) ==
           ZCONTRACT_CAPACITY);
    struct zcomponent_schema wrong = schema;
    wrong.elem_size = 0;
    assert(zcomponent_register(&store, &wrong, column, needed) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zcomponent_register(&store, &schema, column, needed) == ZCONTRACT_OK);
    assert(zcomponent_register(&store, &schema, column, needed) == ZCONTRACT_DENIED);
    wrong = schema;
    wrong.type_id = HEALTH;
    assert(zcomponent_register(&store, &wrong, store_bytes, sizeof store_bytes) ==
           ZCONTRACT_INVALID_ARG);
    assert(zcomponent_register(&store, &wrong, column + 64, sizeof column - 64) ==
           ZCONTRACT_INVALID_ARG);
    assert(zcomponent_registered_mask(&store) == (UINT64_C(1) << TRANSFORM));
}

static bool reject_migration(zpers_record *record)
{
    const zpers_field *hit_points = zpers_get(record, 1);
    return hit_points && hit_points->u64 != 222 && add_shield(record);
}

static void check_snapshot_rejections(size_t snapshot_bytes)
{
    struct zcomponent_store *store = &upgraded.store;
    uint64_t epoch = store->epoch;
    struct health before;
    assert(zcomponent_get(store, upgraded.entities[2], HEALTH,
                          &before, sizeof before) == ZCONTRACT_OK);
    snapshot[snapshot_bytes - 1] ^= 1;
    assert(zcomponent_snapshot_decode(store, snapshot, snapshot_bytes,
                                      scratch, sizeof scratch) == ZCONTRACT_CORRUPT);
    snapshot[snapshot_bytes - 1] ^= 1;
    for (size_t cut = 0; cut < snapshot_bytes; ++cut)
        assert(zcomponent_snapshot_decode(store, snapshot, cut,
                                          scratch, sizeof scratch) != ZCONTRACT_OK);
    snapshot[12] ^= 1;
    assert(zcomponent_snapshot_decode(store, snapshot, snapshot_bytes,
                                      scratch, sizeof scratch) == ZCONTRACT_OUT_OF_RANGE);
    snapshot[12] ^= 1;
    assert(store->epoch == epoch && zcomponent_count(store, HEALTH) == 15);
    struct health after;
    assert(zcomponent_get(store, upgraded.entities[2], HEALTH,
                          &after, sizeof after) == ZCONTRACT_OK);
    assert(!memcmp(&before, &after, sizeof before));

    static struct fixture missing;
    assert(fixture_init(&missing, 2, false) && fixture_spawn_all(&missing));
    epoch = missing.store.epoch;
    assert(zcomponent_snapshot_decode(&missing.store, snapshot, snapshot_bytes,
                                      scratch, sizeof scratch) == ZCONTRACT_UNSUPPORTED);
    assert(zpers_register(&missing.migrator, (zpers_step){1, 2, reject_migration}));
    missing.store.types[HEALTH].schema.migrator = &missing.migrator;
    assert(zcomponent_snapshot_decode(&missing.store, snapshot, snapshot_bytes,
                                      scratch, sizeof scratch) == ZCONTRACT_UNSUPPORTED);
    assert(missing.store.epoch == epoch && zcomponent_count(&missing.store, HEALTH) == 0);
}

static void check_snapshot_alias_and_codec(size_t size)
{
    struct zcomponent_store *store = &upgraded.store;
    uint64_t epoch = store->epoch;
    void *aliases[] = {snapshot + 4, store, store->slots, store->entities, store->masks,
                       store->types[TRANSFORM].elements, store->types[HEALTH].dense,
                       store->types[HEALTH].sparse, store->types[HEALTH].dirty_epochs};
    size_t needed = zcomponent_snapshot_scratch_bytes(15, sizeof(struct health),
                                                     alignof(struct health));
    for (size_t i = 0; i < sizeof aliases / sizeof *aliases; ++i) {
        assert(zcomponent_snapshot_decode(store, snapshot, size, aliases[i], needed) ==
               ZCONTRACT_INVALID_ARG);
        assert(store->epoch == epoch);
    }

    alignas(64) uint8_t retargeted[DEMO_SNAPSHOT];
    memcpy(retargeted, snapshot, size);
    zc_snapshot_header(retargeted, &store->types[TRANSFORM].schema, 15);
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zc_digest_update(&digest, retargeted, 24);
    zc_digest_update(&digest, retargeted + ZC_SNAPSHOT_HEADER, size - ZC_SNAPSHOT_HEADER);
    zc_put64(retargeted + 24, zcontract_digest_finish(&digest));
    assert(zcomponent_snapshot_decode(store, retargeted, size, scratch, sizeof scratch) ==
           ZCONTRACT_UNSUPPORTED);
    assert(store->epoch == epoch && zcomponent_count(store, TRANSFORM) == 0);
}

static void check_handle_and_size_rejections(void)
{
    struct health value = {500, 0};
    uint64_t epoch = source.store.epoch;
    assert(zcomponent_attach(&source.store, source.entities[1], HEALTH,
                             &value, sizeof value - 1) == ZCONTRACT_OUT_OF_RANGE);
    assert(source.store.epoch == epoch && !zcomponent_has(&source.store,
                                                          source.entities[1], HEALTH));
    zcomponent_entity stale = source.entities[31];
    assert(zcomponent_destroy(&source.store, stale) == ZCONTRACT_OK);
    assert(zcomponent_get(&source.store, stale, TRANSFORM,
                          &value, sizeof value) == ZCONTRACT_STALE_HANDLE);
    assert(!zcomponent_entity_exists(&source.store, stale));
    assert(zcomponent_spawn(&source.store, &source.entities[31]) == ZCONTRACT_OK);
    assert(source.entities[31] != stale &&
           (uint32_t)source.entities[31] == (uint32_t)stale);
    assert(zcomponent_remove(&source.store, stale, TRANSFORM) == ZCONTRACT_STALE_HANDLE);
    assert(zcomponent_get(&source.store, stale, 64, &value, sizeof value) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zcomponent_get(&source.store, stale, 63, &value, sizeof value) ==
           ZCONTRACT_NOT_FOUND);
}

static void mix(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void mix_health(struct zcontract_digest *digest, struct fixture *fixture)
{
    for (uint32_t i = 0; i < zcomponent_count(&fixture->store, HEALTH); ++i) {
        zcomponent_entity entity = zcomponent_dense_entity(&fixture->store, HEALTH, i);
        struct health health;
        assert(zcomponent_get(&fixture->store, entity, HEALTH,
                              &health, sizeof health) == ZCONTRACT_OK);
        mix(digest, entity);
        mix(digest, health.hit_points);
        mix(digest, health.shield);
        mix(digest, zcomponent_dense_epoch(&fixture->store, HEALTH, i));
    }
}

static uint64_t golden_digest(size_t snapshot_bytes, uint64_t mark)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (uint32_t i = 0; i < DEMO_ENTITIES; ++i) {
        mix(&digest, source.entities[i]);
        mix(&digest, zcomponent_entity_mask(&source.store, source.entities[i]));
    }
    mix_health(&digest, &source);
    mix_health(&digest, &upgraded);
    struct zcomponent_view view;
    assert(zcomponent_dirty_view_init(&source.store, HEALTH, mark, &view) == ZCONTRACT_OK);
    bool has;
    zcomponent_entity entity;
    while (zcomponent_view_next(&view, &entity, &has) == ZCONTRACT_OK && has)
        mix(&digest, entity);
    mix(&digest, mark);
    assert(zcontract_digest_update(&digest, snapshot, snapshot_bytes) == ZCONTRACT_OK);
    return zcontract_digest_finish(&digest);
}

static void check_mutation_guards(void)
{
    struct zcomponent_store *store = &source.store;
    zcomponent_entity attached = source.entities[2];
    zcomponent_entity missing = source.entities[1];
    struct health value = {500, 0};
    uint64_t epoch = store->epoch;
    assert(zcomponent_attach(store, attached, HEALTH, &value, sizeof value) ==
           ZCONTRACT_DENIED);
    assert(zcomponent_set(store, missing, HEALTH, &value, sizeof value) ==
           ZCONTRACT_NOT_FOUND);
    value.hit_points = 0;
    assert(zcomponent_attach(store, missing, HEALTH, &value, sizeof value) ==
           ZCONTRACT_DENIED);
    assert(zcomponent_set(store, attached, HEALTH, &value, sizeof value) ==
           ZCONTRACT_DENIED);
    assert(store->epoch == epoch && !zcomponent_has(store, missing, HEALTH));
    assert(zcomponent_get(store, attached, HEALTH, &value, sizeof value) == ZCONTRACT_OK);
    assert(value.hit_points == 222);

    uint32_t *sparse = &store->types[HEALTH].sparse[(uint32_t)attached];
    uint32_t saved = *sparse;
    *sparse = store->types[HEALTH].sparse[(uint32_t)source.entities[4]];
    assert(zcomponent_destroy(store, attached) == ZCONTRACT_CORRUPT);
    assert(store->epoch == epoch && zcomponent_has(store, attached, TRANSFORM));
    *sparse = saved;
    assert(zcomponent_has(store, attached, HEALTH));
}

static void check_retirement(void)
{
    alignas(64) unsigned char storage[64 * 3];
    struct zcomponent_store store;
    assert(zcomponent_init(&store, storage, sizeof storage, 1) == ZCONTRACT_OK);
    store.slots[0].generation = ZCONTRACT_GENERATION_MAX;
    zcomponent_entity entity;
    assert(zcomponent_spawn(&store, &entity) == ZCONTRACT_OK);
    assert(zcomponent_destroy(&store, entity) == ZCONTRACT_OK);
    assert(zcomponent_entity_count(&store) == 0 && !zcomponent_entity_exists(&store, entity));
    assert(zcomponent_spawn(&store, &entity) == ZCONTRACT_CAPACITY);
}

int main(void)
{
    assert(fixture_init(&source, 1, false) && fixture_spawn_all(&source));
    zcomponent_entity extra = 0;
    assert(zcomponent_spawn(&source.store, &extra) == ZCONTRACT_CAPACITY && !extra);
    populate();
    check_dense_packing();
    uint64_t mark;
    check_views(&mark);
    size_t snapshot_bytes;
    assert(zcomponent_snapshot_encode(&source.store, HEALTH, snapshot, sizeof snapshot,
                                      &snapshot_bytes) == ZCONTRACT_OK);
    size_t unsupported_bytes;
    assert(zcomponent_snapshot_encode(&source.store, TRANSFORM, snapshot,
                                      sizeof snapshot, &unsupported_bytes) ==
           ZCONTRACT_UNSUPPORTED);
    assert(fixture_init(&upgraded, 2, true) && fixture_spawn_all(&upgraded));
    assert(zcomponent_snapshot_decode(&upgraded.store, snapshot, snapshot_bytes, scratch,
           zcomponent_snapshot_scratch_bytes(15, sizeof(struct health),
                                             alignof(struct health))) == ZCONTRACT_OK);
    check_upgrade(snapshot_bytes);
    check_storage_guards();
    check_snapshot_rejections(snapshot_bytes);
    check_handle_and_size_rejections();
    uint64_t digest = golden_digest(snapshot_bytes, mark);
    printf("%016" PRIx64 "\n", digest);
    assert(digest == GOLDEN_DIGEST);
    check_snapshot_alias_and_codec(snapshot_bytes);
    check_mutation_guards();
    assert(zcomponent_dense_entity(&source.store, HEALTH, 14) == source.entities[28]);
    assert(zcomponent_remove(&source.store, source.entities[28], HEALTH) == ZCONTRACT_OK);
    assert(zcomponent_count(&source.store, HEALTH) == 14);
    check_retirement();
    return 0;
}
