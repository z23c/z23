/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

static bool populate(struct fixture *fixture)
{
    for (uint32_t i = 0; i < DEMO_ENTITIES; ++i) {
        struct transform transform = {{(float)i, (float)i + 1, (float)i + 2}};
        if (zcomponent_attach(&fixture->store, fixture->entities[i], TRANSFORM,
                              &transform, sizeof transform) != ZCONTRACT_OK)
            return false;
        if (!(i % 2)) {
            struct health health = {100 + i, 0};
            if (zcomponent_attach(&fixture->store, fixture->entities[i], HEALTH,
                                  &health, sizeof health) != ZCONTRACT_OK)
                return false;
        }
        if (!(i % 4)) {
            struct inventory_ref ref = {1000 + i};
            if (zcomponent_attach(&fixture->store, fixture->entities[i], INVENTORY_REF,
                                  &ref, sizeof ref) != ZCONTRACT_OK)
                return false;
        }
        if (!(i % 8)) {
            vehicle_tag tag = 700 + i;
            if (zcomponent_attach(&fixture->store, fixture->entities[i], VEHICLE_TAG,
                                  &tag, sizeof tag) != ZCONTRACT_OK)
                return false;
        }
    }
    return true;
}

static bool remove_middle(struct fixture *fixture)
{
    struct zcomponent_store *store = &fixture->store;
    if (zcomponent_remove(store, fixture->entities[7], TRANSFORM) != ZCONTRACT_OK ||
        zcomponent_dense_entity(store, TRANSFORM, 7) != fixture->entities[31] ||
        zcomponent_remove(store, fixture->entities[14], HEALTH) != ZCONTRACT_OK ||
        zcomponent_dense_entity(store, HEALTH, 7) != fixture->entities[30])
        return false;
    struct transform moved;
    return zcomponent_get(store, fixture->entities[31], TRANSFORM,
                          &moved, sizeof moved) == ZCONTRACT_OK &&
           moved.position[0] == 31;
}

static uint32_t view_count(struct zcomponent_view view)
{
    uint32_t count = 0;
    bool has;
    zcomponent_entity entity;
    while (zcomponent_view_next(&view, &entity, &has) == ZCONTRACT_OK && has)
        ++count;
    return count;
}

static bool dirty_changes(struct fixture *fixture, uint64_t *mark_out,
                          uint32_t *dirty_out)
{
    *mark_out = zcomponent_epoch(&fixture->store);
    struct health first = {222, 0};
    struct health second = {333, 0};
    if (zcomponent_set(&fixture->store, fixture->entities[2], HEALTH,
                       &first, sizeof first) != ZCONTRACT_OK ||
        zcomponent_set(&fixture->store, fixture->entities[10], HEALTH,
                       &second, sizeof second) != ZCONTRACT_OK)
        return false;
    struct zcomponent_view view;
    if (zcomponent_dirty_view_init(&fixture->store, HEALTH, *mark_out,
                                   &view) != ZCONTRACT_OK)
        return false;
    *dirty_out = view_count(view);
    return true;
}

static bool upgraded_values_match(const struct fixture *source,
                                  const struct fixture *upgraded)
{
    for (uint32_t i = 0; i < zcomponent_count(&source->store, HEALTH); ++i) {
        zcomponent_entity entity = zcomponent_dense_entity(&source->store, HEALTH, i);
        struct health before;
        struct health after;
        if (zcomponent_get(&source->store, entity, HEALTH, &before, sizeof before) !=
                ZCONTRACT_OK ||
            zcomponent_get(&upgraded->store, entity, HEALTH, &after, sizeof after) !=
                ZCONTRACT_OK ||
            before.hit_points != after.hit_points || after.shield != DEMO_SHIELD)
            return false;
    }
    return true;
}

int main(void)
{
    static struct fixture source;
    static struct fixture upgraded;
    static alignas(64) uint8_t snapshot[DEMO_SNAPSHOT];
    static alignas(64) unsigned char scratch[DEMO_STORAGE];
    if (!fixture_init(&source, 1, false) || !fixture_spawn_all(&source) ||
        !populate(&source) || !remove_middle(&source))
        return 1;

    struct zcomponent_view query;
    if (zcomponent_view_init(&source.store, (UINT64_C(1) << TRANSFORM) |
                             (UINT64_C(1) << HEALTH),
                             UINT64_C(1) << VEHICLE_TAG, &query) != ZCONTRACT_OK)
        return 1;
    uint32_t matches = view_count(query);
    uint64_t mark;
    uint32_t dirty;
    if (!dirty_changes(&source, &mark, &dirty) || matches != 11 || dirty != 2)
        return 1;

    size_t snapshot_bytes;
    if (zcomponent_snapshot_encode(&source.store, HEALTH, snapshot, sizeof snapshot,
                                   &snapshot_bytes) != ZCONTRACT_OK ||
        !fixture_init(&upgraded, 2, true) || !fixture_spawn_all(&upgraded) ||
        zcomponent_snapshot_decode(&upgraded.store, snapshot, snapshot_bytes,
                                   scratch, sizeof scratch) != ZCONTRACT_OK ||
        !upgraded_values_match(&source, &upgraded))
        return 1;
    printf("transform=%" PRIu32 " health=%" PRIu32 " query=%" PRIu32
           " dirty=%" PRIu32 " upgraded=%" PRIu32 " shield=%u\n",
           zcomponent_count(&source.store, TRANSFORM),
           zcomponent_count(&source.store, HEALTH), matches, dirty,
           zcomponent_count(&upgraded.store, HEALTH), DEMO_SHIELD);
    return 0;
}
