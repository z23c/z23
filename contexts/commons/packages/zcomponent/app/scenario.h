/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOMPONENT_SCENARIO_H
#define ZCOMPONENT_SCENARIO_H

#include "zcomponent/zcomponent.h"

#include <string.h>

enum {
    TRANSFORM,
    HEALTH,
    INVENTORY_REF,
    VEHICLE_TAG,
    DEMO_TYPES,
    DEMO_ENTITIES = 32,
    DEMO_STORAGE = 32768,
    DEMO_SNAPSHOT = 32768,
    DEMO_SHIELD = 40
};

struct transform {
    float position[3];
};

struct health {
    uint32_t hit_points;
    uint32_t shield;
};

struct inventory_ref {
    uint64_t handle;
};

typedef uint32_t vehicle_tag;

struct fixture {
    struct zcomponent_store store;
    zcomponent_entity entities[DEMO_ENTITIES];
    zpers_migrator migrator;
    uint32_t health_version;
    alignas(64) unsigned char store_storage[DEMO_STORAGE];
    alignas(64) unsigned char component_storage[DEMO_TYPES][DEMO_STORAGE];
};

static bool health_valid(void *context, const void *element)
{
    const struct health *health = element;
    (void)context;
    return health->hit_points && health->shield <= 100;
}

static bool health_write(void *context, const void *element, zpers_record *out)
{
    const struct health *health = element;
    const uint32_t *version = context;
    if (!zpers_put(out, (zpers_field){.key = 1, .type = ZPERS_U64,
                                      .u64 = health->hit_points}))
        return false;
    return *version == 1 ||
           zpers_put(out, (zpers_field){.key = 2, .type = ZPERS_U64,
                                        .u64 = health->shield});
}

static bool health_read(void *context, const zpers_record *record, void *element_out)
{
    const uint32_t *version = context;
    const zpers_field *hit_points = zpers_get(record, 1);
    const zpers_field *shield = zpers_get(record, 2);
    if (!hit_points || hit_points->type != ZPERS_U64 ||
        hit_points->u64 > UINT32_MAX || (*version == 2 && !shield))
        return false;
    if (shield && (shield->type != ZPERS_U64 || shield->u64 > UINT32_MAX))
        return false;
    *(struct health *)element_out = (struct health){
        .hit_points = (uint32_t)hit_points->u64,
        .shield = shield ? (uint32_t)shield->u64 : 0
    };
    return true;
}

static bool add_shield(zpers_record *record)
{
    return zpers_put(record, (zpers_field){.key = 2, .type = ZPERS_U64,
                                           .u64 = DEMO_SHIELD});
}

static bool fixture_init(struct fixture *fixture, uint32_t health_version,
                         bool with_migrator)
{
    memset(fixture, 0, sizeof *fixture);
    fixture->health_version = health_version;
    if (with_migrator &&
        !zpers_register(&fixture->migrator, (zpers_step){1, 2, add_shield}))
        return false;
    if (zcomponent_init(&fixture->store, fixture->store_storage,
                        sizeof fixture->store_storage, DEMO_ENTITIES) != ZCONTRACT_OK)
        return false;
    const struct zcomponent_schema schemas[DEMO_TYPES] = {
        {.type_id = TRANSFORM, .schema_version = 1,
         .elem_size = sizeof(struct transform), .elem_align = alignof(struct transform)},
        {.type_id = HEALTH, .schema_version = health_version,
         .elem_size = sizeof(struct health), .elem_align = alignof(struct health),
         .validate = health_valid, .serialize = health_write,
         .deserialize = health_read,
         .migrator = with_migrator ? &fixture->migrator : NULL,
         .context = &fixture->health_version},
        {.type_id = INVENTORY_REF, .schema_version = 1,
         .elem_size = sizeof(struct inventory_ref),
         .elem_align = alignof(struct inventory_ref)},
        {.type_id = VEHICLE_TAG, .schema_version = 1,
         .elem_size = sizeof(vehicle_tag), .elem_align = alignof(vehicle_tag)}
    };
    for (uint32_t i = 0; i < DEMO_TYPES; ++i) {
        size_t needed = zcomponent_component_bytes(DEMO_ENTITIES,
                                                   schemas[i].elem_size,
                                                   schemas[i].elem_align);
        if (!needed || needed > sizeof fixture->component_storage[i] ||
            zcomponent_register(&fixture->store, &schemas[i],
                                fixture->component_storage[i],
                                sizeof fixture->component_storage[i]) != ZCONTRACT_OK)
            return false;
    }
    return true;
}

static bool fixture_spawn_all(struct fixture *fixture)
{
    for (uint32_t i = 0; i < DEMO_ENTITIES; ++i)
        if (zcomponent_spawn(&fixture->store, &fixture->entities[i]) != ZCONTRACT_OK)
            return false;
    return true;
}

#endif
