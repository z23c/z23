/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEDITDIFF_SCENARIO_H
#define ZEDITDIFF_SCENARIO_H

#include "../src/internal.h"
#include <stdio.h>
#include <string.h>

#define ZED_TEST_CAP 24u
#define ZED_TEST_OPS 16u

static void copy_str(char *dst, size_t cap, const char *src)
{
    int n = snprintf(dst, cap, "%s", src);
    (void)n;
}

static struct zed_entity test_entity(uint64_t id, uint64_t parent,
                                     const char *name)
{
    struct zed_entity entity = {
        .id = id, .parent_id = parent, .kind = (uint32_t)(id % 5u),
        .material_id = 100u + id, .flags = id << 32,
        .trs = {.rotation = {1.0, 0.0, 0.0, 0.0},
                .scale = {1.0, 1.0, 1.0}},
        .bounds = {.min = {-1.0, -1.0, -1.0}, .max = {1.0, 1.0, 1.0}}
    };
    copy_str(entity.name, sizeof entity.name, name);
    entity.asset_id.sha3_256[0] = (uint8_t)id;
    entity.asset_id.sha3_256[31] = (uint8_t)(id ^ 0xa5u);
    entity.trs.position[0] = (double)id;
    return entity;
}

static struct zed_property test_bool(const char *key, bool value)
{
    struct zed_property property = {.type = ZSCENE_PROP_BOOL};
    copy_str(property.key, sizeof property.key, key);
    property.value.boolean = value;
    return property;
}

static struct zed_property test_i64(const char *key, int64_t value)
{
    struct zed_property property = {.type = ZSCENE_PROP_I64};
    copy_str(property.key, sizeof property.key, key);
    property.value.i64 = value;
    return property;
}

static struct zed_property test_string(const char *key, const char *value)
{
    struct zed_property property = {.type = ZSCENE_PROP_STR};
    copy_str(property.key, sizeof property.key, key);
    copy_str(property.value.str, sizeof property.value.str, value);
    return property;
}

static struct zed_entity *test_at(struct zed_world *world, uint64_t id)
{
    return zed_find_entity_mut(world, id);
}

static void test_remove_prop(struct zed_entity *entity, const char *key)
{
    uint32_t index = 0;
    while (strcmp(entity->props[index].key, key) != 0)
        ++index;
    memmove(&entity->props[index], &entity->props[index + 1],
            (entity->prop_count - index - 1u) * sizeof *entity->props);
    --entity->prop_count;
    memset(&entity->props[entity->prop_count], 0, sizeof *entity->props);
}

static void make_before(struct zed_world *world, struct zed_entity *storage)
{
    static const char *const names[16] = {
        "ground", "house-a", "house-b", "lamp-a", "lamp-b", "tree-old",
        "tree-keep", "car-a", "car-b", "bench", "sign", "road",
        "mailbox", "hydrant", "shrub", "gate"
    };
    memset(storage, 0, ZED_TEST_CAP * sizeof *storage);
    *world = (struct zed_world){.entities = storage, .entity_count = 16,
                                .entity_capacity = ZED_TEST_CAP};
    for (uint64_t i = 0; i < 16; ++i) {
        uint64_t parent = i == 0 ? 0 : (i == 3 || i == 4 ? 2 : 1);
        storage[i] = test_entity(i + 1, parent, names[i]);
    }
    test_at(world, 3)->props[0] = test_bool("occupied", false);
    test_at(world, 3)->prop_count = 1;
    struct zed_entity *lamp = test_at(world, 5);
    lamp->props[0] = test_i64("bulb", 60);
    lamp->props[1] = test_string("zone", "west");
    lamp->prop_count = 2;
}

static void make_after(const struct zed_world *before, struct zed_world *after,
                       struct zed_entity *storage)
{
    memcpy(storage, before->entities, 16 * sizeof *storage);
    *after = (struct zed_world){.entities = storage, .entity_count = 16,
                                .entity_capacity = ZED_TEST_CAP};
    memmove(&storage[5], &storage[6], 10 * sizeof *storage);
    --after->entity_count;
    test_at(after, 2)->material_id = 777;
    test_at(after, 3)->props[0].value.boolean = true;
    test_at(after, 4)->parent_id = 3;
    test_remove_prop(test_at(after, 5), "bulb");
    test_at(after, 8)->trs.position[0] += 4.5;
    test_at(after, 8)->trs.rotation[1] = 0.25;
    test_at(after, 9)->trs.position[2] = -8.0;
    test_at(after, 9)->trs.scale[0] = 1.25;
    test_at(after, 10)->trs.position[1] += 1e-9;
    storage[15] = test_entity(17, 1, "statue \"hope\"\n");
    storage[15].props[0] = test_string("inscription",
                                      "say \"hi\"\n\t caf\xc3\xa9 \x01");
    storage[15].prop_count = 1;
    storage[16] = test_entity(18, 1, "kiosk");
    storage[16].props[0] = test_bool("open", true);
    storage[16].prop_count = 1;
    ++after->entity_count;
    ++after->entity_count;
}

static void permute_worlds(const struct zed_world *before,
                           const struct zed_world *after,
                           struct zed_world *before_copy,
                           struct zed_world *after_copy,
                           struct zed_entity *before_storage,
                           struct zed_entity *after_storage)
{
    memset(before_storage, 0, ZED_TEST_CAP * sizeof *before_storage);
    memset(after_storage, 0, ZED_TEST_CAP * sizeof *after_storage);
    for (size_t i = 0; i < before->entity_count; ++i)
        before_storage[i] = before->entities[before->entity_count - i - 1];
    for (size_t i = 0; i < after->entity_count; ++i)
        after_storage[i] = after->entities[(i + 3) % after->entity_count];
    *before_copy = *before;
    *after_copy = *after;
    before_copy->entities = before_storage;
    after_copy->entities = after_storage;
}

static void clear_noise(const struct zed_world *before, struct zed_world *after)
{
    test_at(after, 10)->trs = zed_find_entity(before, 10)->trs;
}

#endif
