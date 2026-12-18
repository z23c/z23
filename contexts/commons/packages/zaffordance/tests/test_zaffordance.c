/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zaffordance/zaffordance.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

union storage_block {
    max_align_t alignment;
    unsigned char bytes[16384];
};

struct fixture {
    zaff_registry reg;
    struct zscene scene;
    union storage_block registry_storage;
    union storage_block scene_storage;
    zscene_node_t chair_node;
    zaff_id chair, door, tv, mug;
};

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (unsigned char)(value >> (i * 8))) *
                 UINT64_C(1099511628211);
    }
}

static zaff_slot slot_make(zaff_verb verb, uint64_t entity, zscene_node_t node,
                           uint32_t requirements)
{
    zaff_slot slot;
    memset(&slot, 0, sizeof slot);
    slot.verb = verb;
    slot.entity_id = entity;
    slot.node = node;
    slot.approach_dir[2] = -1.0;
    slot.radius = 6.0;
    slot.cos_half_angle = 0.5;
    slot.min_y = -2.0;
    slot.max_y = 2.0;
    slot.requirements = requirements | ZAFF_ALLOWS_NPC | ZAFF_ALLOWS_PLAYER;
    slot.max_occupants = 1;
    slot.priority_weight = 1.0;
    slot.cooldown_seconds = verb == ZAFF_SIT ? 2.0 : 0.0;
    slot.enabled = true;
    slot.locked = verb == ZAFF_OPEN;
    slot.prompt_tag_id = entity + 77;
    return slot;
}

static zscene_node_t node_make(struct zscene *scene, const char *name,
                               const float position[3])
{
    const float rotation[4] = {0, 0, 0, 1};
    const float scale[3] = {1, 1, 1};
    zscene_node_t node = zscene_node_create(scene, name, ZSCENE_NODE_NULL);
    assert(node != ZSCENE_NODE_NULL);
    assert(zscene_node_set_local_trs(scene, node, position, rotation, scale));
    return node;
}

static void fixture_init(struct fixture *f)
{
    memset(f, 0, sizeof *f);
    assert(zaff_bytes_needed(8, 8) <= sizeof f->registry_storage.bytes);
    assert(zscene_bytes_needed(8, 0, 0) <= sizeof f->scene_storage.bytes);
    assert(zscene_init(&f->scene, f->scene_storage.bytes,
                       sizeof f->scene_storage.bytes, 8, 0, 0));
    const float chair_pos[3] = {1, 0, 0};
    const float door_pos[3] = {4, 0, 0};
    const float tv_pos[3] = {3, 1, 0};
    const float mug_pos[3] = {1, 0, 0};
    f->chair_node = node_make(&f->scene, "chair", chair_pos);
    zscene_node_t door = node_make(&f->scene, "door", door_pos);
    zscene_node_t tv = node_make(&f->scene, "screen", tv_pos);
    zscene_node_t mug = node_make(&f->scene, "mug", mug_pos);
    assert(zscene_update_world_transforms(&f->scene));
    assert(zaff_init(&f->reg, f->registry_storage.bytes,
                     sizeof f->registry_storage.bytes, 8, 8, &f->scene) == ZCONTRACT_OK);
    zaff_slot slot = slot_make(ZAFF_SIT, 1001, f->chair_node, 0);
    assert(zaff_add(&f->reg, &slot, &f->chair) == ZCONTRACT_OK);
    slot = slot_make(ZAFF_OPEN, 1002, door, ZAFF_REQUIRES_KEY);
    assert(zaff_add(&f->reg, &slot, &f->door) == ZCONTRACT_OK);
    slot = slot_make(ZAFF_TOGGLE, 1003, tv, ZAFF_REQUIRES_POWER);
    assert(zaff_add(&f->reg, &slot, &f->tv) == ZCONTRACT_OK);
    slot = slot_make(ZAFF_PICK_UP, 1004, mug, ZAFF_REQUIRES_FREE_HAND);
    assert(zaff_add(&f->reg, &slot, &f->mug) == ZCONTRACT_OK);
}

static size_t discover(struct fixture *f, uint32_t capabilities,
                       double forward_x, zaff_candidate *out, size_t capacity)
{
    zaff_query_desc query = {
        .actor = {.pos = {0, 0, 0}, .forward = {forward_x, 0, 0},
                  .capabilities = capabilities},
        .verbs = ZAFF_VERB_ANY, .max_range = 6.0
    };
    size_t count = 99;
    assert(zaff_query(&f->reg, &query, out, capacity, &count) == ZCONTRACT_OK);
    mix(count);
    for (size_t i = 0; i < count; ++i) {
        mix(out[i].id);
        mix((uint32_t)out[i].slot.verb);
        mix((uint64_t)llround(out[i].distance_squared * 1000000.0));
    }
    return count;
}

static bool contains(zaff_candidate *items, size_t count, zaff_id id)
{
    for (size_t i = 0; i < count; ++i)
        if (items[i].id == id)
            return true;
    return false;
}

static void scenario_discovery(void)
{
    struct fixture f;
    zaff_candidate items[4];
    fixture_init(&f);
    uint32_t base = ZAFF_ALLOWS_NPC | ZAFF_REQUIRES_FREE_HAND |
                    ZAFF_REQUIRES_POWER | ZAFF_REQUIRES_STANDING;
    size_t count = discover(&f, base, 1.0, items, 4);
    assert(count == 3 && !contains(items, count, f.door));
    assert(items[0].id == f.chair && items[1].id == f.mug && items[2].id == f.tv);
    assert(items[0].id < items[1].id && items[0].approach_pos[0] == 1.0);
    count = discover(&f, base | ZAFF_REQUIRES_KEY, 1.0, items, 4);
    assert(count == 4 && contains(items, count, f.door));
    count = discover(&f, (base | ZAFF_REQUIRES_KEY) & ~ZAFF_REQUIRES_FREE_HAND,
                     1.0, items, 4);
    assert(count == 3 && !contains(items, count, f.mug));
    assert(contains(items, count, f.chair) && contains(items, count, f.tv));
    assert(discover(&f, base | ZAFF_REQUIRES_KEY, -1.0, items, 4) == 0);
    float position[3], rotation[4], scale[3];
    assert(zscene_node_get_local_trs(&f.scene, f.chair_node, position, rotation, scale));
    rotation[1] = 0.70710678118654752440f;
    rotation[3] = 0.70710678118654752440f;
    assert(zscene_node_set_local_trs(&f.scene, f.chair_node, position, rotation, scale));
    assert(zscene_update_world_transforms(&f.scene));
    zaff_query_desc query = {
        .actor = {.forward = {1, 0, 0}, .capabilities = base},
        .verbs = ZAFF_SIT, .max_range = 6.0
    };
    assert(zaff_query(&f.reg, &query, items, 4, &count) == ZCONTRACT_OK);
    assert(count == 1 && fabs(items[0].approach_dir[0] + 1.0) < 1e-6 &&
           fabs(items[0].approach_dir[2]) < 1e-6);
}

static void scenario_rotated_approach(void)
{
    struct fixture f;
    fixture_init(&f);
    const float origin[3] = {0, 0, 0}, offset[3] = {1, 0, 0}, unit[3] = {1, 1, 1};
    const float turn[4] = {0, 0, 0.70710678118654752440f, 0.70710678118654752440f};
    const float identity[4] = {0, 0, 0, 1};
    assert(zscene_node_set_local_trs(&f.scene, f.chair_node, origin, turn, unit));
    zscene_node_t probe = zscene_node_create(&f.scene, "approach", f.chair_node);
    assert(probe != ZSCENE_NODE_NULL);
    assert(zscene_node_set_local_trs(&f.scene, probe, offset, identity, unit));
    assert(zscene_update_world_transforms(&f.scene));
    float world[3], rotation[4], scale[3];
    assert(zscene_node_get_world_trs(&f.scene, probe, world, rotation, scale));
    zaff_slot slot = slot_make(ZAFF_INSPECT, 1005, f.chair_node, 0);
    slot.approach_pos[0] = 1.0;
    slot.approach_dir[0] = 1.0;
    slot.approach_dir[2] = 0.0;
    zaff_id id;
    assert(zaff_add(&f.reg, &slot, &id) == ZCONTRACT_OK);
    zaff_query_desc query = {
        .actor = {.forward = {0, 1, 0}, .capabilities = ZAFF_ALLOWS_NPC},
        .verbs = ZAFF_INSPECT, .max_range = 6.0
    };
    zaff_candidate item;
    size_t count;
    assert(zaff_query(&f.reg, &query, &item, 1, &count) == ZCONTRACT_OK);
    assert(count == 1 && item.id == id);
    const double expected[3] = {0, 1, 0};
    for (unsigned i = 0; i < 3; ++i) {
        assert(item.slot.approach_pos[i] == offset[i]);
        assert(fabs(item.approach_pos[i] - expected[i]) < 1e-5);
        assert(fabs(item.approach_pos[i] - world[i]) < 1e-5);
        assert(fabs(item.approach_dir[i] - expected[i]) < 1e-5);
        mix((uint64_t)llround(item.approach_pos[i] * 1000000.0));
        mix((uint64_t)llround(item.approach_dir[i] * 1000000.0));
    }
}

static void scenario_expiry_cooldown(void)
{
    struct fixture f;
    fixture_init(&f);
    zaff_claim claim;
    assert(zaff_reserve(&f.reg, &f.chair, 1, 101, ZAFF_ALLOWS_NPC,
                        1.0, &claim) == ZCONTRACT_OK);
    assert(zaff_step(&f.reg, 1.5) == ZCONTRACT_OK);
    assert(zaff_release(&f.reg, claim) == ZCONTRACT_STALE_HANDLE);
    zaff_slot chair;
    assert(zaff_get(&f.reg, f.chair, &chair) == ZCONTRACT_OK);
    assert(chair.occupant_count == 0);
    assert(fabs(chair.cooldown_remaining - 1.5) < 1e-6);
    assert(zaff_step(&f.reg, 1.5) == ZCONTRACT_OK);
    assert(zaff_get(&f.reg, f.chair, &chair) == ZCONTRACT_OK);
    assert(chair.cooldown_remaining == 0.0);
}

static void scenario_contention(void)
{
    struct fixture f;
    fixture_init(&f);
    zaff_claim claim = 0, sentinel = UINT64_C(0xfeed);
    zaff_id pair[2] = {f.chair, f.mug};
    assert(zaff_reserve(&f.reg, &f.mug, 1, 202, ZAFF_ALLOWS_NPC |
                        ZAFF_REQUIRES_FREE_HAND, 0.0, &claim) == ZCONTRACT_OK);
    assert(zaff_reserve(&f.reg, pair, 2, 101, ZAFF_ALLOWS_NPC |
                        ZAFF_REQUIRES_FREE_HAND, 0.0, &sentinel) == ZCONTRACT_CAPACITY);
    assert(sentinel == UINT64_C(0xfeed));
    zaff_slot chair;
    assert(zaff_get(&f.reg, f.chair, &chair) == ZCONTRACT_OK);
    assert(chair.occupant_count == 0);
    assert(zaff_release(&f.reg, claim) == ZCONTRACT_OK);
    assert(zaff_reserve(&f.reg, pair, 2, 101, ZAFF_ALLOWS_NPC |
                        ZAFF_REQUIRES_FREE_HAND, 0.0, &claim) == ZCONTRACT_OK);
    assert(claim != 0);
    mix(claim);
    assert(zaff_get(&f.reg, f.chair, &chair) == ZCONTRACT_OK);
    assert(chair.occupant_count == 1 && chair.occupants[0] == 101);
    zaff_candidate item;
    assert(discover(&f, ZAFF_ALLOWS_NPC, 1.0, &item, 1) == 0);
    assert(zaff_reserve(&f.reg, &f.chair, 1, 202, ZAFF_ALLOWS_NPC,
                        0.0, &sentinel) == ZCONTRACT_CAPACITY);
    assert(sentinel == UINT64_C(0xfeed));
    assert(zaff_release(&f.reg, claim) == ZCONTRACT_OK);
    assert(zaff_release(&f.reg, claim) == ZCONTRACT_STALE_HANDLE);
    assert(zaff_get(&f.reg, f.chair, &chair) == ZCONTRACT_OK);
    assert(chair.occupant_count == 0 && chair.cooldown_remaining == 2.0);
    assert(zaff_reserve(&f.reg, &f.chair, 1, 202, ZAFF_ALLOWS_NPC,
                        0.0, &sentinel) == ZCONTRACT_DENIED);
    assert(zaff_step(&f.reg, 1.0) == ZCONTRACT_OK);
    assert(zaff_step(&f.reg, 1.0) == ZCONTRACT_OK);
    assert(zaff_reserve(&f.reg, &f.chair, 1, 202, ZAFF_ALLOWS_NPC,
                        0.0, &claim) == ZCONTRACT_OK);
    mix(claim);
    zaff_claim timed;
    assert(zaff_reserve(&f.reg, &f.mug, 1, 303, ZAFF_ALLOWS_NPC |
                        ZAFF_REQUIRES_FREE_HAND, 0.5, &timed) == ZCONTRACT_OK);
    assert(zaff_step(&f.reg, 0.5) == ZCONTRACT_OK);
    assert(zaff_release(&f.reg, timed) == ZCONTRACT_STALE_HANDLE);
}

static void scenario_despawn(void)
{
    struct fixture f;
    fixture_init(&f);
    zaff_claim old_claim;
    assert(zaff_reserve(&f.reg, &f.chair, 1, 101, ZAFF_ALLOWS_NPC,
                        0.0, &old_claim) == ZCONTRACT_OK);
    zaff_id old_id = f.chair;
    assert(zaff_remove_entity(&f.reg, 1001) == ZCONTRACT_OK);
    assert(zaff_release(&f.reg, old_claim) == ZCONTRACT_STALE_HANDLE);
    assert(zaff_remove_entity(&f.reg, 1001) == ZCONTRACT_NOT_FOUND);
    zaff_slot replacement = slot_make(ZAFF_SIT, 9001, f.chair_node, 0);
    assert(zaff_add(&f.reg, &replacement, &f.chair) == ZCONTRACT_OK);
    assert(f.chair != old_id);
    zaff_slot slot;
    assert(zaff_get(&f.reg, old_id, &slot) == ZCONTRACT_STALE_HANDLE);
    zaff_claim new_claim;
    assert(zaff_reserve(&f.reg, &f.chair, 1, 202, ZAFF_ALLOWS_NPC,
                        0.0, &new_claim) == ZCONTRACT_OK);
    assert(new_claim != old_claim);
    assert(zaff_release(&f.reg, old_claim) == ZCONTRACT_STALE_HANDLE);
    assert(zaff_release(&f.reg, new_claim) == ZCONTRACT_OK);
    mix(old_id); mix(f.chair); mix(old_claim); mix(new_claim);
}

enum invalid_field {
    BAD_POSITION, BAD_RADIUS, BAD_DIRECTION, BAD_VERB, BAD_COSINE,
    BAD_REACH, BAD_OCCUPANTS, BAD_REQUIREMENTS, BAD_COOLDOWN, BAD_WEIGHT, BAD_NODE
};

static void invalidate(zaff_slot *slot, enum invalid_field field)
{
    switch (field) {
    case BAD_POSITION: slot->approach_pos[0] = NAN; break;
    case BAD_RADIUS: slot->radius = INFINITY; break;
    case BAD_DIRECTION: memset(slot->approach_dir, 0, sizeof slot->approach_dir); break;
    case BAD_VERB: slot->verb = 0; break;
    case BAD_COSINE: slot->cos_half_angle = 1.01; break;
    case BAD_REACH: slot->min_y = 3.0; break;
    case BAD_OCCUPANTS: slot->max_occupants = ZAFF_MAX_OCCUPANTS + 1; break;
    case BAD_REQUIREMENTS: slot->requirements = 0; break;
    case BAD_COOLDOWN: slot->cooldown_seconds = -1.0; break;
    case BAD_WEIGHT: slot->priority_weight = NAN; break;
    case BAD_NODE: slot->node = UINT64_MAX; break;
    }
}

static void scenario_validation(void)
{
    struct fixture f;
    fixture_init(&f);
    static const enum invalid_field cases[] = {
        BAD_POSITION, BAD_RADIUS, BAD_DIRECTION, BAD_VERB, BAD_COSINE,
        BAD_REACH, BAD_OCCUPANTS, BAD_REQUIREMENTS, BAD_COOLDOWN, BAD_WEIGHT, BAD_NODE
    };
    zaff_slot original;
    assert(zaff_get(&f.reg, f.chair, &original) == ZCONTRACT_OK);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        zaff_registry reg_before = f.reg;
        unsigned char mem_before[sizeof f.registry_storage.bytes];
        memcpy(mem_before, f.registry_storage.bytes, sizeof mem_before);
        zaff_slot bad = original;
        invalidate(&bad, cases[i]);
        zaff_id out = UINT64_C(0xabcdef);
        enum zcontract_err expected = cases[i] == BAD_NODE ?
                                      ZCONTRACT_STALE_HANDLE : ZCONTRACT_INVALID_ARG;
        assert(zaff_add(&f.reg, &bad, &out) == expected);
        assert(out == UINT64_C(0xabcdef));
        assert(memcmp(&reg_before, &f.reg, sizeof f.reg) == 0);
        assert(memcmp(mem_before, f.registry_storage.bytes, sizeof mem_before) == 0);
        mix(expected);
    }
    zaff_candidate output[2], output_before[2];
    memset(output, 0xa5, sizeof output);
    memcpy(output_before, output, sizeof output);
    zaff_query_desc query = {
        .actor = {.forward = {0, 0, 0}, .capabilities = ZAFF_ALLOWS_NPC},
        .verbs = ZAFF_VERB_ANY, .max_range = 2.0
    };
    size_t count = 77;
    assert(zaff_query(&f.reg, &query, output, 2, &count) == ZCONTRACT_INVALID_ARG);
    assert(count == 77 && memcmp(output, output_before, sizeof output) == 0);
    assert(zaff_query(&f.reg, &query, output, 2, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zaff_add(&f.reg, &original, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zaff_get(&f.reg, f.chair, NULL) == ZCONTRACT_INVALID_ARG);
    zaff_registry before = f.reg;
    unsigned char storage_before[sizeof f.registry_storage.bytes];
    memcpy(storage_before, f.registry_storage.bytes, sizeof storage_before);
    zaff_claim claim = UINT64_C(0xabc);
    assert(zaff_reserve(&f.reg, &f.chair, 1, 101, ZAFF_ALLOWS_NPC,
                        NAN, &claim) == ZCONTRACT_INVALID_ARG);
    assert(claim == UINT64_C(0xabc));
    assert(zaff_step(&f.reg, NAN) == ZCONTRACT_INVALID_ARG);
    assert(zaff_step(&f.reg, -1.0) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&before, &f.reg, sizeof before) == 0);
    assert(memcmp(storage_before, f.registry_storage.bytes, sizeof storage_before) == 0);
}

int main(void)
{
    scenario_discovery();
    scenario_contention();
    scenario_expiry_cooldown();
    scenario_despawn();
    scenario_validation();
    scenario_rotated_approach();
    const uint64_t golden = UINT64_C(0xcc3726c6f10f082f);
    printf("%016" PRIx64 "\n", digest);
    assert(digest == golden);
    return 0;
}
