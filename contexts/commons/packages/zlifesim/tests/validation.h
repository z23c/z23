/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIFESIM_TEST_VALIDATION_H
#define ZLIFESIM_TEST_VALIDATION_H

#include "../app/neighborhood.h"

#include <assert.h>
#include <math.h>
#include <string.h>

static void assert_same_world(const zls_world *left, const zls_world *right)
{
    uint8_t left_image[ZLS_SAVE_CAP], right_image[ZLS_SAVE_CAP];
    size_t size = zls_save(left, left_image, sizeof left_image);
    assert(size != 0);
    assert(zls_save(right, right_image, sizeof right_image) == size);
    assert(memcmp(left_image, right_image, size) == 0);
}

static void schedule_boundaries(void)
{
    zls_profile p = neighbor_profile(1);
    zls_block block;
    assert(zls_schedule_at(&p, 6 * 60 - 1, &block) && block.activity == ZLS_SLEEP);
    assert(zls_schedule_at(&p, 6 * 60, &block) && block.activity == ZLS_LEISURE);
    assert(zls_schedule_at(&p, 7 * 60, &block) && block.activity == ZLS_COMMUTE);
    assert(zls_schedule_at(&p, 8 * 60, &block) && block.activity == ZLS_WORK);
    assert(zls_schedule_at(&p, 14 * 60, &block) && block.activity == ZLS_SHOP);
    assert(zls_schedule_at(&p, ZLS_DAY - 1, &block) && block.activity == ZLS_SLEEP);
    assert(!zls_schedule_at(&p, ZLS_DAY, &block));
    assert(!zls_schedule_at(&p, 0, NULL));
}

static void invalid_profiles(void)
{
    zls_world world, original;
    assert(neighborhood_init(&world));
    original = world;
    zls_profile p = neighbor_profile(1);
    assert(!zls_add(&world, &p));
    p.id = 0;
    assert(!zls_add(&world, &p));
    p.id = ZLS_PLAYER_ID;
    assert(!zls_add(&world, &p));
    p.id = 90;
    p.schedule[1].end = p.schedule[0].end;
    assert(!zls_add(&world, &p));
    p = neighbor_profile(1);
    p.id = 90;
    p.schedule[p.schedule_count - 1].end = ZLS_DAY - 1;
    assert(!zls_add(&world, &p));
    p = neighbor_profile(1);
    p.id = 90;
    p.bag.capacity = ZINV_SLOT_LIMIT + 1;
    assert(!zls_add(&world, &p));
    p.bag.capacity = 1;
    p.bag.slots[0] = (zinv_slot){ NEIGHBOR_ITEM, 2, 1 };
    assert(!zls_add(&world, &p));
    assert_same_world(&original, &world);
}

static void invalid_events(void)
{
    zls_world world, original;
    assert(neighborhood_init(&world));
    original = world;
    assert(!zls_find(&world, 500));
    assert(!zls_advance_minutes(&world, 0));
    assert(!zls_advance_minutes(&world, ZLS_ADVANCE_CAP + 1));
    assert(!zls_set_needs(&world, 500, 100, 100, 100));
    assert(!zls_set_needs(&world, 1, NAN, 100, 100));
    assert(!zls_set_needs(&world, 1, 100, INFINITY, 100));
    assert(!zls_set_needs(&world, 1, 100, 100, -1));
    assert(!zls_set_needs(&world, 1, ZLS_NEED_MAX + 1, 100, 100));
    assert(!zls_interact(&world, 1, 500, 5));
    assert(!zls_interact(&world, 1, 1, 5));
    assert(!zls_interact(&world, 1, 2, 5)); /* Different homes. */
    assert(!zls_remember(&world, 1, 500, ZLS_WITNESSED, 1, 10));
    assert(!zls_remember(&world, 1, 0, ZLS_FAVOR, 1, 10));
    assert(!zls_remember(&world, 1, 0, ZLS_WITNESSED, 1, 0));
    assert_same_world(&original, &world);
}

static void time_bounds(void)
{
    zls_world world;
    zls_store none = {0};
    assert(!zls_init(&world, ZLS_NEVER, 0, none));
    assert(zls_init(&world, ZLS_NEVER - 2, 0, none));
    assert(zls_advance_minutes(&world, 1));
    assert(world.minute == ZLS_NEVER - 1);
    assert(!zls_advance_minutes(&world, 1));
    assert(world.minute == ZLS_NEVER - 1);
}

static void invalid_money(void)
{
    zls_world world;
    zls_store none = {0};
    assert(!zls_init(&world, 0, -1, none));
    assert(zls_init(&world, 0, INT64_MAX - NEIGHBOR_CASH, none));
    zls_profile profile = neighbor_profile(1);
    profile.wallet = -1;
    assert(!zls_add(&world, &profile));
    profile.wallet = NEIGHBOR_CASH;
    profile.hourly_wage = -1;
    assert(!zls_add(&world, &profile));
    profile.hourly_wage = 4;
    assert(zls_add(&world, &profile));
    profile.id = 2;
    profile.wallet = 1;
    assert(!zls_add(&world, &profile));
    assert(world.count == 1);
}

static void explicit_events(void)
{
    zls_world world, full;
    assert(neighborhood_init(&world));
    assert(zls_interact(&world, 1, ZLS_PLAYER_ID, 12));
    const zls_resident *r = zls_find(&world, 1);
    assert(r->dialogue_flags != 0 && r->relation_count == 1);
    assert(r->relations[0].other == ZLS_PLAYER_ID && r->relations[0].affinity == 12);
    const zls_memory *memory = zls_memory_at(r, 0);
    assert(memory && memory->kind == ZLS_CONVERSATION && memory->other == ZLS_PLAYER_ID);
    assert(memory->minute == NEIGHBOR_START);
    assert(zls_interact(&world, 1, ZLS_PLAYER_ID, 100));
    assert(r->relations[0].affinity == 100);
    for (uint32_t i = r->memory_count; i < ZLS_MEMORY_CAP; ++i)
        assert(zls_remember(&world, 1, 0, ZLS_WITNESSED, i, 10));
    assert(r->memory_count == ZLS_MEMORY_CAP);
    full = world;
    assert(!zls_remember(&world, 1, 0, ZLS_WITNESSED, 100, 10));
    assert(!zls_interact(&world, 1, ZLS_PLAYER_ID, 13));
    assert_same_world(&full, &world);
}

static void resident_capacity(void)
{
    zls_world world;
    assert(neighborhood_init(&world));
    zls_profile p = neighbor_profile(1);
    for (uint32_t id = NEIGHBOR_COUNT + 1; id <= ZLS_RESIDENT_CAP; ++id) {
        p.id = id;
        assert(zls_add(&world, &p));
    }
    zls_world full = world;
    p.id = ZLS_RESIDENT_CAP + 1;
    assert(!zls_add(&world, &p));
    assert_same_world(&full, &world);
}

static void relationship_capacity(void)
{
    zls_world world;
    uint32_t last = ZLS_RELATION_CAP + 2;
    assert(zls_init(&world, 18 * 60, 0, (zls_store){0}));
    for (uint32_t id = 1; id <= last; ++id) {
        zls_profile p = neighbor_profile(1);
        p.id = id;
        if (id != 1 && id != last) p.schedule[6].activity = ZLS_LEISURE;
        assert(zls_add(&world, &p));
    }
    for (uint32_t id = 2; id < last; ++id)
        assert(zls_interact(&world, 1, id, 5));
    const zls_resident *full = zls_find(&world, 1);
    assert(full->relation_count == ZLS_RELATION_CAP);
    assert(!zls_interact(&world, 1, last, 5));
    assert(zls_advance_minutes(&world, 1));
    assert(full->relation_count == ZLS_RELATION_CAP);
    assert(full->memory_count == ZLS_RELATION_CAP);
    assert(zls_find(&world, last)->relation_count == 0);
}

#endif
