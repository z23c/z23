/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static bool resident_id(uint32_t id)
{
    return id && id != ZLS_PLAYER_ID;
}

static bool schedule_valid(const zls_profile *profile)
{
    if (!profile->schedule_count || profile->schedule_count > ZLS_SCHEDULE_CAP)
        return false;
    unsigned end = 0;
    for (size_t i = 0; i < profile->schedule_count; ++i) {
        const zls_block *block = &profile->schedule[i];
        if (block->end <= end || block->end > ZLS_DAY ||
            (unsigned)block->activity > ZLS_LEISURE)
            return false;
        if ((block->activity == ZLS_WORK || block->activity == ZLS_COMMUTE) &&
            !profile->workplace && !block->location)
            return false;
        end = block->end;
    }
    return end == ZLS_DAY;
}

static bool needs_valid(double energy, double hunger, double social)
{
    return isfinite(energy) && energy >= 0 && energy <= ZLS_NEED_MAX &&
           isfinite(hunger) && hunger >= 0 && hunger <= ZLS_NEED_MAX &&
           isfinite(social) && social >= 0 && social <= ZLS_NEED_MAX;
}

static bool bag_valid(const zinv_bag *bag)
{
    if (bag->capacity > ZINV_SLOT_LIMIT)
        return false;
    for (size_t i = 0; i < ZINV_SLOT_LIMIT; ++i) {
        const zinv_slot *slot = &bag->slots[i];
        if (i >= bag->capacity || !slot->qty) {
            if (slot->item_id || slot->qty || slot->max_stack)
                return false;
        } else if (!slot->item_id || slot->qty > slot->max_stack) {
            return false;
        }
    }
    return true;
}

static bool store_valid(const zls_store *store)
{
    if (!bag_valid(&store->stock))
        return false;
    if (!store->keeper)
        return !store->item && !store->price && !store->stock.capacity;
    return resident_id(store->keeper) && store->item && store->price > 0;
}

static bool profile_valid(const zls_profile *profile)
{
    return resident_id(profile->id) && profile->home &&
           (unsigned)profile->occupation <= ZLS_RESIDENT &&
           profile->wallet >= 0 && profile->hourly_wage >= 0 &&
           needs_valid(profile->energy, profile->hunger, profile->social) &&
           schedule_valid(profile) && bag_valid(&profile->bag);
}

const zls_resident *zls_find(const zls_world *world, uint32_t id)
{
    if (!world || !resident_id(id) || world->count > ZLS_RESIDENT_CAP)
        return NULL;
    for (size_t i = 0; i < world->count; ++i)
        if (world->residents[i].profile.id == id)
            return &world->residents[i];
    return NULL;
}

zls_resident *zls_find_mut(zls_world *world, uint32_t id)
{
    const zls_resident *found = zls_find(world, id);
    return found ? &world->residents[found - world->residents] : NULL;
}

zls_block zls_block_at(const zls_profile *profile, uint16_t minute)
{
    for (size_t i = 0; i < profile->schedule_count; ++i)
        if (minute < profile->schedule[i].end)
            return profile->schedule[i];
    return (zls_block){0};
}

bool zls_schedule_at(const zls_profile *profile, uint16_t minute, zls_block *out)
{
    if (!profile || !out || minute >= ZLS_DAY || !schedule_valid(profile))
        return false;
    *out = zls_block_at(profile, minute);
    return true;
}

bool zls_known_other(const zls_world *world, uint32_t id, uint32_t other)
{
    return other != id && (other == ZLS_PLAYER_ID || zls_find(world, other));
}

static bool relations_valid(const zls_world *world, const zls_resident *resident)
{
    if (resident->relation_count > ZLS_RELATION_CAP)
        return false;
    for (size_t i = 0; i < resident->relation_count; ++i) {
        zls_relation relation = resident->relations[i];
        if (!zls_known_other(world, resident->profile.id, relation.other) ||
            relation.affinity < -100 || relation.affinity > 100)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (resident->relations[j].other == relation.other)
                return false;
    }
    return true;
}

static bool memories_valid(const zls_world *world, const zls_resident *resident)
{
    if (resident->memory_count > ZLS_MEMORY_CAP || resident->memory_head >= ZLS_MEMORY_CAP)
        return false;
    uint64_t previous = 0;
    for (size_t i = 0; i < resident->memory_count; ++i) {
        const zls_memory *memory = zls_memory_at(resident, i);
        if (memory->minute < previous || memory->minute > world->minute ||
            (unsigned)memory->kind > ZLS_FAVOR ||
            !memory->importance || memory->importance > 100)
            return false;
        if ((memory->other || memory->kind != ZLS_WITNESSED) &&
            !zls_known_other(world, resident->profile.id, memory->other))
            return false;
        previous = memory->minute;
    }
    return true;
}

static bool residence_valid(const zls_world *world, const zls_resident *resident)
{
    return profile_valid(&resident->profile) && resident->location &&
           (unsigned)resident->activity <= ZLS_LEISURE && resident->work_minutes < 60 &&
           (resident->purchased_day == ZLS_NEVER ||
            resident->purchased_day <= world->minute / ZLS_DAY) &&
           relations_valid(world, resident) && memories_valid(world, resident);
}

static bool keeper_valid(const zls_world *world, bool complete)
{
    if (!world->store.keeper)
        return true;
    const zls_resident *keeper = zls_find(world, world->store.keeper);
    if (!keeper)
        return !complete;
    return keeper->profile.occupation == ZLS_SHOPKEEPER && keeper->profile.workplace;
}

bool zls_world_valid(const zls_world *world, bool complete)
{
    if (!world || world->count > ZLS_RESIDENT_CAP || world->minute == ZLS_NEVER ||
        world->treasury < 0 || !store_valid(&world->store) || !keeper_valid(world, complete))
        return false;
    uint32_t previous = 0;
    int64_t remaining = INT64_MAX - world->treasury;
    for (size_t i = 0; i < world->count; ++i) {
        const zls_resident *resident = &world->residents[i];
        if (resident->profile.id <= previous || !residence_valid(world, resident) ||
            resident->profile.wallet > remaining)
            return false;
        remaining -= resident->profile.wallet;
        previous = resident->profile.id;
    }
    return true;
}

bool zls_init(zls_world *world, uint64_t minute, int64_t treasury, zls_store store)
{
    if (!world || minute == ZLS_NEVER || treasury < 0 || !store_valid(&store))
        return false;
    *world = (zls_world){.minute = minute, .treasury = treasury, .store = store};
    return true;
}

static bool can_add(const zls_world *world, const zls_profile *profile)
{
    if (!profile || !zls_world_valid(world, false) || !profile_valid(profile) ||
        world->count == ZLS_RESIDENT_CAP || zls_find(world, profile->id))
        return false;
    if (profile->id == world->store.keeper &&
        (profile->occupation != ZLS_SHOPKEEPER || !profile->workplace))
        return false;
    int64_t remaining = INT64_MAX - world->treasury;
    for (size_t i = 0; i < world->count; ++i)
        remaining -= world->residents[i].profile.wallet;
    return profile->wallet <= remaining;
}

bool zls_add(zls_world *world, const zls_profile *profile)
{
    if (!can_add(world, profile))
        return false;
    zls_resident resident = {.profile = *profile, .purchased_day = ZLS_NEVER};
    size_t i = world->count;
    while (i && world->residents[i - 1].profile.id > resident.profile.id) {
        world->residents[i] = world->residents[i - 1];
        --i;
    }
    world->residents[i] = resident;
    ++world->count;
    zls_project(world);
    return true;
}

bool zls_set_needs(zls_world *world, uint32_t id, double energy, double hunger,
                   double social)
{
    if (!needs_valid(energy, hunger, social) || !zls_world_valid(world, false))
        return false;
    zls_resident *resident = zls_find_mut(world, id);
    if (!resident)
        return false;
    resident->profile.energy = (uint16_t)energy;
    resident->profile.hunger = (uint16_t)hunger;
    resident->profile.social = (uint16_t)social;
    zls_project(world);
    return true;
}
