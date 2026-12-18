/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include "zbehavior/zbehavior.h"
#include "zeconomy/zeconomy.h"

static zls_activity choose_activity(zls_activity planned, const zls_profile *profile,
                                   bool shop)
{
    if (planned == ZLS_SLEEP)
        return planned;
    if (planned == ZLS_SHOP && !shop)
        planned = ZLS_LEISURE;
    const struct zutil_consideration scores[] = {
        {1, 0, 2, 10000},
        {80 - (int32_t)profile->energy, 0, 40, 10000},
        {(int32_t)profile->hunger - 700, 0, 100, 10000},
        {(int32_t)profile->social - 850, 0, 100, 10000}
    };
    const struct zutil_action actions[] = {
        {&scores[0], 1},
        {&scores[1], 1},
        {&scores[2], shop && planned == ZLS_LEISURE},
        {&scores[3], planned == ZLS_LEISURE}
    };
    const struct zutil_choice choice = zutil_select_best(actions, 4);
    const zls_activity activities[] = {planned, ZLS_SLEEP, ZLS_SHOP, ZLS_SOCIALIZE};
    return activities[choice.index];
}

static uint32_t location_for(zls_block block, const zls_profile *profile,
                             zls_activity activity, uint32_t store_location)
{
    if (activity == ZLS_SHOP)
        return store_location;
    if (activity == block.activity && block.location)
        return block.location;
    if (activity == ZLS_WORK || activity == ZLS_COMMUTE)
        return profile->workplace;
    return profile->home;
}

static void project_one(const zls_world *world, zls_resident *resident,
                        bool open, uint32_t store_location)
{
    const zls_profile *profile = &resident->profile;
    const bool shop = open && profile->id != world->store.keeper &&
                      resident->purchased_day != world->minute / ZLS_DAY;
    zls_block block = zls_block_at(profile, (uint16_t)(world->minute % ZLS_DAY));
    resident->activity = choose_activity(block.activity, profile, shop);
    resident->location = location_for(block, profile, resident->activity, store_location);
}

void zls_project(zls_world *world)
{
    zls_resident *keeper = zls_find_mut(world, world->store.keeper);
    if (keeper)
        project_one(world, keeper, false, 0);
    bool open = keeper && keeper->activity == ZLS_WORK &&
                keeper->location == keeper->profile.workplace;
    uint32_t location = open ? keeper->location : 0;
    for (size_t i = 0; i < world->count; ++i)
        if (&world->residents[i] != keeper)
            project_one(world, &world->residents[i], open, location);
}

static bool match_trade(uint32_t buyer, uint32_t seller, uint64_t price,
                        struct zec_fill *fill)
{
    struct zec_order slots[2];
    struct zec_book book;
    uint32_t fills;
    uint64_t remaining;
    return zec_book_init(&book, slots, 2) &&
           zec_book_place(&book, 1, seller, ZEC_SELL, price, 1,
                          fill, 1, &fills, &remaining) && fills == 0 && remaining == 1 &&
           zec_book_place(&book, 2, buyer, ZEC_BUY, price, 1,
                          fill, 1, &fills, &remaining) && fills == 1 && remaining == 0;
}

static void shop(zls_world *world, zls_resident *buyer, zls_resident *keeper)
{
    zls_profile *customer = &buyer->profile;
    zls_profile *seller = &keeper->profile;
    if (customer->wallet < world->store.price)
        return;
    struct zec_fill fill;
    if (!match_trade(customer->id, seller->id, (uint64_t)world->store.price, &fill) ||
        !zinv_transfer(&world->store.stock, &customer->bag,
                       world->store.item, (uint32_t)fill.exec_qty))
        return;
    int64_t cost = (int64_t)(fill.exec_price * fill.exec_qty);
    customer->wallet -= cost;
    seller->wallet += cost;
    buyer->purchased_day = world->minute / ZLS_DAY;
    customer->hunger = customer->hunger > 350 ? customer->hunger - 350 : 0;
    zls_memory memory = {.kind = ZLS_TRADE, .detail = world->store.item,
                         .importance = 35, .other = fill.seller_id};
    zls_record(world, buyer, memory, true);
    memory.other = fill.buyer_id;
    zls_record(world, keeper, memory, true);
}

static void work(zls_world *world, zls_resident *resident)
{
    if (++resident->work_minutes < 60)
        return;
    resident->work_minutes = 0;
    int64_t wage = resident->profile.hourly_wage;
    if (world->treasury >= wage) {
        world->treasury -= wage;
        resident->profile.wallet += wage;
    }
}

static uint16_t limit_need(int value)
{
    if (value < 0)
        return 0;
    if (value > ZLS_NEED_MAX)
        return ZLS_NEED_MAX;
    return (uint16_t)value;
}

static void use_minute(zls_world *world, zls_resident *resident, zls_resident *keeper)
{
    zls_profile *profile = &resident->profile;
    int energy = resident->activity == ZLS_SLEEP ? 3 : -(world->minute % 2 == 0);
    profile->energy = limit_need(profile->energy + energy);
    profile->hunger = limit_need(profile->hunger + (world->minute % 3 == 0));
    profile->social = limit_need(profile->social + (world->minute % 4 == 0));
    if (resident->activity == ZLS_WORK)
        work(world, resident);
    if (resident->activity == ZLS_SHOP)
        shop(world, resident, keeper);
}

static void socialize(zls_world *world)
{
    for (size_t i = 0; i < world->count; ++i) {
        zls_resident *first = &world->residents[i];
        if (first->activity != ZLS_SOCIALIZE)
            continue;
        for (size_t j = i + 1; j < world->count; ++j) {
            zls_resident *second = &world->residents[j];
            if (second->activity != ZLS_SOCIALIZE || first->location != second->location)
                continue;
            if (zls_talk_pair(world, first, second)) {
                first->profile.social = limit_need(first->profile.social - 30);
                second->profile.social = limit_need(second->profile.social - 30);
            }
        }
    }
}

static void step(zls_world *world)
{
    zls_resident *keeper = zls_find_mut(world, world->store.keeper);
    for (size_t i = 0; i < world->count; ++i)
        use_minute(world, &world->residents[i], keeper);
    if (world->minute % 60 == 0)
        socialize(world);
    ++world->minute;
    if (world->minute % ZLS_DAY == 0)
        for (size_t i = 0; i < world->count; ++i)
            zls_decay(&world->residents[i]);
    zls_project(world);
}

bool zls_advance_minutes(zls_world *world, uint32_t minutes)
{
    if (!minutes || minutes > ZLS_ADVANCE_CAP || !zls_world_valid(world, true) ||
        minutes >= ZLS_NEVER - world->minute)
        return false;
    zls_project(world);
    for (uint32_t i = 0; i < minutes; ++i)
        step(world);
    return true;
}
