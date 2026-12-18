/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIFESIM_NEIGHBORHOOD_H
#define ZLIFESIM_NEIGHBORHOOD_H

#include "zlifesim/zlifesim.h"

enum {
    NEIGHBOR_COUNT = 6,
    NEIGHBOR_START = 6 * 60,
    NEIGHBOR_COMMUTE = 7 * 60,
    NEIGHBOR_NOON = 12 * 60,
    NEIGHBOR_MARKET = 16 * 60,
    NEIGHBOR_EVENING = 20 * 60,
    NEIGHBOR_END = 30 * 60,
    NEIGHBOR_CATCHUP = 6 * 60,
    NEIGHBOR_KEEPER = 6,
    NEIGHBOR_ITEM = 17,
    NEIGHBOR_STOCK = 12,
    NEIGHBOR_PRICE = 7,
    NEIGHBOR_TREASURY = 1000,
    NEIGHBOR_CASH = 20,
    NEIGHBOR_SHOP = 10,
    NEIGHBOR_PLAZA = 11,
    NEIGHBOR_ROUTE = 12
};

static inline zls_profile neighbor_profile(uint32_t id)
{
    static const zls_occupation jobs[NEIGHBOR_COUNT] = {
        ZLS_DRIVER, ZLS_MECHANIC, ZLS_CLERK, ZLS_GUARD, ZLS_RESIDENT, ZLS_SHOPKEEPER
    };

    bool keeper = id == NEIGHBOR_KEEPER;
    zls_profile profile = {
        .id = id, .home = 100 + id, .workplace = keeper ? NEIGHBOR_SHOP : 200 + id,
        .occupation = jobs[id - 1],
        .schedule_count = 8,
        .schedule = {
            {6 * 60, 0, ZLS_SLEEP},
            {NEIGHBOR_COMMUTE, 0, ZLS_LEISURE},
            {8 * 60, NEIGHBOR_ROUTE, ZLS_COMMUTE},
            {keeper ? 16 * 60 : 14 * 60, 0, ZLS_WORK},
            {17 * 60, 0, keeper ? ZLS_LEISURE : ZLS_SHOP},
            {18 * 60, 0, ZLS_LEISURE},
            {20 * 60, NEIGHBOR_PLAZA, ZLS_SOCIALIZE},
            {ZLS_DAY, 0, ZLS_SLEEP}
        },
        .energy = 900, .hunger = 50, .social = 150,
        .wallet = NEIGHBOR_CASH, .hourly_wage = 3 + id,
        .bag = { .capacity = 4 }
    };
    return profile;
}

static inline bool neighborhood_store(zls_store *store)
{
    *store = (zls_store){
        .keeper = NEIGHBOR_KEEPER, .item = NEIGHBOR_ITEM, .price = NEIGHBOR_PRICE,
        .stock = { .capacity = 4 }
    };
    return zinv_add(&store->stock, NEIGHBOR_ITEM, NEIGHBOR_STOCK, 20);
}

static inline bool neighborhood_init(zls_world *world)
{
    zls_store store;
    if (!neighborhood_store(&store)) return false;
    if (!zls_init(world, NEIGHBOR_START, NEIGHBOR_TREASURY, store)) return false;
    for (uint32_t id = NEIGHBOR_COUNT; id != 0; --id) {
        zls_profile profile = neighbor_profile(id);
        if (!zls_add(world, &profile)) return false;
    }
    return true;
}

static inline uint32_t neighborhood_goods(const zinv_bag *bag)
{
    uint32_t amount = 0;
    for (size_t i = 0; i < bag->capacity; ++i) {
        zinv_slot slot = bag->slots[i];
        if (slot.item_id == NEIGHBOR_ITEM) amount += slot.qty;
    }
    return amount;
}

#endif
