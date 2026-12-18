/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "../app/neighborhood.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "validation.h"

static void work_and_market(const zls_world *world, unsigned hours, bool all_shopped)
{
    int64_t initial_money = NEIGHBOR_TREASURY + NEIGHBOR_COUNT * NEIGHBOR_CASH;
    int64_t money = world->treasury;
    int64_t wages_paid = 0;
    uint32_t stock = neighborhood_goods(&world->store.stock);
    uint32_t total_goods = stock;
    assert(stock == (all_shopped ? NEIGHBOR_STOCK - (NEIGHBOR_COUNT - 1) : NEIGHBOR_STOCK));
    for (uint32_t i = 0; i < NEIGHBOR_COUNT; ++i) {
        const zls_resident *r = &world->residents[i];
        uint32_t id = i + 1;
        bool keeper = id == NEIGHBOR_KEEPER;
        unsigned worked = hours;
        if (hours == 8 && !keeper) worked = 6;
        int64_t wages = (3 + id) * worked;
        int64_t cash = NEIGHBOR_CASH + wages;
        uint32_t goods = 0;
        if (all_shopped) {
            cash += keeper ? (NEIGHBOR_COUNT - 1) * NEIGHBOR_PRICE : -NEIGHBOR_PRICE;
            goods = keeper ? 0 : 1;
            if (!keeper) assert(r->purchased_day == 0);
        }
        assert(r->profile.id == id);
        assert(r->profile.wallet == cash);
        uint32_t held = neighborhood_goods(&r->profile.bag);
        assert(held == goods);
        wages_paid += wages;
        money += r->profile.wallet;
        total_goods += held;
    }
    assert(money == initial_money);
    assert(world->treasury == NEIGHBOR_TREASURY - wages_paid);
    assert(total_goods == NEIGHBOR_STOCK);
}

static bool has_memory(const zls_resident *r, zls_memory_kind kind, uint32_t other,
                       uint64_t minute)
{
    for (size_t i = 0; i < r->memory_count; ++i) {
        const zls_memory *m = zls_memory_at(r, i);
        if (m && m->kind == kind && m->other == other && m->minute == minute)
            return kind != ZLS_TRADE || m->detail == NEIGHBOR_ITEM;
    }
    return false;
}

static void trade_memories(const zls_world *world)
{
    const zls_resident *keeper = zls_find(world, NEIGHBOR_KEEPER);
    for (uint32_t id = 1; id < NEIGHBOR_KEEPER; ++id) {
        const zls_resident *buyer = zls_find(world, id);
        assert(has_memory(buyer, ZLS_TRADE, NEIGHBOR_KEEPER, 14 * 60));
        assert(has_memory(keeper, ZLS_TRADE, id, 14 * 60));
    }
}

static void social_state(const zls_world *world, int affinity)
{
    for (size_t i = 0; i < NEIGHBOR_COUNT; ++i) {
        const zls_resident *r = &world->residents[i];
        assert(r->relation_count == NEIGHBOR_COUNT - 1);
        for (size_t j = 0; j < r->relation_count; ++j) {
            const zls_relation *rel = &r->relations[j];
            assert(rel->other != r->profile.id);
            assert(rel->affinity == affinity);
            if (r->profile.id != NEIGHBOR_KEEPER)
                assert(has_memory(r, ZLS_CONVERSATION, rel->other, 18 * 60));
            assert(has_memory(r, ZLS_CONVERSATION, rel->other, 19 * 60));
        }
        assert(zls_memory_at(r, r->memory_count) == NULL);
    }
}

static void one_day(zls_world *world)
{
    assert(neighborhood_init(world));
    assert(world->count == NEIGHBOR_COUNT && world->minute == NEIGHBOR_START);
    work_and_market(world, 0, false);
    assert(zls_advance_minutes(world, NEIGHBOR_COMMUTE - NEIGHBOR_START));
    const zls_resident *ada = zls_find(world, 1);
    assert(ada->activity == ZLS_COMMUTE && ada->location == NEIGHBOR_ROUTE);
    assert(zls_advance_minutes(world, NEIGHBOR_NOON - NEIGHBOR_COMMUTE));
    assert(world->minute == NEIGHBOR_NOON);
    work_and_market(world, 4, false);
    assert(zls_advance_minutes(world, NEIGHBOR_MARKET - NEIGHBOR_NOON));
    work_and_market(world, 8, true);
    trade_memories(world);
    assert(zls_advance_minutes(world, NEIGHBOR_EVENING - NEIGHBOR_MARKET));
    assert(ada->activity == ZLS_SLEEP && ada->location == ada->profile.home);
    social_state(world, 10);
    assert(zls_advance_minutes(world, NEIGHBOR_END - NEIGHBOR_EVENING));
    assert(world->minute == NEIGHBOR_END);
    work_and_market(world, 8, true);
    social_state(world, 9);
}

static void replay_and_continuation(void)
{
    zls_world catchup, reference, reloaded = {0};
    uint8_t image[ZLS_SAVE_CAP];
    assert(neighborhood_init(&catchup));
    assert(zls_advance_minutes(&catchup, 14 * 60 - NEIGHBOR_START));
    reference = catchup;
    size_t size = zls_save(&catchup, image, sizeof image);
    assert(size && zls_load(&reloaded, image, size));
    assert_same_world(&reference, &reloaded);

    /* Catch up through the market and both rounds of plaza conversations. */
    assert(zls_advance_minutes(&catchup, NEIGHBOR_CATCHUP));
    for (unsigned i = 0; i < NEIGHBOR_CATCHUP; ++i)
        assert(zls_advance_minutes(&reference, 1));
    assert_same_world(&reference, &catchup);
    assert(zls_advance_minutes(&reloaded, 180));
    assert(zls_advance_minutes(&reloaded, NEIGHBOR_CATCHUP - 180));
    assert_same_world(&reference, &reloaded);
}

static void blocked_purchases(void)
{
    const uint32_t first_purchase = 14 * 60;
    zls_store store;
    zls_world world;
    assert(neighborhood_store(&store));
    assert(zls_init(&world, first_purchase, NEIGHBOR_TREASURY, store));
    for (uint32_t id = 1; id <= NEIGHBOR_COUNT; ++id) {
        zls_profile p = neighbor_profile(id);
        if (id == 1) p.wallet = 0;
        if (id == 2) p.bag.capacity = 0;
        assert(zls_add(&world, &p));
    }
    assert(zls_advance_minutes(&world, 1));
    const zls_resident *broke = zls_find(&world, 1);
    const zls_resident *no_space = zls_find(&world, 2);
    const zls_resident *keeper = zls_find(&world, NEIGHBOR_KEEPER);
    assert(broke->profile.wallet == 0 && broke->purchased_day == ZLS_NEVER);
    assert(no_space->profile.wallet == NEIGHBOR_CASH && no_space->purchased_day == ZLS_NEVER);
    assert(neighborhood_goods(&broke->profile.bag) == 0);
    assert(neighborhood_goods(&no_space->profile.bag) == 0);
    assert(neighborhood_goods(&keeper->profile.bag) == 0);
    assert(neighborhood_goods(&world.store.stock) == NEIGHBOR_STOCK - 3);
    assert(keeper->profile.wallet == NEIGHBOR_CASH + 3 * NEIGHBOR_PRICE);
}

static void needs_projection(void)
{
    zls_world world;
    zls_store store;
    zls_profile shopper = neighbor_profile(1), keeper = neighbor_profile(NEIGHBOR_KEEPER);
    shopper.schedule[3].activity = ZLS_LEISURE;
    assert(neighborhood_store(&store));
    assert(zls_init(&world, NEIGHBOR_NOON, NEIGHBOR_TREASURY, store));
    assert(zls_add(&world, &keeper) && zls_add(&world, &shopper));
    const zls_resident *r = zls_find(&world, 1);
    assert(r->activity == ZLS_LEISURE && r->location == shopper.home);
    assert(zls_set_needs(&world, 1, 30, 50, 150));
    assert(r->activity == ZLS_SLEEP && r->location == shopper.home);
    assert(zls_set_needs(&world, 1, 900, 850, 150));
    assert(r->activity == ZLS_SHOP && r->location == NEIGHBOR_SHOP);
    assert(zls_advance_minutes(&world, 1));
    assert(neighborhood_goods(&r->profile.bag) == 1);
    assert(r->profile.wallet == NEIGHBOR_CASH - NEIGHBOR_PRICE);
    assert(r->purchased_day == 0);
}

static void closed_shop(void)
{
    zls_world world;
    zls_store store;
    zls_profile shopper = neighbor_profile(1), keeper = neighbor_profile(NEIGHBOR_KEEPER);
    assert(neighborhood_store(&store));
    assert(zls_init(&world, NEIGHBOR_MARKET, NEIGHBOR_TREASURY, store));
    assert(zls_add(&world, &keeper) && zls_add(&world, &shopper));
    const zls_resident *r = zls_find(&world, 1);
    assert(r->activity == ZLS_LEISURE && r->location == shopper.home);
    assert(zls_set_needs(&world, 1, 900, 850, 150));
    assert(r->activity == ZLS_LEISURE && r->location == shopper.home);
    assert(zls_advance_minutes(&world, 1));
    assert(r->purchased_day == ZLS_NEVER && r->profile.wallet == NEIGHBOR_CASH);
    assert(neighborhood_goods(&world.store.stock) == NEIGHBOR_STOCK);
}

static size_t snapshot_checks(const zls_world *world, uint8_t image[ZLS_SAVE_CAP])
{
    uint8_t damaged[ZLS_SAVE_CAP];
    zls_world restored = {0};
    size_t size = zls_save(world, image, ZLS_SAVE_CAP);
    assert(size > 1 && size < ZLS_SAVE_CAP);
    assert(zls_save(world, damaged, size - 1) == 0);
    assert(zls_load(&restored, image, size));
    assert_same_world(world, &restored);
    assert(!zls_load(&restored, image, size - 1));
    memcpy(damaged, image, size);
    damaged[size / 2] ^= 0x80;
    assert(!zls_load(&restored, damaged, size));
    assert_same_world(world, &restored);
    return size;
}

typedef struct {
    zls_journal disk;
    size_t remaining;
} journal_medium;

static bool limited_write(void *context, unsigned bank, size_t offset,
                          const uint8_t *data, size_t size)
{
    journal_medium *medium = context;
    assert(bank < 4);
    uint8_t *out = bank < 2 ? medium->disk.image[bank] : medium->disk.head.bank[bank - 2];
    size_t capacity = bank < 2 ? ZLS_SAVE_CAP : ZPERS_BANK;
    assert(offset <= capacity && size <= capacity - offset);
    size_t copied = size < medium->remaining ? size : medium->remaining;
    memcpy(out + offset, data, copied);
    medium->remaining -= copied;
    return copied == size;
}

static void interrupted_checkpoint(const zls_world *later)
{
    zls_world start, restored = {0};
    zls_journal journal = {0};
    uint8_t image[ZLS_SAVE_CAP];
    assert(neighborhood_init(&start));
    assert(!zls_restore(&restored, &journal));
    assert(zls_checkpoint(&journal, &start, NULL, NULL));
    size_t size = zls_save(later, image, sizeof image);
    assert(size > 11);
    const size_t budgets[] = {11, size + 1};
    journal_medium medium = {0};
    for (size_t i = 0; i < sizeof budgets / sizeof budgets[0]; ++i) {
        medium.disk = journal;
        medium.remaining = budgets[i];
        assert(!zls_checkpoint(&journal, later, limited_write, &medium));
        assert(medium.remaining == 0);
        journal = medium.disk;
        assert(zls_restore(&restored, &journal));
        assert_same_world(&start, &restored);
    }
    medium.remaining = SIZE_MAX;
    assert(zls_checkpoint(&journal, later, limited_write, &medium));
    memset(&restored, 0, sizeof restored);
    assert(zls_restore(&restored, &medium.disk));
    assert_same_world(later, &restored);
}

int main(void)
{
    zls_world world;
    uint8_t image[ZLS_SAVE_CAP];
    schedule_boundaries();
    invalid_profiles();
    invalid_events();
    time_bounds();
    invalid_money();
    explicit_events();
    resident_capacity();
    relationship_capacity();
    blocked_purchases();
    needs_projection();
    closed_shop();
    replay_and_continuation();
    one_day(&world);
    interrupted_checkpoint(&world);
    size_t size = snapshot_checks(&world, image);
    uint64_t digest = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i)
        digest = (digest ^ image[i]) * UINT64_C(1099511628211);
    assert(digest == UINT64_C(0x02215ac3981b0d24));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
