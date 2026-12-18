/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zbusiness/zbusiness.h"
#include "zcontract/zcontract.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define HOUR 3600u

static zbiz_shop shop(uint32_t id, zbiz_kind kind, uint32_t open, uint32_t close)
{
    return (zbiz_shop){
        .business_id = id, .kind = kind, .open_sec = open, .close_sec = close,
        .day_mask = ZBIZ_ALL_DAYS, .min_staff = 1, .max_customers = 1,
        .active_staff = 1, .cash_cents = 2000, .item_count = 1,
        .items = {{.item_id = 7, .stock = 10, .max_stock = 10, .reorder_point = 2,
                   .base_price_cents = 100, .wholesale_cents = 40}}
    };
}

static void record(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (size_t i = 0; i < sizeof bytes; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void staffed_hours(struct zcontract_digest *digest)
{
    zbiz_shop shops[] = {
        shop(10, ZBIZ_CAFE, 7 * HOUR, 17 * HOUR),
        shop(20, ZBIZ_ENTERTAINMENT, 14 * HOUR, 2 * HOUR),
        shop(30, ZBIZ_GARAGE, 8 * HOUR, 18 * HOUR)
    };
    shops[0].active_staff = 0;
    shops[1].day_mask = 1;
    zbiz_world world;
    assert(zbiz_init(&world, shops, 3, 7.5 * HOUR, HOUR));
    assert(zbiz_get_status(&world, 10) == ZBIZ_CLOSED_UNSTAFFED);
    record(digest, zbiz_get_status(&world, 10));
    int64_t buyer = 1000;
    zbiz_sale sale = {0};
    assert(!zbiz_buy(&world, 10, 7, 2, &buyer, &sale));
    assert(buyer == 1000 && sale.qty == 0 && shops[0].items[0].stock == 10);

    assert(zbiz_set_staff(&world, 10, 1));
    assert(zbiz_get_status(&world, 10) == ZBIZ_OPEN);
    assert(zbiz_admit(&world, 10));
    assert(!zbiz_admit(&world, 10));
    assert(shops[0].active_customers == 1);
    int64_t paid = 0;
    for (uint32_t qty = 1; qty <= 2; ++qty) {
        int64_t price;
        assert(zbiz_price(&world, 10, 7, &price));
        assert(zbiz_buy(&world, 10, 7, qty, &buyer, &sale));
        assert(sale.qty == qty && sale.item_id == 7 && sale.business_id == 10);
        assert(sale.time_sec == world.now_sec && sale.unit_price_cents == price);
        assert(sale.total_cents == price * qty);
        paid += sale.total_cents;
        record(digest, (uint64_t)sale.total_cents);
    }
    assert(paid == 226 && shops[0].revenue_cents == paid && shops[0].cash_cents == 2000 + paid);
    assert(buyer == 1000 - paid && shops[0].items[0].stock == 7);
    assert(shops[0].items[0].units_sold == 3);
    assert(zbiz_set_staff(&world, 10, 0));
    assert(zbiz_get_status(&world, 10) == ZBIZ_CLOSED_UNSTAFFED);
    assert(zbiz_depart(&world, 10));
    assert(!zbiz_depart(&world, 10));

    assert(zbiz_step(&world, 17.5 * HOUR));
    assert(zbiz_get_status(&world, 20) == ZBIZ_OPEN);
    assert(zbiz_get_status(&world, 10) == ZBIZ_CLOSED);
    assert(zbiz_get_status(&world, 30) == ZBIZ_CLOSED);
    uint32_t found = 0;
    assert(zbiz_find_open(&world, ZBIZ_ENTERTAINMENT, 7, 1, (zbiz_xz){0}, &found));
    assert(found == 20);
    record(digest, found);
    assert(zbiz_step(&world, HOUR));
    assert(zbiz_get_status(&world, 20) == ZBIZ_CLOSED);
    assert(zbiz_step(&world, 12 * HOUR));
    assert(zbiz_get_status(&world, 20) == ZBIZ_CLOSED);
}

static void sunday_wrap(struct zcontract_digest *digest)
{
    zbiz_shop late = shop(1, ZBIZ_CAFE, 14 * HOUR, 2 * HOUR);
    late.day_mask = 1u << 6;
    zbiz_world world;
    assert(zbiz_init(&world, &late, 1, HOUR, HOUR));
    zbiz_status status = zbiz_get_status(&world, 1);
    assert(status == ZBIZ_OPEN);
    record(digest, status);
    late.day_mask = 1u;
    assert(zbiz_get_status(&world, 1) == ZBIZ_CLOSED);
}

static void pricing_bounds(struct zcontract_digest *digest)
{
    zbiz_shop grocery = shop(1, ZBIZ_GROCERY, 0, 0);
    zbiz_item *item = &grocery.items[0];
    zbiz_world world;
    assert(zbiz_init(&world, &grocery, 1, 0, HOUR));
    const struct { uint32_t stock; double recent; int64_t cents; } cases[] = {
        {10, 0, 70}, {10, 1, 73}, {9, 1, 78}, {1, 9, 142}, {0, 10, 150}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        item->stock = cases[i].stock;
        item->recent_units = cases[i].recent;
        int64_t cents = -1;
        assert(zbiz_price(&world, 1, 7, &cents) && cents == cases[i].cents);
        record(digest, (uint64_t)cents);
    }

    int64_t cents = -1;
    item->base_price_cents = INT64_MAX;
    assert(!zbiz_price(&world, 1, 7, &cents) && cents == -1);
    item->stock = 10;
    item->recent_units = 0;
    assert(zbiz_price(&world, 1, 7, &cents) && cents == INT64_C(6456360425798343064));
    item->base_price_cents = 1;
    assert(zbiz_price(&world, 1, 7, &cents) && cents == 1);
    item->base_price_cents = 0;
    assert(zbiz_price(&world, 1, 7, &cents) && cents == 0);
}

static void unfunded_delivery(zbiz_world *world, struct zcontract_digest *digest)
{
    zbiz_shop *grocery = world->shops;
    zbiz_item *item = &grocery->items[0];
    grocery->cash_cents = 0;
    item->stock = 0;
    assert(zbiz_step(world, 600));
    assert(item->stock == 0 && grocery->cash_cents == 0);
    assert(item->delivery_status == ZBIZ_DELIVERY_UNFUNDED && !item->order_qty);
    record(digest, item->delivery_status);
    grocery->cash_cents = 800;
    assert(zbiz_step(world, 600));
    assert(item->stock == 20 && grocery->cash_cents == 0);
    assert(item->delivery_status == ZBIZ_DELIVERED);
}

static void scarcity_and_deliveries(struct zcontract_digest *digest)
{
    zbiz_shop grocery = shop(1, ZBIZ_GROCERY, 0, 0);
    grocery.items[0].max_stock = grocery.items[0].stock = 20;
    grocery.items[0].reorder_point = 4;
    zbiz_world world;
    assert(zbiz_init(&world, &grocery, 1, 0, 600));
    int64_t buyer = 2000, cents;
    zbiz_sale sale;
    zbiz_item *item = &grocery.items[0];
    assert(zbiz_buy(&world, 1, 7, 17, &buyer, &sale));
    assert(sale.total_cents == 1190 && item->stock == 3 && buyer == 810);
    assert(item->order_qty == 17 && item->delivery_at == 600);
    assert(item->delivery_status == ZBIZ_ORDER_PENDING);
    assert(zbiz_price(&world, 1, 7, &cents) && cents == 138);
    record(digest, (uint64_t)cents);
    assert(zbiz_step(&world, 599.5));
    assert(item->stock == 3 && grocery.cash_cents == 3190 && item->recent_units < 17);
    assert(zbiz_price(&world, 1, 7, &cents) && cents == 133);
    record(digest, (uint64_t)cents);
    assert(zbiz_step(&world, 0.5));
    assert(item->stock == 20 && item->order_qty == 0 && item->delivery_status == ZBIZ_DELIVERED);
    assert(grocery.cash_cents == 2510 && grocery.revenue_cents == 1190);
    assert(zbiz_price(&world, 1, 7, &cents) && cents == 90);
    record(digest, (uint64_t)grocery.cash_cents);
    record(digest, (uint64_t)cents);

    unfunded_delivery(&world, digest);
}

static void service_discovery(struct zcontract_digest *digest)
{
    zbiz_shop shops[] = {
        shop(6, ZBIZ_CLINIC, 10, 10),
        shop(3, ZBIZ_CLINIC, 10, 10),
        shop(1, ZBIZ_CLINIC, 0, 0)
    };
    shops[0].position.x = 2;
    shops[1].position.z = -2;
    shops[2].active_staff = 0;
    zbiz_world world;
    assert(zbiz_init(&world, shops, 3, 10, 10));
    uint32_t found = 0;
    assert(zbiz_find_open(&world, ZBIZ_CLINIC, 7, 1, (zbiz_xz){0}, &found) && found == 3);
    record(digest, found);
    assert(zbiz_find_open(&world, ZBIZ_CLINIC, 7, 1, (zbiz_xz){.x = 1}, &found) && found == 6);
    shops[0].items[0].stock = 1;
    assert(zbiz_find_open(&world, ZBIZ_CLINIC, 7, 2, (zbiz_xz){.x = 1}, &found) && found == 3);
    shops[0].position = (zbiz_xz){1e-20, 1};
    shops[1].position = (zbiz_xz){1, 3e-20};
    assert(zbiz_find_open(&world, ZBIZ_CLINIC, 7, 1, (zbiz_xz){0}, &found) && found == 6);
    shops[0].position = (zbiz_xz){DBL_MAX, 0};
    shops[1].position = (zbiz_xz){-DBL_MAX, 0};
    assert(zbiz_find_open(&world, ZBIZ_CLINIC, 7, 1, (zbiz_xz){.x = DBL_MAX}, &found));
    assert(found == 6);
    record(digest, found);
}

enum invalid_case {
    NULL_WORLD, NULL_SHOPS, NULL_BUYER, NULL_SALE, NULL_PRICE, NULL_FOUND,
    NAN_DT, INF_DT, NEGATIVE_DT, NAN_QUERY, INF_COORD, TOO_MANY, BUYER_SHORT,
    DUPLICATE_SHOP, DUPLICATE_ITEM, NEGATIVE_CASH, NEGATIVE_PRICE, NEGATIVE_WHOLESALE,
    BAD_HOURS, NO_MIN_STAFF, OUTPUT_IN_SHOP, BUYER_IN_SALE, ID_IN_WORLD, INIT_ALIAS,
    CASH_OVERFLOW, TOTAL_OVERFLOW, COUNT_OVERFLOW, LATE_ORDER, LATE_STEP
};

static void inject_invalid(zbiz_world *world, enum invalid_case kind)
{
    zbiz_shop *shops = world->shops;
    switch (kind) {
    case INF_COORD: shops[1].position.z = INFINITY; break;
    case DUPLICATE_SHOP: shops[1].business_id = shops[0].business_id; break;
    case DUPLICATE_ITEM: shops[0].item_count = 2; shops[0].items[1] = shops[0].items[0]; break;
    case NEGATIVE_CASH: shops[1].cash_cents = -1; break;
    case NEGATIVE_PRICE: shops[0].items[0].base_price_cents = -1; break;
    case NEGATIVE_WHOLESALE: shops[0].items[0].wholesale_cents = -1; break;
    case BAD_HOURS: shops[0].open_sec = ZBIZ_DAY_SECONDS; break;
    case NO_MIN_STAFF: shops[0].min_staff = 0; break;
    case CASH_OVERFLOW: shops[0].cash_cents = INT64_MAX; break;
    case TOTAL_OVERFLOW: shops[0].items[0].base_price_cents = INT64_MAX; break;
    case COUNT_OVERFLOW: shops[0].items[0].units_sold = UINT64_MAX; break;
    case LATE_ORDER: world->now_sec = ZBIZ_MAX_TIME; shops[0].items[0].stock = 3; break;
    case LATE_STEP: world->now_sec = ZBIZ_MAX_TIME; shops[0].items[0].stock = 2; break;
    default: break;
    }
}

static bool invalid_call(zbiz_world *world, enum invalid_case kind,
                         int64_t *buyer, zbiz_sale *sale)
{
    switch (kind) {
    case NULL_WORLD: return zbiz_buy(nullptr, 1, 7, 1, buyer, sale);
    case NULL_SHOPS: return zbiz_init(world, nullptr, 2, 0, 10);
    case NULL_BUYER: return zbiz_buy(world, 1, 7, 1, nullptr, sale);
    case NULL_SALE: return zbiz_buy(world, 1, 7, 1, buyer, nullptr);
    case NULL_PRICE: return zbiz_price(world, 1, 7, nullptr);
    case NULL_FOUND: return zbiz_find_open(world, ZBIZ_CAFE, 7, 1, (zbiz_xz){0}, nullptr);
    case NAN_DT: return zbiz_step(world, NAN);
    case INF_DT: return zbiz_step(world, INFINITY);
    case NEGATIVE_DT: return zbiz_step(world, -1);
    case NAN_QUERY: {
        uint32_t found = 42;
        bool ok = zbiz_find_open(world, ZBIZ_CAFE, 7, 1, (zbiz_xz){.x = NAN}, &found);
        assert(found == 42);
        return ok;
    }
    default: return false;
    }
}

static bool invalid_purchase(zbiz_world *world, enum invalid_case kind,
                             int64_t *buyer, zbiz_sale *sale)
{
    switch (kind) {
    case OUTPUT_IN_SHOP: return zbiz_price(world, 1, 7, &world->shops[0].cash_cents);
    case BUYER_IN_SALE: return zbiz_buy(world, 1, 7, 1, &sale->total_cents, sale);
    case ID_IN_WORLD:
        return zbiz_find_open(world, ZBIZ_CAFE, 7, 1, (zbiz_xz){0}, &world->delivery_delay_sec);
    case INIT_ALIAS: return zbiz_init((zbiz_world *)world->shops, world->shops, 2, 0, 10);
    case TOO_MANY: return zbiz_buy(world, 1, 7, 11, buyer, sale);
    case TOTAL_OVERFLOW: return zbiz_buy(world, 1, 7, 2, buyer, sale);
    case LATE_STEP: return zbiz_step(world, 0);
    default: return zbiz_buy(world, 1, 7, 1, buyer, sale);
    }
}

static void fail_closed(struct zcontract_digest *digest)
{
    for (enum invalid_case kind = NULL_WORLD; kind <= LATE_STEP; ++kind) {
        zbiz_shop shops[] = {shop(1, ZBIZ_CAFE, 0, 0), shop(2, ZBIZ_CAFE, 0, 0)};
        zbiz_world world;
        assert(zbiz_init(&world, shops, 2, 0, 10));
        inject_invalid(&world, kind);
        int64_t buyer = kind == BUYER_SHORT ? 69 : 1000;
        zbiz_sale sale = {.total_cents = 777};
        unsigned char before_shop[sizeof shops], before_world[sizeof world], before_sale[sizeof sale];
        memcpy(before_shop, shops, sizeof shops);
        memcpy(before_world, &world, sizeof world);
        memcpy(before_sale, &sale, sizeof sale);
        int64_t before_buyer = buyer;
        bool ok = kind <= NAN_QUERY ? invalid_call(&world, kind, &buyer, &sale) :
                                     invalid_purchase(&world, kind, &buyer, &sale);
        assert(!ok && buyer == before_buyer);
        assert(memcmp(shops, before_shop, sizeof shops) == 0);
        assert(memcmp(&world, before_world, sizeof world) == 0);
        assert(memcmp(&sale, before_sale, sizeof sale) == 0);
        record(digest, kind);
    }
}

static void validation_seals(void)
{
    zbiz_shop shops[] = {shop(1, ZBIZ_CAFE, 0, 0), shop(1, ZBIZ_CAFE, 0, 0)};
    zbiz_world world = {.shops = shops, .shop_count = 2, .delivery_delay_sec = HOUR};
    assert(zbiz_get_status(&(zbiz_world){0}, 1) == ZBIZ_INVALID);
    assert(zbiz_get_status(&world, 1) == ZBIZ_INVALID);
    assert(!zbiz_init(&world, shops, 2, 0, HOUR));
    assert(zbiz_get_status(&world, 1) == ZBIZ_INVALID);
    shops[1].business_id = 2;
    assert(zbiz_init(&world, shops, 2, 0, HOUR));
    zbiz_world corrupted = world;
    corrupted.shop_count = 3;
    assert(zbiz_get_status(&corrupted, 1) == ZBIZ_INVALID);
    corrupted = world;
    corrupted.shops = shops + 1;
    assert(!zbiz_set_staff(&corrupted, 1, 0));
    corrupted = world;
    corrupted.delivery_delay_sec = 1;
    assert(!zbiz_step(&corrupted, 0));
    corrupted = world;
    corrupted.validation.shop_count = 0;
    assert(!zbiz_step(&corrupted, 0));
    shops[1].business_id = 1;
    assert(!zbiz_init(&world, shops, 2, 0, HOUR));
    assert(!zbiz_admit(&world, 1));
    shops[1].business_id = 3;
    assert(zbiz_get_status(&world, 1) == ZBIZ_INVALID);
    assert(zbiz_init(&world, shops, 2, 0, HOUR));
    assert(zbiz_get_status(&world, 3) == ZBIZ_OPEN);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    staffed_hours(&digest);
    sunday_wrap(&digest);
    pricing_bounds(&digest);
    scarcity_and_deliveries(&digest);
    service_discovery(&digest);
    fail_closed(&digest);
    validation_seals();
    uint64_t got = zcontract_digest_finish(&digest);
    assert(got == UINT64_C(0x92a674e153df1d45));
    printf("%016" PRIx64 "\n", got);
    return 0;
}
