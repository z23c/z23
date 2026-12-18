/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zbusiness/zbusiness.h"

#include <float.h>
#include <math.h>
#include <stdckdint.h>

static bool overlaps(const void *a, size_t a_size, const void *b, size_t b_size)
{
    if (!a_size || !b_size) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < a_size : x - y < b_size;
}

static bool separate(const zbiz_world *world, const void *buffer, size_t size)
{
    return buffer && !overlaps(world, sizeof *world, buffer, size) &&
           !overlaps(world->shops, world->shop_count * sizeof *world->shops, buffer, size);
}

static bool coord_valid(zbiz_xz pos)
{
    return isfinite(pos.x) && isfinite(pos.z);
}

static bool kind_valid(zbiz_kind kind)
{
    return kind >= ZBIZ_GROCERY && kind <= ZBIZ_HOTEL;
}

static bool order_valid(const zbiz_item *item)
{
    if (item->delivery_status < ZBIZ_NO_ORDER ||
        item->delivery_status > ZBIZ_DELIVERY_UNFUNDED) return false;
    if (item->delivery_status != ZBIZ_ORDER_PENDING)
        return item->order_qty == 0 && item->delivery_at == 0;
    return item->order_qty > 0 && item->order_qty <= item->max_stock - item->stock &&
           isfinite(item->delivery_at) && item->delivery_at > 0 &&
           item->delivery_at <= ZBIZ_MAX_TIME;
}

static bool item_valid(const zbiz_item *item)
{
    return item->item_id && item->max_stock && item->stock <= item->max_stock &&
           item->reorder_point <= item->max_stock && item->base_price_cents >= 0 &&
           item->wholesale_cents >= 0 && isfinite(item->recent_units) &&
           item->recent_units >= 0 && item->recent_units <= item->max_stock &&
           order_valid(item);
}

static bool catalog_valid(const zbiz_shop *shop)
{
    if (shop->item_count > ZBIZ_CATALOG_CAP) return false;
    for (size_t i = 0; i < shop->item_count; ++i) {
        if (!item_valid(&shop->items[i])) return false;
        for (size_t j = 0; j < i; ++j)
            if (shop->items[j].item_id == shop->items[i].item_id) return false;
    }
    return true;
}

static bool shop_valid(const zbiz_shop *shop)
{
    return shop->business_id && kind_valid(shop->kind) && coord_valid(shop->position) &&
           shop->open_sec < ZBIZ_DAY_SECONDS && shop->close_sec < ZBIZ_DAY_SECONDS &&
           shop->day_mask <= ZBIZ_ALL_DAYS && shop->min_staff &&
           shop->active_customers <= shop->max_customers &&
           shop->cash_cents >= 0 && shop->revenue_cents >= 0 && catalog_valid(shop);
}

static bool world_shape_valid(const zbiz_world *world)
{
    return world && world->shops && world->shop_count <= SIZE_MAX / sizeof *world->shops &&
           world->delivery_delay_sec && isfinite(world->now_sec) &&
           world->now_sec >= 0 && world->now_sec <= ZBIZ_MAX_TIME &&
           !overlaps(world, sizeof *world, world->shops, world->shop_count * sizeof *world->shops);
}

static bool shops_valid(const zbiz_world *world, bool initialized)
{
    for (size_t i = 0; i < world->shop_count; ++i) {
        const zbiz_shop *shop = &world->shops[i];
        if (!shop_valid(shop) ||
            (initialized && shop->business_id != shop->validated_business_id)) return false;
    }
    return true;
}

static bool world_valid(const zbiz_world *world)
{
    return world_shape_valid(world) && world->shops == world->validation.shops &&
           world->shop_count == world->validation.shop_count &&
           world->delivery_delay_sec == world->validation.delivery_delay_sec &&
           shops_valid(world, true);
}

bool zbiz_init(zbiz_world *world, zbiz_shop *shops, size_t count,
               double now_sec, uint32_t delivery_delay_sec)
{
    zbiz_world candidate = {.shops = shops, .shop_count = count, .now_sec = now_sec,
                            .delivery_delay_sec = delivery_delay_sec};
    if (!world || !world_shape_valid(&candidate) ||
        overlaps(world, sizeof *world, shops, count * sizeof *shops) ||
        !shops_valid(&candidate, false)) return false;
    for (size_t i = 0; i < count; ++i)
        for (size_t j = 0; j < i; ++j)
            if (shops[j].business_id == shops[i].business_id) return false;
    for (size_t i = 0; i < count; ++i)
        shops[i].validated_business_id = shops[i].business_id;
    candidate.validation = (zbiz_world_seal){shops, count, delivery_delay_sec};
    *world = candidate;
    return true;
}

static zbiz_shop *find_shop(const zbiz_world *world, uint32_t id)
{
    for (size_t i = 0; i < world->shop_count; ++i)
        if (world->shops[i].business_id == id) return &world->shops[i];
    return nullptr;
}

static zbiz_item *find_item(zbiz_shop *shop, uint32_t id)
{
    for (size_t i = 0; i < shop->item_count; ++i)
        if (shop->items[i].item_id == id) return &shop->items[i];
    return nullptr;
}

static zbiz_status shop_status(const zbiz_shop *shop, double now_sec)
{
    uint64_t now = (uint64_t)now_sec;
    unsigned sec = (unsigned)(now % ZBIZ_DAY_SECONDS);
    unsigned day = (unsigned)((now / ZBIZ_DAY_SECONDS) % 7u);
    if (shop->open_sec < shop->close_sec) {
        if (sec < shop->open_sec || sec >= shop->close_sec) return ZBIZ_CLOSED;
    } else if (sec < shop->open_sec) {
        if (sec >= shop->close_sec) return ZBIZ_CLOSED;
        day = (day + 6u) % 7u;
    }
    if (!(shop->day_mask & (1u << day))) return ZBIZ_CLOSED;
    return shop->active_staff >= shop->min_staff ? ZBIZ_OPEN : ZBIZ_CLOSED_UNSTAFFED;
}

zbiz_status zbiz_get_status(const zbiz_world *world, uint32_t business_id)
{
    zbiz_shop *shop = world_valid(world) ? find_shop(world, business_id) : nullptr;
    return shop ? shop_status(shop, world->now_sec) : ZBIZ_INVALID;
}

bool zbiz_set_staff(zbiz_world *world, uint32_t business_id, uint32_t active_staff)
{
    zbiz_shop *shop = world_valid(world) ? find_shop(world, business_id) : nullptr;
    if (!shop) return false;
    shop->active_staff = active_staff;
    return true;
}

bool zbiz_admit(zbiz_world *world, uint32_t business_id)
{
    zbiz_shop *shop = world_valid(world) ? find_shop(world, business_id) : nullptr;
    if (!shop || shop_status(shop, world->now_sec) != ZBIZ_OPEN ||
        shop->active_customers >= shop->max_customers) return false;
    ++shop->active_customers;
    return true;
}

bool zbiz_depart(zbiz_world *world, uint32_t business_id)
{
    zbiz_shop *shop = world_valid(world) ? find_shop(world, business_id) : nullptr;
    if (!shop || !shop->active_customers) return false;
    --shop->active_customers;
    return true;
}

static bool item_price(const zbiz_item *item, int64_t *price)
{
    uint64_t capacity = item->max_stock;
    int64_t scarcity = (int64_t)(5000 * (capacity - item->stock) / capacity);
    int64_t demand = (int64_t)(3000 * item->recent_units / (double)capacity);
    int64_t bps = 7000 + scarcity + demand;
    if (bps < 7000) bps = 7000;
    if (bps > 15000) bps = 15000;
    int64_t base = item->base_price_cents, whole;
    if (ckd_mul(&whole, base / 10000, bps) ||
        ckd_add(price, whole, (base % 10000) * bps / 10000)) return false;
    if (base > 0 && *price == 0) *price = 1;
    return true;
}

bool zbiz_price(const zbiz_world *world, uint32_t business_id, uint32_t item_id,
                int64_t *out_cents)
{
    if (!world_valid(world) || !separate(world, out_cents, sizeof *out_cents)) return false;
    zbiz_shop *shop = find_shop(world, business_id);
    zbiz_item *item = shop ? find_item(shop, item_id) : nullptr;
    int64_t price;
    if (!item || !item_price(item, &price)) return false;
    *out_cents = price;
    return true;
}

static bool needs_order(const zbiz_item *item, uint32_t stock)
{
    return !item->order_qty && stock <= item->reorder_point && stock < item->max_stock;
}

static void schedule(zbiz_item *item, double at)
{
    if (!needs_order(item, item->stock)) return;
    item->order_qty = item->max_stock - item->stock;
    item->delivery_at = at;
    item->delivery_status = ZBIZ_ORDER_PENDING;
}

static bool purchase_buffers(const zbiz_world *world, const int64_t *buyer,
                             const zbiz_sale *sale)
{
    return separate(world, buyer, sizeof *buyer) && separate(world, sale, sizeof *sale) &&
           !overlaps(buyer, sizeof *buyer, sale, sizeof *sale);
}

static bool purchase_quote(const zbiz_item *item, uint32_t qty, int64_t budget,
                           int64_t *unit, int64_t *total)
{
    return item && item->stock >= qty && item_price(item, unit) &&
           !ckd_mul(total, *unit, qty) && budget >= *total;
}

bool zbiz_buy(zbiz_world *world, uint32_t business_id, uint32_t item_id,
              uint32_t qty, int64_t *buyer_cents, zbiz_sale *out_sale)
{
    if (!world_valid(world) || !qty || !purchase_buffers(world, buyer_cents, out_sale)) return false;
    zbiz_shop *shop = find_shop(world, business_id);
    if (!shop || shop_status(shop, world->now_sec) != ZBIZ_OPEN) return false;
    zbiz_item *item = find_item(shop, item_id);
    int64_t unit, total, cash, revenue;
    uint64_t units_sold;
    if (!purchase_quote(item, qty, *buyer_cents, &unit, &total) ||
        ckd_add(&cash, shop->cash_cents, total) || ckd_add(&revenue, shop->revenue_cents, total) ||
        ckd_add(&units_sold, item->units_sold, qty)) return false;
    double delivery_at = world->now_sec + world->delivery_delay_sec;
    if (delivery_at > ZBIZ_MAX_TIME && needs_order(item, item->stock - qty)) return false;

    *buyer_cents -= total;
    shop->cash_cents = cash;
    shop->revenue_cents = revenue;
    item->stock -= qty;
    item->units_sold = units_sold;
    item->recent_units += qty;
    if (item->recent_units > item->max_stock) item->recent_units = item->max_stock;
    schedule(item, delivery_at);
    *out_sale = (zbiz_sale){business_id, item_id, qty, unit, total, world->now_sec};
    return true;
}

static zbiz_item *next_delivery(zbiz_shop *shop, double now)
{
    zbiz_item *first = nullptr;
    for (size_t i = 0; i < shop->item_count; ++i) {
        zbiz_item *item = &shop->items[i];
        if (!item->order_qty || item->delivery_at > now) continue;
        if (!first || item->delivery_at < first->delivery_at ||
            (item->delivery_at == first->delivery_at && item->item_id < first->item_id))
            first = item;
    }
    return first;
}

static void deliver(zbiz_shop *shop, zbiz_item *item)
{
    int64_t cost;
    if (ckd_mul(&cost, item->wholesale_cents, item->order_qty) || shop->cash_cents < cost) {
        item->delivery_status = ZBIZ_DELIVERY_UNFUNDED;
    } else {
        shop->cash_cents -= cost;
        item->stock += item->order_qty;
        item->delivery_status = ZBIZ_DELIVERED;
    }
    item->order_qty = 0;
    item->delivery_at = 0;
}

static bool orders_fit_horizon(const zbiz_world *world, double delivery_at)
{
    if (delivery_at <= ZBIZ_MAX_TIME) return true;
    for (size_t i = 0; i < world->shop_count; ++i) {
        const zbiz_shop *shop = &world->shops[i];
        for (size_t j = 0; j < shop->item_count; ++j)
            if (needs_order(&shop->items[j], shop->items[j].stock)) return false;
    }
    return true;
}

bool zbiz_step(zbiz_world *world, double dt)
{
    if (!world_valid(world) || !isfinite(dt) || dt < 0 ||
        dt > ZBIZ_MAX_TIME - world->now_sec) return false;
    double now = world->now_sec + dt;
    double delivery_at = world->now_sec + world->delivery_delay_sec;
    if (!orders_fit_horizon(world, delivery_at)) return false;
    for (size_t i = 0; i < world->shop_count; ++i) {
        zbiz_shop *shop = &world->shops[i];
        for (size_t j = 0; j < shop->item_count; ++j) {
            zbiz_item *item = &shop->items[j];
            double decay = item->max_stock * ((now - world->now_sec) / 3600.0);
            item->recent_units = decay < item->recent_units ? item->recent_units - decay : 0;
            schedule(item, delivery_at);
        }
        for (zbiz_item *item; (item = next_delivery(shop, now));)
            deliver(shop, item);
    }
    world->now_sec = now;
    return true;
}

static long double magnitude(long double value)
{
    return value < 0 ? -value : value;
}

static bool delta_overflows(long double a, long double b)
{
    return (a < 0) != (b < 0) && magnitude(a) > LDBL_MAX - magnitude(b);
}

/* Compare differences of squares on a shared scale. Subtracting before
 * multiplying preserves small differences between nearly equal distances. */
static int distance_order(zbiz_xz a, zbiz_xz b, zbiz_xz query)
{
    long double qx = query.x, qz = query.z;
    long double scale = delta_overflows(a.x, qx) || delta_overflows(a.z, qz) ||
                        delta_overflows(b.x, qx) || delta_overflows(b.z, qz) ? 0.5L : 1.0L;
    long double ax = a.x * scale - qx * scale, az = a.z * scale - qz * scale;
    long double bx = b.x * scale - qx * scale, bz = b.z * scale - qz * scale;
    ax = magnitude(ax);
    az = magnitude(az);
    bx = magnitude(bx);
    bz = magnitude(bz);
    long double a_max = ax > az ? ax : az;
    long double b_max = bx > bz ? bx : bz;
    long double a_min = ax > az ? az : ax;
    long double b_min = bx > bz ? bz : bx;
    if (a_max == b_max) return (a_min > b_min) - (a_min < b_min);
    if (a_min == b_min) return (a_max > b_max) - (a_max < b_max);
    long double divisor = a_max > b_max ? a_max : b_max;
    long double da = ((a_max - b_max) / divisor) * (a_max / divisor + b_max / divisor);
    long double db = ((b_min - a_min) / divisor) * (a_min / divisor + b_min / divisor);
    return (da > db) - (da < db);
}

static bool offers(zbiz_shop *shop, zbiz_kind kind, uint32_t item_id,
                   uint32_t min_qty, double now)
{
    if (shop->kind != kind || shop_status(shop, now) != ZBIZ_OPEN) return false;
    const zbiz_item *item = find_item(shop, item_id);
    return item && item->stock >= min_qty;
}

bool zbiz_find_open(const zbiz_world *world, zbiz_kind kind, uint32_t item_id,
                    uint32_t min_qty, zbiz_xz query, uint32_t *out_business_id)
{
    if (!world_valid(world) || !kind_valid(kind) || !coord_valid(query) || !min_qty ||
        !separate(world, out_business_id, sizeof *out_business_id)) return false;
    const zbiz_shop *best = nullptr;
    for (size_t i = 0; i < world->shop_count; ++i) {
        zbiz_shop *shop = &world->shops[i];
        if (!offers(shop, kind, item_id, min_qty, world->now_sec)) continue;
        int order = best ? distance_order(shop->position, best->position, query) : -1;
        if (order < 0 || (order == 0 && shop->business_id < best->business_id)) best = shop;
    }
    if (!best) return false;
    *out_business_id = best->business_id;
    return true;
}
