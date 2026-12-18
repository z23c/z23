/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBUSINESS_H
#define ZBUSINESS_H

#include <stddef.h>
#include <stdint.h>

#define ZBIZ_CATALOG_CAP 16
#define ZBIZ_DAY_SECONDS 86400u
#define ZBIZ_ALL_DAYS 0x7fu
#define ZBIZ_MAX_TIME 0x1.ffffffffffffep51

typedef enum zbiz_kind {
    ZBIZ_GROCERY, ZBIZ_CAFE, ZBIZ_GARAGE, ZBIZ_RETAIL,
    ZBIZ_ENTERTAINMENT, ZBIZ_OFFICE, ZBIZ_CLINIC, ZBIZ_HOTEL
} zbiz_kind;

typedef enum zbiz_status {
    ZBIZ_INVALID, ZBIZ_CLOSED, ZBIZ_CLOSED_UNSTAFFED, ZBIZ_OPEN
} zbiz_status;

typedef enum zbiz_delivery_status {
    ZBIZ_NO_ORDER, ZBIZ_ORDER_PENDING, ZBIZ_DELIVERED, ZBIZ_DELIVERY_UNFUNDED
} zbiz_delivery_status;

typedef struct zbiz_xz {
    double x, z;
} zbiz_xz;

typedef struct zbiz_item {
    uint32_t item_id, stock, reorder_point, max_stock;
    int64_t base_price_cents, wholesale_cents;
    uint64_t units_sold;
    double recent_units;
    uint32_t order_qty;
    double delivery_at;
    zbiz_delivery_status delivery_status;
} zbiz_item;

typedef struct zbiz_shop {
    uint32_t business_id;
    zbiz_kind kind;
    zbiz_xz position;
    uint32_t open_sec, close_sec;
    uint8_t day_mask;
    uint32_t min_staff, max_customers, active_staff, active_customers;
    int64_t cash_cents, revenue_cents;
    size_t item_count;
    zbiz_item items[ZBIZ_CATALOG_CAP];
    uint32_t validated_business_id; /* Internal validation state. */
} zbiz_shop;

typedef struct zbiz_world_seal {
    zbiz_shop *shops;
    size_t shop_count;
    uint32_t delivery_delay_sec;
} zbiz_world_seal;

typedef struct zbiz_world {
    zbiz_shop *shops;
    size_t shop_count;
    double now_sec;
    uint32_t delivery_delay_sec;
    zbiz_world_seal validation; /* Internal validation state. */
} zbiz_world;

typedef struct zbiz_sale {
    uint32_t business_id, item_id, qty;
    int64_t unit_price_cents, total_cents;
    double time_sec;
} zbiz_sale;

/* Shop storage stays with the caller. Keep its address, count, business IDs,
 * and the delivery delay fixed until the next successful init.
 * Overlapping buffers are rejected. Serialize access. IDs are positive. */
bool zbiz_init(zbiz_world *world, zbiz_shop *shops, size_t count,
               double now_sec, uint32_t delivery_delay_sec);

/* Day zero uses bit zero. Equal hours mean a 24-hour shift beginning at
 * open_sec. After midnight, a wrapping shift uses its starting day's bit. */
zbiz_status zbiz_get_status(const zbiz_world *world, uint32_t business_id);

/* Apply attendance changes at shift boundaries or call-outs. */
bool zbiz_set_staff(zbiz_world *world, uint32_t business_id, uint32_t active_staff);
bool zbiz_admit(zbiz_world *world, uint32_t business_id);
bool zbiz_depart(zbiz_world *world, uint32_t business_id);

bool zbiz_price(const zbiz_world *world, uint32_t business_id, uint32_t item_id,
                int64_t *out_cents);
/* Walk-up and admitted customers use the same transaction. The sale output
 * records the checked-out quantity and price. A failed call writes nothing. */
bool zbiz_buy(zbiz_world *world, uint32_t business_id, uint32_t item_id,
              uint32_t qty, int64_t *buyer_cents, zbiz_sale *out_sale);

/* Newly low stock is ordered at the current time. Due deliveries settle by
 * time, then item ID within each shop. An unfunded order can retry next step. */
bool zbiz_step(zbiz_world *world, double dt);

bool zbiz_find_open(const zbiz_world *world, zbiz_kind kind, uint32_t item_id,
                    uint32_t min_qty, zbiz_xz query, uint32_t *out_business_id);

#endif
