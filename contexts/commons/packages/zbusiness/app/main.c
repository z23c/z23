/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zbusiness/zbusiness.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zbiz_shop cafe = {
        .business_id = 1, .kind = ZBIZ_CAFE, .open_sec = 25200, .close_sec = 61200,
        .day_mask = ZBIZ_ALL_DAYS, .min_staff = 1, .max_customers = 4,
        .cash_cents = 500, .item_count = 1,
        .items = {{.item_id = 1, .stock = 3, .max_stock = 3, .reorder_point = 1,
                   .base_price_cents = 200, .wholesale_cents = 80}}
    };
    zbiz_world world;
    zbiz_sale sale;
    int64_t buyer_cents = 1000;
    uint32_t nearest;
    if (!zbiz_init(&world, &cafe, 1, 27000, 300) ||
        zbiz_get_status(&world, 1) != ZBIZ_CLOSED_UNSTAFFED ||
        !zbiz_set_staff(&world, 1, 1) ||
        !zbiz_find_open(&world, ZBIZ_CAFE, 1, 2, (zbiz_xz){0}, &nearest) ||
        !zbiz_admit(&world, nearest) ||
        !zbiz_buy(&world, nearest, 1, 2, &buyer_cents, &sale) ||
        !zbiz_depart(&world, nearest) || !zbiz_step(&world, 300)) return 1;

    printf("Cafe %" PRIu32 " sold %" PRIu32 " coffees for %" PRId64 " cents.\n",
           nearest, sale.qty, sale.total_cents);
    printf("After delivery, %" PRIu32 " in stock and %" PRId64 " cents in cash.\n",
           cafe.items[0].stock, cafe.cash_cents);
    return cafe.items[0].stock == 3 && cafe.cash_cents == 620 ? 0 : 1;
}
