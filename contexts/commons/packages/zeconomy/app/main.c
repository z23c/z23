/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zeconomy/zeconomy.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zec_order slots[2];
    struct zec_book b;
    struct zec_fill f[2];
    uint32_t n;
    uint64_t left;
    if (!zec_book_init(&b, slots, 2) ||
        !zec_book_place(&b, 1, 11, ZEC_SELL, 9, 4, NULL, 0, &n, &left) ||
        !zec_book_place(&b, 2, 12, ZEC_SELL, 7, 2, NULL, 0, &n, &left) ||
        !zec_book_place(&b, 3, 13, ZEC_BUY, 10, 5, f, 2, &n, &left) ||
        n != 2 || b.count != 1)
        return 1;

    struct zec_pool pool = { 1000, 2000, 30 };
    uint64_t received;
    if (!zec_pool_swap_a_to_b(&pool, 100, 175, &received))
        return 1;
    struct zec_item_stack inv[3] = { { 1, f[0].exec_qty + f[1].exec_qty }, { 2, received } };
    uint32_t count = 2;
    const struct zec_recipe recipe = { 1, { { 1, 2 }, { 2, 10 } }, 2, { 3, 1 } };
    if (!zec_craft_apply(inv, 3, &count, &recipe, 2) || count != 3)
        return 1;

    const uint64_t values[] = {
        f[0].sell_order_id, f[0].exec_price, f[0].exec_qty,
        f[1].sell_order_id, f[1].exec_price, f[1].exec_qty,
        slots[0].qty, left, received, pool.reserve_a, pool.reserve_b,
        inv[0].qty, inv[1].qty, inv[2].qty
    };
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i) {
        for (unsigned shift = 0; shift < 64; shift += 8) {
            hash ^= (values[i] >> shift) & 255;
            hash *= UINT64_C(1099511628211);
        }
    }
    printf("fills=%" PRIu32 " swap=%" PRIu64 " crafted=%" PRIu64
           " fnv1a64=%016" PRIx64 "\n", n, received, inv[2].qty, hash);
    return 0;
}
