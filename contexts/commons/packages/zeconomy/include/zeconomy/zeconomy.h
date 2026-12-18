/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZECONOMY_H
#define ZECONOMY_H

#include <stdint.h>

enum zec_side { ZEC_BUY = 1, ZEC_SELL = 2 };

struct zec_order {
    uint64_t order_id;
    uint32_t actor_id;
    enum zec_side side;
    uint64_t price, qty, seq;
};

struct zec_fill {
    uint64_t buy_order_id, sell_order_id;
    uint32_t buyer_id, seller_id;
    uint64_t exec_price, exec_qty;
};

/* Dense bids then asks, best price first within each side. */
struct zec_book {
    struct zec_order *slots;
    uint32_t cap, count;
    uint64_t last_seq;
};

bool zec_book_init(struct zec_book *book, struct zec_order *slots, uint32_t cap);
bool zec_book_place(struct zec_book *book, uint64_t order_id, uint32_t actor_id,
                    enum zec_side side, uint64_t price, uint64_t qty,
                    struct zec_fill *out_fills, uint32_t fill_cap,
                    uint32_t *out_fill_count, uint64_t *out_remaining_qty);
bool zec_book_cancel(struct zec_book *book, uint64_t order_id);

struct zec_pool {
    uint64_t reserve_a, reserve_b;
    uint16_t fee_bps; /* 0..1000 */
};

bool zec_pool_swap_a_to_b(struct zec_pool *pool, uint64_t amount_in_a,
                          uint64_t min_out_b, uint64_t *out_b);

struct zec_item_stack {
    uint32_t item_id;
    uint64_t qty;
};

struct zec_recipe {
    uint32_t recipe_id;
    struct zec_item_stack inputs[4];
    uint32_t input_count;
    struct zec_item_stack output;
};

bool zec_craft_apply(struct zec_item_stack *inv, uint32_t inv_cap, uint32_t *inv_count,
                     const struct zec_recipe *recipe, uint64_t batches);

#endif
