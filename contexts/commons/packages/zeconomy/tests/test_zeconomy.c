/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zeconomy/zeconomy.h"
#include <assert.h>
#include <stdio.h>

static void add(struct zec_book *b, uint64_t id, uint32_t actor, enum zec_side side,
                uint64_t price, uint64_t qty)
{
    uint32_t n;
    uint64_t left;
    assert(zec_book_place(b, id, actor, side, price, qty, NULL, 0, &n, &left));
    assert(!n && left == qty);
}

static void check_asks(const struct zec_fill *f)
{
    assert(f[0].sell_order_id == 2 && f[0].exec_qty == 3 && f[0].exec_price == 10);
    assert(f[1].sell_order_id == 3 && f[1].exec_qty == 4 && f[1].exec_price == 10);
    assert(f[2].sell_order_id == 1 && f[2].exec_qty == 1 && f[2].exec_price == 15);
    assert(f[2].buy_order_id == 5 && f[2].buyer_id == 15 && f[2].seller_id == 11);
}

static void asks(void)
{
    struct zec_book b;
    struct zec_order slots[4];
    struct zec_fill f[3];
    uint32_t n = 9;
    uint64_t left = 42;
    assert(zec_book_init(&b, slots, 4));
    add(&b, 1, 11, ZEC_SELL, 15, 2);
    add(&b, 2, 12, ZEC_SELL, 10, 3);
    add(&b, 3, 13, ZEC_SELL, 10, 4);
    add(&b, 4, 14, ZEC_SELL, 20, 8);
    assert(!zec_book_place(&b, 5, 15, ZEC_BUY, 16, 8, f, 2, &n, &left));
    assert(n == 9 && left == 42 && b.count == 4 && slots[0].qty == 3);
    assert(!zec_book_place(&b, 4, 15, ZEC_BUY, 16, 1, f, 3, &n, &left));
    assert(zec_book_place(&b, 5, 15, ZEC_BUY, 16, 8, f, 3, &n, &left));
    assert(n == 3 && !left && b.count == 2);
    check_asks(f);
    assert(slots[0].qty == 1 && slots[0].seq == 1);
    assert(zec_book_place(&b, 6, 16, ZEC_BUY, 19, 5, f, 3, &n, &left));
    assert(n == 1 && left == 4 && slots[0].order_id == 6 && slots[0].qty == left);
    assert(zec_book_cancel(&b, 6) && !zec_book_cancel(&b, 6));
    assert(b.count == 1 && slots[0].order_id == 4);
}

static void bids(void)
{
    struct zec_book b;
    struct zec_order slots[4];
    struct zec_fill f[3];
    uint32_t n;
    uint64_t left;
    assert(zec_book_init(&b, slots, 4));
    add(&b, 1, 11, ZEC_BUY, 5, 2);
    add(&b, 2, 12, ZEC_BUY, 8, 3);
    add(&b, 3, 13, ZEC_BUY, 8, 4);
    add(&b, 4, 14, ZEC_BUY, 9, 1);
    assert(zec_book_place(&b, 5, 14, ZEC_SELL, 4, 10, f, 3, &n, &left));
    assert(n == 3 && left == 1 && b.count == 2);
    assert(f[0].buy_order_id == 2 && f[0].exec_price == 8 && f[0].exec_qty == 3);
    assert(f[1].buy_order_id == 3 && f[1].exec_price == 8 && f[1].exec_qty == 4);
    assert(f[2].buy_order_id == 1 && f[2].exec_price == 5 && f[2].exec_qty == 2);
    for (uint32_t i = 0; i < n; ++i)
        assert(f[i].buyer_id != f[i].seller_id && f[i].seller_id == 14);
    assert(slots[0].order_id == 4 && slots[1].order_id == 5);
}

static void limits(void)
{
    struct zec_book b;
    struct zec_order slot;
    struct zec_fill f;
    uint32_t n;
    uint64_t left;
    assert(!zec_book_init(&b, NULL, 1));
    assert(zec_book_init(&b, &slot, 1));
    add(&b, 1, 1, ZEC_BUY, 1, UINT64_MAX);
    assert(!zec_book_place(&b, 2, 1, ZEC_SELL, 1, 1, &f, 1, &n, &left));
    assert(!zec_book_place(&b, 2, 2, ZEC_SELL, 1, 1, NULL, 0, &n, &left));
    assert(!zec_book_place(&b, 2, 2, ZEC_SELL, 0, 1, &f, 1, &n, &left));
    assert(slot.qty == UINT64_MAX);
    b.last_seq = UINT64_MAX;
    assert(zec_book_place(&b, 2, 2, ZEC_SELL, 1, UINT64_MAX, &f, 1, &n, &left));
    assert(!b.count && n == 1 && !left && f.exec_qty == UINT64_MAX);
    assert(!zec_book_place(&b, 3, 2, ZEC_SELL, 1, 1, &f, 1, &n, &left));
}

static void swaps(void)
{
    for (uint16_t fee = 0; fee <= 1000; fee += 25) {
        for (uint64_t amount = 1; amount <= 256; ++amount) {
            struct zec_pool p = { 101, 997, fee };
            uint64_t eff = amount * (10000 - fee) / 10000;
            uint64_t expected = eff * 997 / (101 + eff);
            uint64_t out = 42;
            assert(!zec_pool_swap_a_to_b(&p, amount, expected + 1, &out));
            assert(out == 42 && p.reserve_a == 101 && p.reserve_b == 997);
            assert(zec_pool_swap_a_to_b(&p, amount, expected, &out) == (expected != 0));
            if (expected) {
                assert(out == expected && p.reserve_a == 101 + amount);
                assert(p.reserve_b + out == 997 && p.reserve_a * p.reserve_b >= 101 * 997);
            }
        }
    }
}

static void wide(void)
{
    const uint64_t half = UINT64_MAX / 2;
    struct zec_pool p = { half, UINT64_MAX, 37 };
    uint64_t out;
    assert(zec_pool_swap_a_to_b(&p, half, 0, &out));
    assert(out == UINT64_C(9206277173088627096));
    assert(p.reserve_a == 2 * half && p.reserve_b == UINT64_MAX - out);
    /* Cancel the common factor half before comparing the two products. */
    assert(p.reserve_b > half);
    assert(!zec_pool_swap_a_to_b(&p, 2, 0, &out));
    assert(p.reserve_a == 2 * half && p.reserve_b == UINT64_MAX - out);
    p = (struct zec_pool){ 1, UINT64_MAX, 1000 };
    assert(zec_pool_swap_a_to_b(&p, UINT64_MAX - 1, 0, &out));
    assert(out == UINT64_MAX - 2 && p.reserve_b == 2 && p.reserve_a == UINT64_MAX);
    p.fee_bps = 1001;
    p.reserve_a = 1;
    assert(!zec_pool_swap_a_to_b(&p, 4, 0, &out));
}

static void craft(void)
{
    struct zec_item_stack inv[4] = { { 1, 8 }, { 2, 4 }, { 3, 6 }, { 4, 1 } };
    uint32_t n = 4;
    struct zec_recipe r = { 1, { { 1, 3 }, { 2, 2 }, { 3, 3 }, { 4, 1 } }, 4, { 5, 7 } };
    assert(!zec_craft_apply(inv, 4, &n, &r, 2));
    assert(n == 4 && inv[0].qty == 8 && inv[1].qty == 4 && inv[2].qty == 6 && inv[3].qty == 1);
    inv[3].qty = 2;
    assert(!zec_craft_apply(inv, 4, &n, &r, 1));
    assert(inv[0].qty == 8 && n == 4);
    assert(zec_craft_apply(inv, 4, &n, &r, 2));
    assert(n == 2 && inv[0].item_id == 1 && inv[0].qty == 2);
    assert(inv[1].item_id == 5 && inv[1].qty == 14);
    r = (struct zec_recipe){ 2, { { 1, 1 }, { 1, 2 } }, 2, { 5, 2 } };
    assert(!zec_craft_apply(inv, 4, &n, &r, 1));
    r.inputs[1].qty = 1;
    assert(zec_craft_apply(inv, 4, &n, &r, 1));
    assert(n == 1 && inv[0].item_id == 5 && inv[0].qty == 16);
}

static void overflow(void)
{
    struct zec_item_stack inv[2] = { { 1, UINT64_MAX }, { 2, UINT64_MAX } };
    uint32_t n = 2;
    struct zec_recipe r = { 1, { { 1, UINT64_MAX }, { 1, 1 } }, 2, { 2, 1 } };
    assert(!zec_craft_apply(inv, 2, &n, &r, 2));
    assert(!zec_craft_apply(inv, 2, &n, &r, 1));
    r.input_count = 1;
    r.inputs[0].qty = 1;
    assert(!zec_craft_apply(inv, 2, &n, &r, 1));
    r.output.qty = UINT64_MAX;
    assert(!zec_craft_apply(inv, 2, &n, &r, 2));
    assert(n == 2 && inv[0].qty == UINT64_MAX && inv[1].qty == UINT64_MAX);
    r.output = (struct zec_item_stack){ 1, 1 };
    assert(zec_craft_apply(inv, 2, &n, &r, UINT64_MAX));
    assert(n == 2 && inv[0].qty == UINT64_MAX);
    inv[1].item_id = 1;
    assert(!zec_craft_apply(inv, 2, &n, &r, 1));
}

int main(void)
{
    asks();
    bids();
    limits();
    swaps();
    wide();
    craft();
    overflow();
    puts("zeconomy tests passed");
    return 0;
}
