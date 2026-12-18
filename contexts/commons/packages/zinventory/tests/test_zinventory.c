/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zinventory/zinventory.h"

#include <assert.h>
#include <stdio.h>

static uint32_t random_word(uint32_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static uint64_t count_item(const zinv_bag *bag, uint32_t id)
{
    uint64_t count = 0;
    for (size_t i = 0; i < bag->capacity; ++i) {
        if (bag->slots[i].item_id == id)
            count += bag->slots[i].qty;
    }
    return count;
}

static void assert_same_bag(const zinv_bag *a, const zinv_bag *b)
{
    assert(a->capacity == b->capacity);
    for (size_t i = 0; i < ZINV_SLOT_LIMIT; ++i) {
        assert(a->slots[i].item_id == b->slots[i].item_id);
        assert(a->slots[i].qty == b->slots[i].qty);
        assert(a->slots[i].max_stack == b->slots[i].max_stack);
    }
}

static void test_transfer_property(void)
{
    zinv_bag bags[3] = {{.capacity = 4}, {.capacity = 4}, {.capacity = 4}};
    assert(zinv_add(&bags[0], 1, 30, 10));
    assert(zinv_add(&bags[1], 2, 23, 10));
    assert(zinv_add(&bags[2], 3, 11, 10));
    const uint32_t initial[] = {0, 30, 23, 11};
    uint32_t seed = 0x43ac9351;
    size_t moved = 0;
    size_t rejected = 0;
    for (size_t step = 0; step < 1000; ++step) {
        size_t src = random_word(&seed) % 3;
        size_t dst = random_word(&seed) % 3;
        uint32_t id = 1 + random_word(&seed) % 3;
        uint32_t qty = random_word(&seed) % 20;
        zinv_bag before_src = bags[src];
        zinv_bag before_dst = bags[dst];
        if (!zinv_transfer(&bags[src], &bags[dst], id, qty)) {
            ++rejected;
            assert_same_bag(&bags[src], &before_src);
            assert_same_bag(&bags[dst], &before_dst);
        } else if (src == dst) {
            assert_same_bag(&bags[src], &before_src);
        } else {
            ++moved;
            assert(count_item(&before_src, id) == count_item(&bags[src], id) + qty);
            assert(count_item(&before_dst, id) + qty == count_item(&bags[dst], id));
        }
        for (uint32_t item = 1; item <= 3; ++item) {
            uint64_t total = 0;
            for (size_t b = 0; b < 3; ++b)
                total += count_item(&bags[b], item);
            assert(total == initial[item]);
        }
    }
    assert(moved > 0 && rejected > 0);
}

static void test_inventory_edges(void)
{
    zinv_bag bag = {.capacity = 1};
    zinv_bag dst = {.capacity = 1};
    assert(zinv_add(&bag, 1, UINT32_MAX, UINT32_MAX));
    assert(zinv_add(&dst, 1, UINT32_MAX - 1, UINT32_MAX));
    zinv_bag before = bag;
    zinv_bag before_dst = dst;
    assert(!zinv_add(&bag, 1, 1, UINT32_MAX));
    assert(!zinv_transfer(&bag, &dst, 1, 2));
    assert(!zinv_transfer(&bag, &bag, 2, 1));
    assert(zinv_transfer(&bag, &bag, 1, UINT32_MAX));
    assert(!zinv_add(&bag, 1, 0, UINT32_MAX));
    assert(!zinv_remove(&bag, 1, 0));
    assert(!zinv_transfer(&bag, &dst, 1, 0));
    assert_same_bag(&bag, &before);
    assert_same_bag(&dst, &before_dst);
    assert(zinv_transfer(&bag, &dst, 1, 1));
    assert(!zinv_remove(&bag, 1, UINT32_MAX));
    assert(bag.slots[0].qty == UINT32_MAX - 1);
    assert(dst.slots[0].qty == UINT32_MAX);
}

static void test_invalid_inputs(void)
{
    zinv_bag bag = {.capacity = 1};
    zinv_bag before = bag;
    assert(!zinv_add(NULL, 1, 1, 1));
    assert(!zinv_remove(NULL, 1, 1));
    assert(!zinv_transfer(NULL, &bag, 1, 1));
    assert(!zinv_transfer(&bag, NULL, 1, 1));
    assert(!zinv_craft(&bag, NULL));
    zinv_recipe recipe = {.input_count = 1, .inputs = {{1, 1}}, .output = {2, 1, 1}};
    assert(!zinv_craft(NULL, &recipe));
    assert(!zinv_add(&bag, 0, 1, 1));
    assert(!zinv_add(&bag, 1, 1, 0));
    assert_same_bag(&bag, &before);
    bag.capacity = ZINV_SLOT_LIMIT + 1;
    assert(!zinv_add(&bag, 1, 1, 1));
}

static void test_craft(void)
{
    zinv_bag bag = {.capacity = 2};
    assert(zinv_add(&bag, 1, 4, 8));
    assert(zinv_add(&bag, 2, 3, 8));
    zinv_bag before = bag;
    zinv_recipe recipe = {
        .input_count = 3,
        .inputs = {{1, 1}, {2, 2}, {1, 2}},
        .output = {3, 2, 4},
    };
    assert(!zinv_craft(&bag, &recipe));
    assert_same_bag(&bag, &before);
    recipe.inputs[2].qty = 4;
    assert(!zinv_craft(&bag, &recipe));
    assert_same_bag(&bag, &before);
    recipe.inputs[2].qty = 3;
    assert(zinv_craft(&bag, &recipe));
    assert(count_item(&bag, 1) == 0);
    assert(count_item(&bag, 2) == 1);
    assert(count_item(&bag, 3) == 2);
}

static void test_combat(void)
{
    zcombat_hit hit = {100, 2500, 20000, 40, 70};
    zcombat_result out;
    assert(zcombat_resolve_hit(&hit, &out));
    assert(out.shield_absorbed == 40 && out.health_damage == 70);
    assert(out.overkill == 40 && out.killed);
    hit = (zcombat_hit){100, 9500, 10000, 8, 30};
    assert(zcombat_resolve_hit(&hit, &out));
    assert(out.shield_absorbed == 5 && !out.health_damage && !out.overkill && !out.killed);
    hit = (zcombat_hit){1, 2000, 15000, 0, 1};
    assert(zcombat_resolve_hit(&hit, &out));
    assert(out.health_damage == 1 && out.killed);
    hit = (zcombat_hit){UINT32_MAX, 0, UINT32_MAX, UINT32_MAX, UINT32_MAX};
    assert(zcombat_resolve_hit(&hit, &out));
    assert(out.shield_absorbed == UINT32_MAX && out.health_damage == UINT32_MAX);
    assert(out.overkill == (uint64_t)UINT32_MAX * UINT32_MAX / 10000
                           - 2 * (uint64_t)UINT32_MAX);
    assert(out.killed);
    hit.armor_bp = 9501;
    assert(!zcombat_resolve_hit(&hit, &out));
    assert(out.health_damage == UINT32_MAX);
    assert(!zcombat_resolve_hit(NULL, &out));
    assert(!zcombat_resolve_hit(&hit, NULL));
}

static void test_cooldown(void)
{
    zcombat_cooldown cooldown = {0};
    uint32_t start = UINT32_MAX - 2;
    assert(zcombat_cooldown_ready(&cooldown, start));
    assert(!zcombat_cooldown_start(&cooldown, start, UINT32_MAX));
    assert(zcombat_cooldown_start(&cooldown, start, 5));
    assert(!zcombat_cooldown_ready(&cooldown, start - 1));
    assert(!zcombat_cooldown_ready(&cooldown, UINT32_MAX));
    assert(!zcombat_cooldown_start(&cooldown, 1, 1));
    assert(zcombat_cooldown_ready(&cooldown, 2));
    assert(zcombat_cooldown_start(&cooldown, 2, 0));
    assert(zcombat_cooldown_ready(&cooldown, 2));
    assert(!zcombat_cooldown_ready(NULL, 2));
    assert(!zcombat_cooldown_start(NULL, 2, 1));
}

static void test_ranking(void)
{
    zteam_board board = {0};
    const zteam_row rows[] = {
        {.id = 9, .score = 7, .kills = 4, .objectives = 2},
        {.id = 8, .score = 8},
        {.id = 7, .score = 7, .objectives = 3},
        {.id = 3, .score = 7, .kills = 4, .objectives = 2, .deaths = UINT32_MAX},
        {.id = 2, .score = 7, .kills = 3, .objectives = 2},
    };
    const uint32_t order[] = {8, 7, 3, 9, 2};
    for (size_t i = 0; i < sizeof rows / sizeof *rows; ++i)
        assert(zteam_set(&board, rows[i]));
    for (size_t i = 0; i < board.count; ++i)
        assert(board.rows[i].id == order[i]);
    assert(zteam_set(&board, (zteam_row){.id = 8}));
    assert(board.count == 5 && board.rows[4].id == 8);
    assert(zteam_set(&board, (zteam_row){.id = 8, .score = UINT32_MAX}));
    assert(board.rows[0].id == 8);
    for (uint32_t id = 100; board.count < ZTEAM_ROW_LIMIT; ++id)
        assert(zteam_set(&board, (zteam_row){.id = id}));
    assert(!zteam_set(&board, (zteam_row){.id = 999}));
    assert(zteam_set(&board, (zteam_row){.id = 3, .score = UINT32_MAX}));
    assert(board.rows[0].id == 3 && board.count == ZTEAM_ROW_LIMIT);
    assert(!zteam_set(NULL, (zteam_row){0}));
}

int main(void)
{
    test_transfer_property();
    test_inventory_edges();
    test_invalid_inputs();
    test_craft();
    test_combat();
    test_cooldown();
    test_ranking();
    puts("zinventory tests passed");
    return 0;
}
