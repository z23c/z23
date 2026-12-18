/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zloot/zloot.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

static void audit(void)
{
    const struct zlt_entry table[] = {
        {1, 5, 1, 3, false}, {2, 3, 2, 4, false}, {3, 2, 1, 1, true}
    };
    uint64_t seed = 276, replay = seed, total;
    uint64_t hash = UINT64_C(14695981039346656037);
    unsigned hits[3] = {0};
    assert(zlt_table_validate(table, 3, &total) && total == 10);
    for (unsigned i = 0; i < 10000; ++i) {
        struct zlt_drop a, b;
        assert(zlt_roll_table(table, 3, &seed, NULL, &a));
        assert(zlt_roll_table(table, 3, &replay, NULL, &b));
        assert(a.item_id == b.item_id && a.qty == b.qty && seed == replay);
        assert(!a.pity_triggered && a.item_id >= 1 && a.item_id <= 3);
        const struct zlt_entry *e = &table[a.item_id - 1];
        assert(a.qty >= e->min_qty && a.qty <= e->max_qty);
        ++hits[a.item_id - 1];
        hash = (hash ^ a.item_id) * UINT64_C(1099511628211);
        hash = (hash ^ a.qty) * UINT64_C(1099511628211);
    }
    for (unsigned i = 0; i < 3; ++i) {
        unsigned expected = 10000 * table[i].weight / total;
        unsigned error = hits[i] > expected ? hits[i] - expected : expected - hits[i];
        assert(error * 50 < expected);
    }
    assert(hash == UINT64_C(0xc850ca87b6439dd4));
    printf("zloot: %u/%u/%u FNV-1a-64 %016" PRIx64 "\n", hits[0], hits[1], hits[2], hash);
}

static void pity_boundaries(void)
{
    struct zlt_entry table[] = {{1, UINT32_MAX, 1, 1, false}, {2, 1, 1, 1, true}};
    struct zlt_pity_state p = {.hard_pity_threshold = 4};
    struct zlt_drop d;
    uint64_t seed = 0;
    for (unsigned i = 1; i < 4; ++i) {
        assert(zlt_roll_table(table, 2, &seed, &p, &d));
        assert(d.item_id == 1 && !d.pity_triggered && p.misses_since_rare == i);
    }
    assert(zlt_roll_table(table, 2, &seed, &p, &d));
    assert(d.item_id == 2 && d.pity_triggered && !p.misses_since_rare);

    table[0].weight = 1;
    table[1].weight = 0;
    p = (struct zlt_pity_state){0, 0, 1, UINT32_MAX};
    assert(zlt_roll_table(table, 2, &seed, &p, &d));
    assert(d.item_id == 1 && p.misses_since_rare == 1);
    assert(zlt_roll_table(table, 2, &seed, &p, &d));
    assert(d.item_id == 2 && !d.pity_triggered && !p.misses_since_rare);
}

static void limits(void)
{
    struct zlt_entry table[] = {
        {1, UINT32_MAX, 0, UINT32_MAX, false},
        {2, UINT32_MAX, UINT32_MAX, UINT32_MAX, true}
    };
    uint64_t seed = 0, total;
    struct zlt_drop d;
    struct zlt_pity_state p = {.misses_since_rare = UINT32_MAX};
    assert(zlt_table_validate(table, 2, &total) && total == 2ULL * UINT32_MAX);
    assert(zlt_roll_table(table, 1, &seed, &p, &d));
    assert(d.qty == UINT32_C(0xa1b965f4) && p.misses_since_rare == UINT32_MAX);
    p.hard_pity_threshold = UINT32_MAX;
    p.soft_bonus_weight = UINT32_MAX;
    assert(zlt_roll_table(table, 2, &seed, &p, &d));
    assert(d.pity_triggered && d.qty == UINT32_MAX && !p.misses_since_rare);
    p.hard_pity_threshold = 1;
    assert(!zlt_roll_table(table, 1, &seed, &p, &d));
    p.hard_pity_threshold = 0;
    p.misses_since_rare = 7;
    assert(zlt_roll_table(table + 1, 1, &seed, &p, &d));
    assert(!d.pity_triggered && !p.misses_since_rare);
}

static void bad_tables(void)
{
    struct zlt_entry e = {1, 1, 0, 1, false};
    struct zlt_drop d = {9, 8, false};
    struct zlt_pity_state p = {3, 4, 0, 0};
    uint64_t total = 42, seed = 17;
    assert(!zlt_table_validate(NULL, 1, &total));
    assert(!zlt_table_validate(&e, 0, &total));
    assert(!zlt_table_validate(&e, 1, NULL));
    assert(!zlt_roll_table(&e, 1, NULL, &p, &d));
    assert(!zlt_roll_table(&e, 1, &seed, &p, NULL));
    assert(!zlt_roll_table(NULL, 1, &seed, &p, &d));
    assert(!zlt_roll_table(&e, 1, &seed, &p, &d));
    e.item_id = 0;
    assert(!zlt_table_validate(&e, 1, &total));
    e.item_id = 1;
    e.min_qty = 2;
    assert(!zlt_table_validate(&e, 1, &total));
    e.min_qty = e.weight = 0;
    assert(!zlt_table_validate(&e, 1, &total));
    assert(!zlt_roll_table(&e, 1, &seed, NULL, &d));
    assert(total == 42 && seed == 17 && p.misses_since_rare == 3 && d.item_id == 9);
}

static void cycles(void)
{
    enum { N = 64 };
    uint32_t src[N], a[N], b[N], x, y;
    struct zlt_bag left, right;
    for (unsigned i = 0; i < N; ++i)
        src[i] = i + 1;
    assert(zlt_bag_init(&left, a, N, 99));
    assert(zlt_bag_init(&right, b, N, 99));
    assert(!zlt_bag_draw(&left, &x));
    for (unsigned cycle = 0; cycle < 20; ++cycle) {
        bool seen[N + 1] = {false};
        assert(zlt_bag_refill_shuffle(&left, src, N));
        assert(zlt_bag_refill_shuffle(&right, src, N));
        assert(left.rng_state == 99 + (cycle + 1) * (N - 1) * UINT64_C(0x9e3779b97f4a7c15));
        for (unsigned i = 0; i < N; ++i) {
            assert(zlt_bag_draw(&left, &x));
            assert(zlt_bag_draw(&right, &y));
            assert(x == y && x >= 1 && x <= N && !seen[x]);
            seen[x] = true;
        }
        assert(!zlt_bag_draw(&left, &x));
    }
}

static void bag_edges(void)
{
    struct zlt_bag bag;
    uint32_t items[] = {1, 2, 3}, id;
    assert(!zlt_bag_init(NULL, items, 3, 0));
    assert(!zlt_bag_init(&bag, NULL, 3, 0));
    assert(!zlt_bag_init(&bag, items, 0, 0));
    assert(zlt_bag_init(&bag, items, 3, 0));
    assert(!zlt_bag_refill_shuffle(NULL, items, 3));
    assert(!zlt_bag_refill_shuffle(&bag, NULL, 3));
    assert(!zlt_bag_refill_shuffle(&bag, items, 0));
    assert(!zlt_bag_refill_shuffle(&bag, items, UINT32_MAX));
    assert(zlt_bag_refill_shuffle(&bag, items, 3));
    assert(!zlt_bag_draw(NULL, &id));
    assert(!zlt_bag_draw(&bag, NULL));
    assert(zlt_bag_draw(&bag, &id) && id == 3);
    assert(zlt_bag_refill_shuffle(&bag, items + 1, 1));
    assert(zlt_bag_draw(&bag, &id) && id == 1);
    assert(!zlt_bag_draw(&bag, &id));
}

int main(void)
{
    audit();
    pity_boundaries();
    limits();
    bad_tables();
    cycles();
    bag_edges();
    return 0;
}
