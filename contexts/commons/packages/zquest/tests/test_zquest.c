/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zquest/zquest.h"
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void story(void)
{
    zquest_graph g = {
        .objectives = 3, .nodes = 3, .choices = 3,
        .objective = {{9, 1, 6, 1}, {9, 3, 0, 0}, {9, 1, 0, 0}},
        .choice = {
            {.to = 1, .prerequisites = 6, .forbidden_flags = 2, .set_flags = 1},
            {.to = 2, .set_flags = 2},
            {.from = 1, .to = 2, .prerequisites = 1, .required_flags = 1, .clear_flags = 1}
        }
    };
    zquest_state s = {0}, other = {0};
    assert(zquest_validate(&g));
    assert(!zquest_choose(&g, &s, 0));
    assert(zquest_choose(&g, &other, 1));
    assert(other.node == 2 && other.flags == 2);
    assert(!zquest_emit_event(&g, &s, 8, 2));
    assert(zquest_emit_event(&g, &s, 9, 2) == 6);
    assert(s.completed == 4 && s.count[1] == 2);
    assert(zquest_emit_event(&g, &s, 9, UINT32_MAX) == 2);
    assert(s.count[1] == 3 && s.completed == 6);
    assert(!zquest_emit_event(&g, &s, 9, 1));
    assert(zquest_choose(&g, &s, 0));
    assert(!zquest_choose(&g, &s, 2));
    assert(zquest_emit_event(&g, &s, 9, 1) == 1);
    assert(zquest_choose(&g, &s, 2));
    assert(s.node == 2 && !s.flags && s.completed == 7);
    g.choice[0].to = 3;
    assert(!zquest_validate(&g));
}

static void dag(void)
{
    zquest_graph g = {.objectives = 32};
    zquest_state s = {0};
    for (unsigned i = 0; i < 32; ++i)
        g.objective[i].goal = 1;
    g.objective[0].prerequisites = UINT32_C(1) << 31;
    assert(zquest_emit_event(&g, &s, 0, 1) == UINT32_MAX - 1);
    assert(zquest_emit_event(&g, &s, 0, 1) == 1);
    g.objective[31].prerequisites = 1;
    assert(!zquest_validate(&g));
    g.objectives = 31;
    assert(!zquest_validate(&g));
    g.objectives = 33;
    assert(!zquest_validate(&g));
}

static void transfers(void)
{
    zecon_ledger l = {0};
    l.balance[0][1] = UINT64_MAX;
    l.balance[0][2] = 5;
    assert(zecon_transfer(&l, 0, 1, 1, UINT64_MAX));
    assert(!zecon_transfer(&l, 1, 0, 1, 1));
    assert(l.balance[1][1] == UINT64_MAX && l.balance[0][1] == 0);
    assert(!zecon_transfer(&l, 0, 0, 2, 1));
    assert(!zecon_transfer(&l, 0, 1, 2, 6));
    assert(!zecon_transfer(&l, 0, 1, ZECON_ASSETS, 1));
    assert(zecon_transfer(&l, 0, 1, 2, 4));
    assert(l.balance[0][2] == 1 && l.balance[1][2] == 4);
    assert(l.debits[2] == 4 && l.credits[2] == 4);
    assert(l.debits[1] == UINT64_MAX && l.credits[1] == UINT64_MAX);
}

static void shop(void)
{
    zecon_ledger l = {0};
    zecon_shop store = {1, 2, 0, 10, 5, 2};
    l.balance[1][2] = 10;
    l.balance[0][0] = 21;
    uint64_t total = 0;
    assert(!zecon_quote(&l, &store, ZECON_SELL, 1, &total));
    assert(zecon_quote(&l, &store, ZECON_BUY, 3, &total) && total == 21);
    assert(zecon_trade(&l, &store, 0, ZECON_BUY, 3));
    assert(!zecon_trade(&l, &store, 0, ZECON_BUY, 1));
    assert(l.balance[1][0] == 21 && l.balance[1][2] == 7);
    assert(zecon_quote(&l, &store, ZECON_BUY, 1, &total) && total == 11);
    assert(zecon_trade(&l, &store, 0, ZECON_SELL, 3));
    assert(l.balance[0][0] == 21 && l.balance[0][2] == 0);
    assert(l.debits[0] == 42 && l.credits[0] == 42);
    assert(l.debits[2] == 6 && l.credits[2] == 6);
    l.balance[0][2] = UINT64_MAX;
    assert(!zecon_trade(&l, &store, 0, ZECON_BUY, 1));
    assert(l.balance[0][0] == 21 && l.debits[0] == 42);
    store.step = UINT64_MAX;
    assert(!zecon_quote(&l, &store, ZECON_BUY, 2, &total));
    assert(!zecon_quote(&l, &store, ZECON_BUY, 3, &total));
    store.base = UINT64_MAX;
    assert(!zecon_quote(&l, &store, ZECON_BUY, 2, &total));
}

static void matching(void)
{
    zecon_ledger l = {0};
    zecon_book b = {.item = 1};
    l.balance[0][0] = 100;
    for (unsigned i = 1; i <= 3; ++i) {
        l.balance[i][1] = 2;
        assert(zecon_place(&l, &b, (zecon_order){i, ZECON_SELL, 2, i == 1 ? 9 : 7}));
    }
    assert(!zecon_transfer(&l, 1, 0, 1, 1));
    assert(zecon_place(&l, &b, (zecon_order){0, ZECON_BUY, 3, 10}));
    assert(l.balance[0][0] == 79 && l.balance[0][1] == 3);
    assert(l.balance[2][0] == 14 && l.balance[3][0] == 7);
    assert(b.count == 2 && b.orders[1].quantity == 1);
    assert(l.reserved[0][0] == 0 && l.reserved[3][1] == 1);
    assert(zecon_cancel(&l, &b, 1));
    assert(!zecon_cancel(&l, &b, 1));
    assert(zecon_place(&l, &b, (zecon_order){0, ZECON_BUY, 2, 6}));
    assert(l.reserved[0][0] == 12);
    assert(zecon_place(&l, &b, (zecon_order){3, ZECON_SELL, 1, 5}));
    assert(l.balance[3][0] == 13 && l.reserved[0][0] == 6);
    assert(zecon_cancel(&l, &b, 1));
    assert(l.reserved[0][0] == 0);
}

static void rollback(unsigned second)
{
    zecon_ledger l = {0};
    zecon_book b = {.item = 1};
    l.balance[0][0] = 10;
    l.balance[1][1] = l.balance[second][1] = 1;
    l.balance[2][0] = UINT64_MAX;
    assert(zecon_place(&l, &b, (zecon_order){1, ZECON_SELL, 1, 4}));
    assert(zecon_place(&l, &b, (zecon_order){second, ZECON_SELL, 1, 5}));
    unsigned char saved[sizeof b], before[sizeof l];
    memcpy(saved, &b, sizeof b);
    memcpy(before, &l, sizeof l);
    assert(!zecon_place(&l, &b, (zecon_order){0, ZECON_BUY, 2, 5}));
    assert(!zecon_place(&l, &b, (zecon_order){0, ZECON_BUY, 2, UINT64_MAX}));
    assert(!memcmp(saved, &b, sizeof b));
    assert(!memcmp(before, &l, sizeof l));
}

static void quest_chain(void)
{
    zqst_quests q = {0};
    uint32_t one = 1, two[2] = {1, 3}, zero = 0;
    uint32_t sifter, strike, finale;
    assert(!zqst_quest_add(&q, &zero, 1, &sifter));
    assert(zqst_quest_add(&q, &one, 1, &sifter));
    assert(zqst_quest_add(&q, two, 2, &strike));
    assert(zqst_quest_add(&q, &one, 1, &finale));
    assert(zqst_quest_require(&q, finale, sifter));
    assert(zqst_quest_require(&q, finale, strike));
    assert(q.quest[finale].status == ZQST_LOCKED);
    assert(!zqst_quest_require(&q, sifter, sifter));
    assert(!zqst_quest_require(&q, sifter, finale));
    assert(!zqst_quest_require(&q, finale, strike));
    assert(!q.quest[sifter].prerequisites[0]);
    assert(!zqst_quest_start(&q, finale));
    assert(!zqst_quest_progress(&q, sifter, 0, 1));
    assert(zqst_quest_start(&q, sifter) && zqst_quest_progress(&q, sifter, 0, 9));
    assert(q.quest[sifter].status == ZQST_COMPLETED);
    assert(q.quest[finale].status == ZQST_LOCKED);
    assert(zqst_quest_start(&q, strike) && zqst_quest_progress(&q, strike, 1, 2));
    assert(zqst_quest_progress(&q, strike, 0, 1));
    assert(q.quest[strike].status == ZQST_ACTIVE);
    assert(zqst_quest_progress(&q, strike, 1, UINT32_MAX));
    assert(q.quest[strike].progress[1] == 3);
    assert(q.quest[finale].status == ZQST_AVAILABLE);
    assert(zqst_quest_start(&q, finale) && zqst_quest_fail(&q, finale));
    assert(!zqst_quest_progress(&q, finale, 0, 1));
    assert(!zqst_quest_start(&q, 3) && !zqst_quest_fail(&q, UINT32_MAX));
}

static void dialogue(void)
{
    static const zqst_dialogue d = {
        .count = 2,
        .node = {
            {.text_id = 1, .choices = 2, .choice = {
                {.next = 0, .forbidden_flags = 1, .set_flags = 1},
                {.next = 1, .required_flags = 1, .set_flags = 2}}},
            {.text_id = 2, .choices = 1, .choice = {{.next = ZQST_END}}}
        }
    };
    uint32_t node = 0;
    uint64_t flags = 0;
    assert(zqst_dialogue_valid(&d));
    assert(zqst_dialogue_visible(&d, 0, flags) == 1);
    assert(!zqst_dialogue_choose(&d, &node, &flags, 1));
    assert(!zqst_dialogue_choose(&d, &node, &flags, 4));
    assert(!node && !flags);
    assert(zqst_dialogue_choose(&d, &node, &flags, 0));
    assert(zqst_dialogue_visible(&d, 0, flags) == 2);
    assert(zqst_dialogue_choose(&d, &node, &flags, 1));
    assert(node == 1 && flags == 3);
    assert(zqst_dialogue_choose(&d, &node, &flags, 0));
    assert(node == ZQST_END && !zqst_dialogue_choose(&d, &node, &flags, 0));
    node = 2;
    assert(!zqst_dialogue_choose(&d, &node, &flags, 0));
    zqst_dialogue bad = d;
    bad.node[1].choice[0].next = 2;
    node = 0;
    assert(!zqst_dialogue_valid(&bad) && !zqst_dialogue_choose(&bad, &node, &flags, 1));
}

static void triggers(void)
{
    zqst_zones z = {0};
    zqst_tracker t = {0};
    zqst_zone room = {.shape = ZQST_BOX, .tag = 7, .half = {2, 2, 2}};
    zqst_zone lane = {.shape = ZQST_SPHERE, .tag = 8, .center = {10}, .radius = 1};
    uint32_t id, n = 9;
    zqst_event e[ZQST_ZONES];
    assert(zqst_zone_add(&z, &room, &id) && zqst_zone_add(&z, &lane, &id));
    lane.radius = NAN;
    assert(!zqst_zone_add(&z, &lane, &id));
    const float out[3] = {5, 0, 0}, edge[3] = {2, 0, 0}, mid[3] = {0};
    const float nan3[3] = {0, NAN, 0}, ball[3] = {11, 0, 0};
    assert(zqst_zones_update(&z, &t, out, e, &n) && !n);
    assert(zqst_zones_update(&z, &t, edge, e, &n) && n == 1);
    assert(e[0].edge == ZQST_ENTER && e[0].tag == 7);
    assert(zqst_zones_update(&z, &t, mid, e, &n) && n == 1 && e[0].edge == ZQST_STAY);
    assert(!zqst_zones_update(&z, &t, nan3, e, &n) && t.inside == 1 && n == 1);
    assert(zqst_zones_update(&z, &t, ball, e, &n) && n == 2);
    assert(e[0].edge == ZQST_EXIT && e[1].edge == ZQST_ENTER && e[1].tag == 8);
    assert(zqst_zones_update(&z, &t, out, e, &n) && n == 1 && e[0].edge == ZQST_EXIT);
    assert(zqst_zones_update(&z, &t, out, e, &n) && !n);
}

/* c - h cancels to exactly zero here; p - c would round x=-1 back inside. */
static void extreme_triggers(void)
{
    const zqst_zone huge[2] = {
        {.shape = ZQST_BOX, .center = {FLT_MAX}, .half = {FLT_MAX, 1, 1}},
        {.shape = ZQST_SPHERE, .center = {FLT_MAX}, .radius = FLT_MAX}
    };
    const float origin[3] = {0}, past[3] = {-1, 0, 0};
    for (unsigned i = 0; i < 2; ++i) {
        zqst_zones z = {0};
        zqst_tracker t = {0};
        zqst_event e[ZQST_ZONES];
        uint32_t id, n = 0;
        assert(zqst_zone_add(&z, &huge[i], &id));
        assert(zqst_zones_update(&z, &t, origin, e, &n));
        assert(n == 1 && e[0].edge == ZQST_ENTER);
        assert(zqst_zones_update(&z, &t, past, e, &n));
        assert(n == 1 && e[0].edge == ZQST_EXIT && !t.inside);
    }
}

static void stacks(zqst_inventory *v)
{
    assert(zqst_inventory_init(v, 3, 100));
    assert(zqst_item_define(v, (zqst_item){1, 10, 2, 0}));
    assert(zqst_item_define(v, (zqst_item){2, 1, 5, 1u << ZQST_RIGHT_HAND}));
    assert(!zqst_item_define(v, (zqst_item){1, 1, 1, 0}));
    assert(zqst_inventory_add(v, 1, 15) && zqst_inventory_add(v, 2, 1));
    zqst_inventory before = *v;
    assert(!zqst_inventory_add(v, 1, 6));  /* capacity */
    assert(!zqst_inventory_add(v, 2, 1));  /* no empty slot */
    assert(!zqst_inventory_add(v, 1, 40)); /* weight */
    assert(!zqst_inventory_add(v, 9, 1));
    assert(!zqst_inventory_remove(v, 1, 16));
    assert(!memcmp(&before, v, sizeof before));
    assert(zqst_inventory_weight(v) == 35);
    assert(zqst_inventory_remove(v, 1, 9) && zqst_inventory_count(v, 1) == 6);
    assert(zqst_inventory_split(v, 0, 2) && v->bag[0].count == 4);
    assert(!zqst_inventory_split(v, 0, 4));
    assert(zqst_inventory_merge(v, 1, 0) && v->bag[0].count == 6);
    assert(!v->bag[1].count && !zqst_inventory_merge(v, 2, 0));
}

static void equipment(void)
{
    zqst_inventory v, w;
    stacks(&v);
    stacks(&w);
    assert(zqst_digest(nullptr, &v) == zqst_digest(nullptr, &w));
    uint64_t start = zqst_digest(nullptr, &v), weight = zqst_inventory_weight(&v);
    assert(!zqst_equip(&v, 0, ZQST_RIGHT_HAND));
    assert(!zqst_equip(&v, 2, ZQST_HEAD));
    assert(zqst_equip(&v, 2, ZQST_RIGHT_HAND));
    assert(v.equipped[ZQST_RIGHT_HAND] == 2 && !zqst_inventory_count(&v, 2));
    assert(zqst_inventory_weight(&v) == weight && zqst_digest(nullptr, &v) != start);
    assert(zqst_inventory_add(&v, 1, 24)); /* bag now full */
    zqst_inventory full = v;
    assert(!zqst_unequip(&v, ZQST_RIGHT_HAND) && !memcmp(&full, &v, sizeof v));
    assert(zqst_inventory_remove(&v, 1, 24) && zqst_unequip(&v, ZQST_RIGHT_HAND));
    assert(zqst_inventory_count(&v, 2) == 1 && !zqst_unequip(&v, ZQST_RIGHT_HAND));
    /* It returned to the first empty slot, so the layout is now different. */
    assert(v.bag[1].item == 2 && !v.bag[2].count);
    uint64_t moved = zqst_digest(nullptr, &v);
    assert(moved != start);
    assert(zqst_equip(&v, 1, ZQST_RIGHT_HAND));
    assert(zqst_unequip(&v, ZQST_RIGHT_HAND));
    assert(zqst_digest(nullptr, &v) == moved);
    /* Weight alone refuses this: the bag has ample room. */
    assert(zqst_inventory_init(&w, 4, 9));
    assert(zqst_item_define(&w, (zqst_item){1, 10, 5, 0}));
    assert(!zqst_inventory_add(&w, 1, 2) && !zqst_inventory_count(&w, 1));
    assert(zqst_inventory_add(&w, 1, 1));
}

/* Pins the byte order of the fingerprint across compilers and hosts. */
static void digest_vector(void)
{
    zqst_quests q = {0};
    uint32_t goal = 1, id;
    assert(zqst_digest(nullptr, nullptr) ==
           UINT64_C(9808874869469701221));
    assert(zqst_quest_add(&q, &goal, 1, &id));
    assert(zqst_digest(&q, nullptr) == UINT64_C(3054163442344398884));
}

int main(void)
{
    story();
    dag();
    transfers();
    shop();
    matching();
    rollback(0);
    rollback(2);
    quest_chain();
    dialogue();
    triggers();
    extreme_triggers();
    equipment();
    digest_vector();
    puts("zquest tests passed");
    return 0;
}
