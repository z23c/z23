/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdeck/zdeck.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

enum { cards = 32, limit = 5 };

struct game {
    struct zdk_deck deck;
    struct zdk_card_inst storage[4][cards];
};

static struct zdk_card_inst card(uint32_t id)
{
    return (struct zdk_card_inst){id, id % 7, (uint16_t)(id % 4), (uint8_t)(id & 1)};
}

static void setup(struct game *g, uint64_t seed)
{
    assert(zdk_deck_init(&g->deck, seed, limit, g->storage[0], cards, g->storage[1], cards,
                         g->storage[2], cards, g->storage[3], cards));
    for (uint32_t i = 0; i < cards; ++i)
        assert(zdk_deck_add_card(&g->deck, ZDK_ZONE_DRAW, card(i)));
    assert(zdk_deck_shuffle_draw(&g->deck));
}

static void conserved(const struct zdk_deck *d)
{
    bool seen[cards] = {};
    uint32_t total = 0;
    for (unsigned z = 0; z < 4; ++z) {
        const struct zdk_pile *p = &d->zones[z];
        assert(p->count <= p->cap);
        total += p->count;
        for (uint32_t i = 0; i < p->count; ++i) {
            struct zdk_card_inst c = p->cards[i];
            assert(c.instance_id < cards);
            assert(!seen[c.instance_id]);
            seen[c.instance_id] = true;
            struct zdk_card_inst expected = card(c.instance_id);
            assert(c.def_id == expected.def_id);
            assert(c.cost == expected.cost);
            assert(c.flags == expected.flags);
        }
    }
    assert(total == cards);
    assert(d->zones[ZDK_ZONE_HAND].count <= limit);
}

static void shuffle_test(void)
{
    struct game a, b, c;
    setup(&a, 0);
    setup(&b, 0);
    setup(&c, 1);
    bool different = false;
    for (unsigned i = 0; i < cards; ++i) {
        assert(a.storage[0][i].instance_id == b.storage[0][i].instance_id);
        different |= a.storage[0][i].instance_id != c.storage[0][i].instance_id;
    }
    assert(different);
    conserved(&a.deck);
    conserved(&c.deck);
}

static uint64_t play(void)
{
    struct game g;
    setup(&g, 42);
    struct zdk_deck *d = &g.deck;
    struct zdk_pile *hand = &d->zones[ZDK_ZONE_HAND];
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned turn = 0; turn < 100; ++turn) {
        uint32_t n;
        assert(zdk_deck_draw(d, UINT32_MAX, true, &n));
        assert(n == limit);
        conserved(d);
        assert(zdk_deck_draw(d, 1, true, &n));
        assert(n == 0);
        assert(!zdk_deck_add_card(d, ZDK_ZONE_HAND, card(99)));
        assert(!zdk_deck_move(d, ZDK_ZONE_DRAW, ZDK_ZONE_HAND, g.storage[0][0].instance_id));
        while (hand->count) {
            uint32_t id = hand->cards[0].instance_id;
            hash = (hash ^ (uint8_t)id) * UINT64_C(1099511628211);
            bool exile = turn % 10 == 0 && hand->count == limit;
            enum zdk_zone dest = exile ? ZDK_ZONE_EXILE : ZDK_ZONE_DISCARD;
            assert(zdk_deck_move(d, ZDK_ZONE_HAND, dest, id));
            conserved(d);
        }
    }
    assert(d->zones[ZDK_ZONE_EXILE].count == 10);
    assert(d->reshuffle_count > 10);
    return hash;
}

static void deck_errors(void)
{
    struct game g;
    setup(&g, 0);
    struct zdk_deck *d = &g.deck;
    uint32_t n = 99;
    assert(!zdk_deck_draw(nullptr, 1, true, &n));
    assert(n == 0);
    assert(!zdk_deck_draw(d, 1, true, nullptr));
    assert(!zdk_deck_shuffle_draw(nullptr));
    assert(!zdk_deck_add_card(nullptr, ZDK_ZONE_DRAW, card(1)));
    assert(!zdk_deck_add_card(d, (enum zdk_zone)-1, card(90)));
    assert(!zdk_deck_move(d, 4, 1, 0));
    assert(!zdk_deck_move(d, 0, 4, 0));
    assert(!zdk_deck_move(d, 0, 0, 0));
    assert(!zdk_deck_move(d, 0, 1, 90));
    for (unsigned z = 0; z < 4; ++z) {
        if (z)
            assert(zdk_deck_move(d, ZDK_ZONE_DRAW, z, z));
        assert(!zdk_deck_add_card(d, (z + 1) % 4, card(z)));
    }
    conserved(d);
}

static void refill_test(void)
{
    struct zdk_card_inst a[1], b[4], c[2], e[1];
    struct zdk_deck d;
    assert(!zdk_deck_init(&d, 7, 5, a, 1, b, 4, c, 2, e, 1));
    assert(!d.zones[0].cards && !d.max_hand && !d.rng_state);
    assert(!zdk_deck_init(&d, 7, 4, a, 1, b, 4, c, 2, nullptr, 1));
    assert(zdk_deck_init(&d, 7, 4, a, 1, b, 4, c, 2, e, 1));
    uint32_t empty = 99;
    assert(zdk_deck_draw(&d, 1, true, &empty));
    assert(empty == 0);
    assert(zdk_deck_add_card(&d, ZDK_ZONE_DRAW, card(1)));
    assert(zdk_deck_add_card(&d, ZDK_ZONE_DISCARD, card(2)));
    assert(zdk_deck_add_card(&d, ZDK_ZONE_DISCARD, card(3)));
    uint32_t n = 99;
    assert(!zdk_deck_draw(&d, 2, true, &n));
    assert(n == 0 && d.rng_state == 7 && d.reshuffle_count == 0);
    assert(d.zones[0].count == 1 && d.zones[2].count == 2);
    assert(zdk_deck_draw(&d, 3, false, &n));
    assert(n == 1 && b[0].instance_id == 1);
    assert(zdk_deck_move(&d, ZDK_ZONE_DISCARD, ZDK_ZONE_EXILE, 2));
    assert(zdk_deck_draw(&d, 0, true, &n));
    assert(n == 0 && d.reshuffle_count == 0);
    d.reshuffle_count = UINT32_MAX;
    assert(!zdk_deck_draw(&d, 1, true, &n));
    assert(n == 0 && d.reshuffle_count == UINT32_MAX);
    assert(d.zones[2].count == 1 && d.zones[1].count == 1);
    d.reshuffle_count = 0;
    assert(zdk_deck_draw(&d, 3, true, &n));
    assert(n == 1 && b[1].instance_id == 3 && d.reshuffle_count == 1);
}

static void stack_test(void)
{
    struct zdk_stack st;
    struct zdk_effect buf[4], out = {.effect_id = 7};
    bool has = true;
    assert(!zdk_stack_init(&st, nullptr, 4));
    assert(!st.items && !st.count && !st.cap);
    assert(!zdk_stack_pop_next_live(nullptr, &out, &has));
    assert(!has && !out.effect_id);
    assert(zdk_stack_init(&st, buf, 4));
    for (uint32_t i = 1; i <= 3; ++i) {
        struct zdk_effect eff = {.effect_id = i, .magnitude = -7};
        assert(zdk_stack_push(&st, eff));
        assert(!zdk_stack_push(&st, eff));
    }
    struct zdk_effect counter = {.effect_id = 4, .target_id = 3};
    assert(zdk_stack_push(&st, counter));
    assert(!zdk_stack_push(&st, (struct zdk_effect){.effect_id = 5}));
    assert(!zdk_stack_pop_next_live(&st, nullptr, &has));
    assert(!has && st.count == 4);
    assert(zdk_stack_pop_next_live(&st, &out, &has));
    assert(has && out.effect_id == 4);
    assert(zdk_stack_cancel(&st, out.target_id));
    assert(!zdk_stack_cancel(&st, 3));
    assert(zdk_stack_pop_next_live(&st, &out, &has));
    assert(has && out.effect_id == 2 && out.magnitude == -7);
    assert(zdk_stack_cancel(&st, 1));
    assert(zdk_stack_pop_next_live(&st, &out, &has));
    assert(!has && !out.effect_id && !out.magnitude && !st.count);
}

int main(void)
{
    shuffle_test();
    deck_errors();
    refill_test();
    stack_test();
    uint64_t hash = play();
    assert(hash == UINT64_C(0xfe859bea280bb6eb));
    printf("100 turns FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
