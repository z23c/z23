/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcombat/zcombat.h"
#include <assert.h>

static void damage(void)
{
    zcombat_actor a = {.hp = 100, .armor = 100, .fire = 200, .ice = 300};
    assert(zcombat_damage(&a, ZCOMBAT_PHYSICAL, 41) == 20);
    assert(zcombat_damage(&a, ZCOMBAT_FIRE, 41) == 13);
    assert(zcombat_damage(&a, ZCOMBAT_ICE, 41) == 10);
    assert(zcombat_damage(&a, (zcombat_type)9, 1) == 0);
    assert(zcombat_damage(&a, ZCOMBAT_TRUE, UINT32_MAX) == 57);
    assert(!a.hp);
    a.hp = a.armor = UINT32_MAX;
    assert(zcombat_damage(&a, ZCOMBAT_PHYSICAL, UINT32_MAX) == 99);
}

static void casting(void)
{
    zcombat_status effects[] = {{2, 5, ZCOMBAT_FIRE, false}, {1, 3, ZCOMBAT_TRUE, true}};
    zcombat_actor a = {.hp = 30, .resource = 10, .fire = 100, .effects = effects, .count = 2};
    zcombat_actor b = {.hp = 100};
    zcombat_ability spell = {ZCOMBAT_ICE, 10, 5, 2, 0, 2500};
    uint32_t seed = 1;
    assert(zcombat_cast(&a, &b, &spell, &seed));
    assert(seed == 1015568748 && b.hp == 74 && a.resource == 5);
    assert(!zcombat_cast(&a, &b, &spell, &seed));
    assert(seed == 1015568748 && b.hp == 74 && a.resource == 5);
    zcombat_tick(&a);
    zcombat_cooldown(&spell);
    assert(spell.remaining == 1 && a.hp == 28 && !effects[1].ticks);
    zcombat_tick(&a);
    zcombat_tick(&a);
    zcombat_cooldown(&spell);
    assert(a.hp == 26 && !effects[0].ticks);
    assert(zcombat_cast(&a, &b, &spell, &seed));
    assert(b.hp == 64 && !a.resource && seed == 1586005467);
    spell.remaining = 0;
    assert(!zcombat_cast(&a, &b, &spell, &seed));
    assert(seed == 1586005467 && b.hp == 64 && !spell.remaining);
}

static void critical_limits(void)
{
    zcombat_actor a = {.hp = 1}, b = {.hp = UINT32_MAX};
    zcombat_ability spell = {ZCOMBAT_TRUE, UINT32_MAX, 0, 0, 0, 10001};
    uint32_t seed = 0;
    assert(!zcombat_cast(&a, &b, &spell, &seed));
    spell.crit_per_10000 = 10000;
    assert(zcombat_cast(&a, &b, &spell, &seed));
    assert(!b.hp && !zcombat_cast(&a, &b, &spell, &seed));
}

static void limits(void)
{
    zcombat_status buff = {1, UINT32_MAX, ZCOMBAT_TRUE, true};
    zcombat_actor a = {.hp = 1, .effects = &buff, .count = 1};
    zcombat_actor b = {.hp = UINT32_MAX};
    zcombat_ability spell = {.type = ZCOMBAT_TRUE, .power = 1};
    uint32_t seed = 1;
    assert(zcombat_cast(&a, &b, &spell, &seed) && !b.hp);
    zcombat_tick(&a);
    b.hp = 2;
    assert(zcombat_cast(&a, &b, &spell, &seed) && b.hp == 1);

    zcombat_projectile p = {.ticks = 1};
    assert(zcombat_travel(&p, (zcombat_vec){1, 0, 0}, 0) == ZCOMBAT_EXPIRED);
    zcombat_team first = {.id = 1}, second = {.id = 2};
    assert(zcombat_elo_update(&first, &second, 0, 1));
    assert(first.rating == -1 && second.rating == 1);
}

static void travel(void)
{
    zcombat_vec center = {5, 3, 4};
    zcombat_projectile p = {{0}, {10, 0, 0}, 2};
    assert(zcombat_travel(&p, center, 4) == ZCOMBAT_MOVED);
    assert(p.position.x == 10 && p.ticks == 1);
    assert(zcombat_travel(&p, center, 5) == ZCOMBAT_EXPIRED);
    assert(p.position.x == 20);
    p = (zcombat_projectile){{0}, {10, 0, 0}, 1};
    assert(zcombat_travel(&p, center, 5) == ZCOMBAT_HIT);
    assert(zcombat_travel(&p, center, 5) == ZCOMBAT_EXPIRED);
    p = (zcombat_projectile){center, {0}, 1};
    assert(zcombat_travel(&p, center, 0) == ZCOMBAT_HIT);
    p = (zcombat_projectile){{-10000, -10000, -10000}, {10000, 10000, 10000}, 3};
    assert(zcombat_travel(&p, center, UINT32_MAX) == ZCOMBAT_INVALID);
    assert(p.ticks == 3);
    assert(zcombat_travel(&p, center, 0) == ZCOMBAT_MOVED);
    assert(zcombat_travel(&p, (zcombat_vec){10000, 10000, 10000}, 0) == ZCOMBAT_HIT);
    p.ticks = 2;
    assert(zcombat_travel(&p, center, 1) == ZCOMBAT_EXPIRED);
    assert(!p.ticks);
}

static void ratings(void)
{
    zcombat_team a = {1, 0, 1500}, b = {2, 0, 1500};
    assert(zcombat_elo_update(&a, &b, 1, 32));
    assert(a.rating == 1500 && b.rating == 1500);
    assert(zcombat_elo_update(&a, &b, 2, 32));
    assert(a.rating == 1516 && b.rating == 1484);
    assert(zcombat_elo_update(&a, &b, 0, 32));
    assert(a.rating == 1499 && b.rating == 1501);
    a.rating = 1901;
    assert(zcombat_elo_update(&a, &b, 0, 32));
    assert(a.rating == 1872 && b.rating == 1530);
    a.rating = INT32_MIN;
    b.rating = INT32_MAX;
    assert(!zcombat_elo_update(&a, &b, 0, UINT16_MAX));
    assert(a.rating == INT32_MIN && b.rating == INT32_MAX);
    assert(!zcombat_elo_update(&a, &b, 3, 32));
    assert(zcombat_elo_update(&a, &b, 2, 32));
    assert(a.rating == INT32_MIN + 32 && b.rating == INT32_MAX - 32);
}

static void tournament(void)
{
    zcombat_team teams[] = {{5, 0, 20}, {3, 1, 10}, {2, 1, 10}, {4, 1, 9}, {1, 0, 11}};
    assert(zcombat_score(&teams[4], 1));
    assert(!zcombat_score(&teams[4], UINT32_MAX));
    zcombat_scoreboard(teams, 5);
    for (size_t i = 0; i < 5; ++i)
        assert(teams[i].id == i + 1);
    uint32_t slots[8] = {0};
    zcombat_bracket b = {slots, 7, 0};
    assert(!zcombat_bracket_seed(&b, teams, 5));
    b.capacity = 8;
    assert(zcombat_bracket_seed(&b, teams, 5));
    const uint32_t pairs[] = {1, 0, 4, 5, 2, 0, 3, 0};
    uint32_t winners[] = {1, 5, 2, 0};
    assert(!zcombat_advance(&b, winners, 4));
    assert(b.count == 8);
    for (size_t i = 0; i < 8; ++i)
        assert(slots[i] == pairs[i]);
    winners[3] = 3;
    assert(zcombat_advance(&b, winners, 4));
    assert(!zcombat_advance(&b, (uint32_t[]){2, 5}, 2));
    assert(zcombat_advance(&b, (uint32_t[]){5, 3}, 2));
    assert(zcombat_advance(&b, (uint32_t[]){3}, 1));
    assert(b.count == 1 && slots[0] == 3);
    assert(!zcombat_advance(&b, winners, 1));
    teams[1].id = 1;
    assert(!zcombat_bracket_seed(&b, teams, 2));
    assert(zcombat_bracket_seed(&b, teams, 1) && slots[0] == 1);
}

int main(void)
{
    damage();
    casting();
    critical_limits();
    limits();
    travel();
    ratings();
    tournament();
    return 0;
}
