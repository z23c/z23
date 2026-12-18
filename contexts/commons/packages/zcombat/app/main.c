/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcombat/zcombat.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zcombat_team teams[] = {{1, 0, 1500}, {2, 0, 1500}};
    uint32_t slots[2], rng = 42;
    zcombat_bracket final = {slots, 2, 0};
    zcombat_actor attacker = {.hp = 50, .resource = 5};
    zcombat_actor defender = {.hp = 20, .fire = 100};
    zcombat_ability flare = {ZCOMBAT_FIRE, 40, 5, 2, 0, 1000};
    if (!zcombat_bracket_seed(&final, teams, 2) ||
        !zcombat_cast(&attacker, &defender, &flare, &rng) || defender.hp)
        return 1;
    if (!zcombat_score(&teams[0], 3) ||
        !zcombat_elo_update(&teams[0], &teams[1], 2, 32) ||
        !zcombat_advance(&final, &teams[0].id, 1))
        return 1;
    printf("Champion %" PRIu32 " earned %" PRIu32 " points, rating %" PRId32 "\n",
           slots[0], teams[0].score, teams[0].rating);
    return 0;
}
