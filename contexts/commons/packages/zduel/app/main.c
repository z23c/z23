/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zduel/zduel.h"
#include <inttypes.h>
#include <stdio.h>

/* A sparring partner against a master duelist, printed as a short log. */
int main(void)
{
    zduel_match match;
    zduel_events events;
    if (!zduel_init(&match))
        return 1;
    while (match.tick < 20000 && match.fighter[0].hp > 0 && match.fighter[1].hp > 0) {
        zduel_input input[ZDUEL_FIGHTERS];
        if (!zduel_ai_decide(&match, 0, 1, &input[0])
            || !zduel_ai_decide(&match, 1, 2, &input[1])
            || !zduel_step(&match, input, &events))
            return 1;
        for (uint32_t i = 0; i < ZDUEL_FIGHTERS; ++i)
            if (events.flags[i] & (ZDUEL_EV_HIT | ZDUEL_EV_PARRIED))
                printf("t=%" PRIu32 " fighter %" PRIu32 " %s hp=%" PRId32 "\n",
                       match.tick, i,
                       events.flags[i] & ZDUEL_EV_HIT ? "hit" : "parries",
                       match.fighter[i].hp);
    }
    printf("end t=%" PRIu32 " hp=%" PRId32 " %" PRId32 "\n", match.tick,
           match.fighter[0].hp, match.fighter[1].hp);
    return 0;
}
