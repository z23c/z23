/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zability/zability.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zab_actor actor = {0};
    struct zab_memory memory = {0};
    struct zab_sensor guard = {{0}, {1, 0, 0}, 10, 0.5f, 8};
    const struct zab_spec cast = {1, 1, 5, 500, 0, 1, 2};
    const struct zab_effect stun = {1, ZAB_MOD_ADD, 0, 0, 100, 1};
    const float pos[] = {3, 4, 0};
    float confidence, score, mana;
    uint32_t target;
    if (!zab_attr_define(&actor.attrs, 1, 20, 0, 20)
        || !zab_grant(&actor, &cast) || !zab_apply_effect(&actor, &stun, 0)
        || zab_activate(&actor, 1, 99)) return 1;
    zab_tick(&actor, 100);
    if (!zab_perception_check_sound(&guard, pos, 1, &confidence)
        || !zab_memory_record(&memory, 42, pos, confidence, 99)
        || !zab_perception_check_vision(&guard, pos, false, &confidence)
        || !zab_memory_record(&memory, 42, pos, confidence, 100)
        || !zab_memory_select_target(&memory, 100, 500, &target, &score)
        || !zab_activate(&actor, 1, 100)
        || !zab_attr_value(&actor, 1, 100, &mana)) return 1;
    printf("Cast at target %" PRIu32 " (score %.3f), mana %.0f\n", target, score, mana);
    return 0;
}
