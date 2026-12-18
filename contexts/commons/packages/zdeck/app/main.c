/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdeck/zdeck.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zdk_card_inst draw[6], hand[3], discard[6], exile[6];
    struct zdk_deck deck;
    if (!zdk_deck_init(&deck, 42, 3, draw, 6, hand, 3, discard, 6, exile, 6))
        return 1;
    for (uint32_t id = 1; id <= 6; ++id) {
        struct zdk_card_inst card = {.instance_id = id, .def_id = 10 + id};
        if (!zdk_deck_add_card(&deck, ZDK_ZONE_DRAW, card))
            return 1;
    }
    uint32_t n;
    if (!zdk_deck_shuffle_draw(&deck) || !zdk_deck_draw(&deck, 3, true, &n))
        return 1;
    struct zdk_stack stack;
    struct zdk_effect items[3];
    if (!zdk_stack_init(&stack, items, 3))
        return 1;
    for (uint32_t i = 0; i < n; ++i) {
        struct zdk_effect effect = {.effect_id = i + 1, .source_inst_id = hand[i].instance_id};
        if (!zdk_stack_push(&stack, effect))
            return 1;
    }
    if (!zdk_stack_cancel(&stack, 3))
        return 1;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (;;) {
        bool has;
        struct zdk_effect effect;
        if (!zdk_stack_pop_next_live(&stack, &effect, &has))
            return 1;
        if (!has)
            break;
        hash = (hash ^ (uint8_t)effect.source_inst_id) * UINT64_C(1099511628211);
        printf("Resolved effect %" PRIu32 " from card %" PRIu32 "\n",
               effect.effect_id, effect.source_inst_id);
    }
    printf("Resolved card IDs FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
