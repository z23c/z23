/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDECK_H
#define ZDECK_H

#include <stdint.h>

enum zdk_zone {
    ZDK_ZONE_DRAW = 0,
    ZDK_ZONE_HAND = 1,
    ZDK_ZONE_DISCARD = 2,
    ZDK_ZONE_EXILE = 3
};

struct zdk_card_inst {
    uint32_t instance_id;
    uint32_t def_id;
    uint16_t cost;
    uint8_t flags;
};

struct zdk_pile {
    struct zdk_card_inst *cards;
    uint32_t cap;
    uint32_t count;
};

struct zdk_deck {
    struct zdk_pile zones[4];
    uint32_t max_hand;
    uint64_t rng_state;
    uint32_t reshuffle_count;
};

struct zdk_effect {
    uint32_t effect_id;
    uint32_t source_inst_id;
    uint32_t target_id;
    int32_t magnitude;
    uint8_t kind;
    bool canceled;
};

struct zdk_stack {
    struct zdk_effect *items;
    uint32_t cap;
    uint32_t count;
};

/* Separate caller-owned arrays. The last draw card is on top. */
bool zdk_deck_init(struct zdk_deck *d, uint64_t seed, uint32_t max_hand,
                   struct zdk_card_inst *draw_buf, uint32_t draw_cap,
                   struct zdk_card_inst *hand_buf, uint32_t hand_cap,
                   struct zdk_card_inst *disc_buf, uint32_t disc_cap,
                   struct zdk_card_inst *exile_buf, uint32_t exile_cap);
bool zdk_deck_add_card(struct zdk_deck *d, enum zdk_zone zone, struct zdk_card_inst card);
bool zdk_deck_shuffle_draw(struct zdk_deck *d);
bool zdk_deck_draw(struct zdk_deck *d, uint32_t n, bool auto_reshuffle, uint32_t *out_drawn);
bool zdk_deck_move(struct zdk_deck *d, enum zdk_zone from, enum zdk_zone to, uint32_t instance_id);

/* Canceled entries occupy space until popped. */
bool zdk_stack_init(struct zdk_stack *st, struct zdk_effect *items, uint32_t cap);
bool zdk_stack_push(struct zdk_stack *st, struct zdk_effect eff);
bool zdk_stack_cancel(struct zdk_stack *st, uint32_t effect_id);
bool zdk_stack_pop_next_live(struct zdk_stack *st, struct zdk_effect *out_eff, bool *out_has);

#endif
