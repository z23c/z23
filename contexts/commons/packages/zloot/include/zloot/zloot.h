/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZLOOT_H
#define ZLOOT_H

#include <stdint.h>

struct zlt_entry {
    uint32_t item_id;
    uint32_t weight;
    uint32_t min_qty;
    uint32_t max_qty;
    bool is_rare;
};

struct zlt_drop {
    uint32_t item_id;
    uint32_t qty;
    bool pity_triggered;
};

struct zlt_pity_state {
    uint32_t misses_since_rare;
    uint32_t hard_pity_threshold; /* 0 disables hard pity. */
    uint32_t soft_pity_start;
    uint32_t soft_bonus_weight;
};

struct zlt_bag {
    uint32_t *items;
    uint32_t cap;
    uint32_t count;
    uint32_t cursor;
    uint64_t rng_state;
};

bool zlt_table_validate(const struct zlt_entry *entries, uint32_t count,
                        uint64_t *out_total_weight);
/* A null pity pointer selects base weights. Quantities include both endpoints. */
bool zlt_roll_table(const struct zlt_entry *entries, uint32_t count,
                    uint64_t *rng_state, struct zlt_pity_state *pity,
                    struct zlt_drop *out_drop);

bool zlt_bag_init(struct zlt_bag *bag, uint32_t *items, uint32_t cap, uint64_t seed);
bool zlt_bag_refill_shuffle(struct zlt_bag *bag, const uint32_t *src_items, uint32_t count);
/* An exhausted bag stays empty until the next refill. */
bool zlt_bag_draw(struct zlt_bag *bag, uint32_t *out_item_id);

#endif
