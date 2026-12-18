/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zloot/zloot.h"

#include <string.h>

static uint64_t splitmix64(uint64_t *state)
{
    *state += UINT64_C(0x9e3779b97f4a7c15);
    uint64_t x = *state;
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static uint64_t bounded(uint64_t *state, uint64_t bound)
{
    /* Discard 2^64 mod bound values so each residue occurs equally often. */
    const uint64_t threshold = (UINT64_MAX - bound + 1) % bound;
    uint64_t x;
    do {
        x = splitmix64(state);
    } while (x < threshold);
    return x % bound;
}

bool zlt_table_validate(const struct zlt_entry *entries, uint32_t count,
                        uint64_t *out_total_weight)
{
    if (!entries || !out_total_weight || !count || SIZE_MAX / count < sizeof(*entries))
        return false;
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const struct zlt_entry *e = &entries[i];
        if (!e->item_id || e->min_qty > e->max_qty || UINT64_MAX - total < e->weight)
            return false;
        total += e->weight;
    }
    if (!total)
        return false;
    *out_total_weight = total;
    return true;
}

static uint64_t weight(const struct zlt_entry *e, bool forced, uint64_t bonus)
{
    if (e->is_rare)
        return e->weight + bonus;
    return forced ? 0 : e->weight;
}

static uint64_t adjusted_total(const struct zlt_entry *entries, uint32_t count,
                               bool forced, uint32_t bonus)
{
    uint64_t total = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t w = weight(&entries[i], forced, bonus);
        if (UINT64_MAX - total < w)
            return 0;
        total += w;
    }
    return total;
}

static void record_drop(struct zlt_pity_state *pity, bool rare)
{
    if (!pity)
        return;
    if (rare)
        pity->misses_since_rare = 0;
    else if (pity->misses_since_rare < UINT32_MAX)
        ++pity->misses_since_rare;
}

bool zlt_roll_table(const struct zlt_entry *entries, uint32_t count,
                    uint64_t *rng_state, struct zlt_pity_state *pity,
                    struct zlt_drop *out_drop)
{
    uint64_t total;
    if (!rng_state || !out_drop || !zlt_table_validate(entries, count, &total))
        return false;

    bool forced = pity && pity->hard_pity_threshold &&
                  pity->misses_since_rare >= pity->hard_pity_threshold - 1;
    uint32_t bonus = pity && pity->misses_since_rare >= pity->soft_pity_start
                     ? pity->soft_bonus_weight : 0;
    if (forced || bonus)
        total = adjusted_total(entries, count, forced, bonus);
    if (!total)
        return false;

    uint64_t ticket = bounded(rng_state, total);
    for (uint32_t i = 0; i < count; ++i) {
        const struct zlt_entry *e = &entries[i];
        uint64_t w = weight(e, forced, bonus);
        if (ticket < w) {
            uint64_t span = (uint64_t)e->max_qty - e->min_qty + 1;
            uint32_t qty = e->min_qty + (uint32_t)bounded(rng_state, span);
            *out_drop = (struct zlt_drop){e->item_id, qty, forced};
            record_drop(pity, e->is_rare);
            return true;
        }
        ticket -= w;
    }
    return false;
}

bool zlt_bag_init(struct zlt_bag *bag, uint32_t *items, uint32_t cap, uint64_t seed)
{
    if (!bag || !items || !cap || SIZE_MAX / cap < sizeof(*items))
        return false;
    *bag = (struct zlt_bag){items, cap, 0, 0, seed};
    return true;
}

bool zlt_bag_refill_shuffle(struct zlt_bag *bag, const uint32_t *src_items, uint32_t count)
{
    if (!bag || !bag->items || !src_items || !count || count > bag->cap ||
        SIZE_MAX / count < sizeof(*src_items))
        return false;
    memmove(bag->items, src_items, count * sizeof(*src_items));
    for (uint32_t n = count; n > 1; --n) {
        uint32_t j = (uint32_t)bounded(&bag->rng_state, n);
        uint32_t tmp = bag->items[n - 1];
        bag->items[n - 1] = bag->items[j];
        bag->items[j] = tmp;
    }
    bag->count = count;
    bag->cursor = 0;
    return true;
}

bool zlt_bag_draw(struct zlt_bag *bag, uint32_t *out_item_id)
{
    if (!bag || !bag->items || !out_item_id || bag->count > bag->cap ||
        bag->cursor >= bag->count)
        return false;
    *out_item_id = bag->items[bag->cursor++];
    return true;
}
