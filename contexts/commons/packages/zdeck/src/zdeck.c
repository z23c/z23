/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdeck/zdeck.h"

static bool deck_ready(const struct zdk_deck *d)
{
    if (!d || !d->max_hand || d->max_hand > d->zones[ZDK_ZONE_HAND].cap ||
        d->zones[ZDK_ZONE_HAND].count > d->max_hand)
        return false;
    for (unsigned i = 0; i < 4; ++i) {
        const struct zdk_pile *p = &d->zones[i];
        if (!p->cards || !p->cap || p->count > p->cap)
            return false;
    }
    return true;
}

bool zdk_deck_init(struct zdk_deck *d, uint64_t seed, uint32_t max_hand,
                   struct zdk_card_inst *draw_buf, uint32_t draw_cap,
                   struct zdk_card_inst *hand_buf, uint32_t hand_cap,
                   struct zdk_card_inst *disc_buf, uint32_t disc_cap,
                   struct zdk_card_inst *exile_buf, uint32_t exile_cap)
{
    if (!d)
        return false;
    *d = (struct zdk_deck){};
    struct zdk_deck next = {
        .zones = {{draw_buf, draw_cap, 0}, {hand_buf, hand_cap, 0},
                  {disc_buf, disc_cap, 0}, {exile_buf, exile_cap, 0}},
        .max_hand = max_hand, .rng_state = seed
    };
    if (!deck_ready(&next))
        return false;
    for (unsigned i = 0; i < 4; ++i)
        for (unsigned j = 0; j < i; ++j)
            if (next.zones[i].cards == next.zones[j].cards)
                return false;
    *d = next;
    return true;
}

static uint32_t find_card(const struct zdk_pile *p, uint32_t id)
{
    for (uint32_t i = 0; i < p->count; ++i)
        if (p->cards[i].instance_id == id)
            return i;
    return p->count;
}

static bool has_room(const struct zdk_deck *d, enum zdk_zone zone)
{
    if ((unsigned)zone > ZDK_ZONE_EXILE)
        return false;
    const struct zdk_pile *p = &d->zones[zone];
    return p->count < (zone == ZDK_ZONE_HAND ? d->max_hand : p->cap);
}

bool zdk_deck_add_card(struct zdk_deck *d, enum zdk_zone zone, struct zdk_card_inst card)
{
    if (!deck_ready(d) || !has_room(d, zone))
        return false;
    for (unsigned i = 0; i < 4; ++i)
        if (find_card(&d->zones[i], card.instance_id) != d->zones[i].count)
            return false;
    struct zdk_pile *p = &d->zones[zone];
    p->cards[p->count++] = card;
    return true;
}

bool zdk_deck_move(struct zdk_deck *d, enum zdk_zone from, enum zdk_zone to, uint32_t instance_id)
{
    if (!deck_ready(d) || (unsigned)from > ZDK_ZONE_EXILE || from == to || !has_room(d, to))
        return false;
    struct zdk_pile *src = &d->zones[from];
    struct zdk_pile *dst = &d->zones[to];
    uint32_t i = find_card(src, instance_id);
    if (i == src->count)
        return false;
    dst->cards[dst->count++] = src->cards[i];
    --src->count;
    for (; i < src->count; ++i)
        src->cards[i] = src->cards[i + 1];
    return true;
}

static uint64_t splitmix64(uint64_t *state)
{
    *state += UINT64_C(0x9e3779b97f4a7c15);
    uint64_t x = *state;
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

/* Lemire reduction using a 32-bit sample and the full 64-bit product. */
static uint32_t bounded(uint64_t *state, uint32_t bound)
{
    uint32_t threshold = (uint32_t)(-bound) % bound;
    uint64_t product;
    do {
        product = (splitmix64(state) >> 32) * bound;
    } while ((uint32_t)product < threshold);
    return (uint32_t)(product >> 32);
}

bool zdk_deck_shuffle_draw(struct zdk_deck *d)
{
    if (!deck_ready(d))
        return false;
    struct zdk_pile *p = &d->zones[ZDK_ZONE_DRAW];
    for (uint32_t i = p->count; i > 1; --i) {
        uint32_t j = bounded(&d->rng_state, i);
        struct zdk_card_inst tmp = p->cards[i - 1];
        p->cards[i - 1] = p->cards[j];
        p->cards[j] = tmp;
    }
    return true;
}

bool zdk_deck_draw(struct zdk_deck *d, uint32_t n, bool auto_reshuffle, uint32_t *out_drawn)
{
    if (!out_drawn)
        return false;
    *out_drawn = 0;
    if (!deck_ready(d))
        return false;
    struct zdk_pile *draw = &d->zones[ZDK_ZONE_DRAW];
    struct zdk_pile *hand = &d->zones[ZDK_ZONE_HAND];
    struct zdk_pile *disc = &d->zones[ZDK_ZONE_DISCARD];
    if (n > d->max_hand - hand->count)
        n = d->max_hand - hand->count;
    bool refill = auto_reshuffle && n > draw->count && disc->count != 0;
    if (refill && (disc->count > draw->cap || d->reshuffle_count == UINT32_MAX))
        return false;
    while (*out_drawn < n) {
        if (!draw->count) {
            if (!refill)
                break;
            for (uint32_t i = 0; i < disc->count; ++i)
                draw->cards[i] = disc->cards[i];
            draw->count = disc->count;
            disc->count = 0;
            ++d->reshuffle_count;
            zdk_deck_shuffle_draw(d);
            refill = false;
        }
        hand->cards[hand->count++] = draw->cards[--draw->count];
        ++*out_drawn;
    }
    return true;
}

static bool stack_ready(const struct zdk_stack *st)
{
    return st && st->items && st->cap && st->count <= st->cap;
}

bool zdk_stack_init(struct zdk_stack *st, struct zdk_effect *items, uint32_t cap)
{
    if (!st)
        return false;
    *st = (struct zdk_stack){};
    if (!items || !cap)
        return false;
    *st = (struct zdk_stack){items, cap, 0};
    return true;
}

static struct zdk_effect *find_live(struct zdk_stack *st, uint32_t id)
{
    for (uint32_t i = st->count; i > 0; --i) {
        struct zdk_effect *eff = &st->items[i - 1];
        if (eff->effect_id == id && !eff->canceled)
            return eff;
    }
    return nullptr;
}

bool zdk_stack_push(struct zdk_stack *st, struct zdk_effect eff)
{
    if (!stack_ready(st) || st->count == st->cap || eff.canceled || find_live(st, eff.effect_id))
        return false;
    st->items[st->count++] = eff;
    return true;
}

bool zdk_stack_cancel(struct zdk_stack *st, uint32_t effect_id)
{
    if (!stack_ready(st))
        return false;
    struct zdk_effect *eff = find_live(st, effect_id);
    if (!eff)
        return false;
    eff->canceled = true;
    return true;
}

bool zdk_stack_pop_next_live(struct zdk_stack *st, struct zdk_effect *out_eff, bool *out_has)
{
    if (out_has)
        *out_has = false;
    if (out_eff)
        *out_eff = (struct zdk_effect){};
    if (!out_has || !out_eff || !stack_ready(st))
        return false;
    while (st->count) {
        struct zdk_effect eff = st->items[--st->count];
        if (!eff.canceled) {
            *out_eff = eff;
            *out_has = true;
            break;
        }
    }
    return true;
}
