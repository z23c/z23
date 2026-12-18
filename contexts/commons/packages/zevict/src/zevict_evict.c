/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: victim order, ghost memory and the transactional room maker.
 *
 * A plan walks the victim order with cursors that only advance, so it
 * reads the cache and writes nothing. On success the same walk is replayed
 * for real: the order is a pure function of the state, and evicting a
 * victim changes each resident list exactly as the plan assumed.
 */
#include "zev_internal.h"

/* First unpinned slot at or before cursor, walking toward the most-recent
 * end. Pinned entries are stepped over and stay where they are. */
static uint32_t zev_peek(const zevict *cache, uint32_t cursor)
{
    while (cursor != ZEVICT_NONE) {
        if (cache->slots[cursor].pins == 0)
            return cursor;
        cursor = cache->slots[cursor].prev;
    }
    return ZEVICT_NONE;
}

/* Equal tiers: T1 supplies the victim once it exceeds target. A B2
 * promotion also takes from T1 at exactly target so that T2 gains room. */
static bool zev_t1_supplies(const zevict *cache, const zev_stepper *stepper)
{
    if (stepper->bytes1 > cache->target)
        return true;
    return stepper->bytes1 == cache->target && stepper->b2_hit;
}

static uint32_t zev_choose(const zevict *cache, const zev_stepper *stepper,
                           uint32_t from_t1, uint32_t from_t2)
{
    if (from_t1 == ZEVICT_NONE)
        return from_t2;
    if (from_t2 == ZEVICT_NONE)
        return from_t1;
    if (cache->slots[from_t1].tier != cache->slots[from_t2].tier)
        return cache->slots[from_t1].tier < cache->slots[from_t2].tier
                   ? from_t1
                   : from_t2;
    return zev_t1_supplies(cache, stepper) ? from_t1 : from_t2;
}

void zev_stepper_start(zev_stepper *stepper, const zevict *cache,
                       bool b2_hit)
{
    stepper->cursor1 = cache->t1.lru;
    stepper->cursor2 = cache->t2.lru;
    stepper->bytes1 = cache->t1.bytes;
    stepper->bytes2 = cache->t2.bytes;
    stepper->b2_hit = b2_hit;
}

/* Next victim in policy order, or ZEVICT_NONE when only pins remain. */
uint32_t zev_next_victim(zevict *cache, zev_stepper *stepper)
{
    uint32_t from_t1 = zev_peek(cache, stepper->cursor1);
    uint32_t from_t2 = zev_peek(cache, stepper->cursor2);
    uint32_t pick = zev_choose(cache, stepper, from_t1, from_t2);
    if (pick == ZEVICT_NONE)
        return ZEVICT_NONE;
    if (pick == from_t1) {
        stepper->cursor1 = cache->slots[from_t1].prev;
        stepper->bytes1 -= cache->slots[from_t1].bytes;
    } else {
        stepper->cursor2 = cache->slots[from_t2].prev;
        stepper->bytes2 -= cache->slots[from_t2].bytes;
    }
    return pick;
}

static void zev_drop_ghost(zevict *cache, uint32_t slot)
{
    zevict_list *ghosts =
        cache->slots[slot].where == ZEVICT_B1 ? &cache->b1 : &cache->b2;
    zev_list_unlink(cache, ghosts, slot);
    zev_slot_release(cache, slot);
    cache->stats.ghosts_dropped++;
}

/* Discard least-recent ghosts until the list fits its cap. */
static void zev_trim_ghosts(zevict *cache, zevict_list *ghosts,
                            uint64_t cap)
{
    while (ghosts->bytes > cap)
        zev_drop_ghost(cache, ghosts->lru);
}

/* Re-apply both caps after target moved: a higher target tightens B2,
 * a lower one tightens B1, and old ghosts must respect the new bound. */
void zev_trim_all(zevict *cache)
{
    zev_trim_ghosts(cache, &cache->b1, cache->target);
    zev_trim_ghosts(cache, &cache->b2, cache->byte_budget - cache->target);
}

/* Remember an evicted id, or release the slot when the id alone is too
 * large for the cap: keeping it would only push out older ghosts. */
static void zev_remember(zevict *cache, uint32_t slot, zevict_list *ghosts,
                         uint8_t where, uint64_t cap)
{
    if (cache->slots[slot].bytes > cap) {
        zev_slot_release(cache, slot);
        cache->stats.ghosts_dropped++;
        return;
    }
    cache->slots[slot].where = where;
    zev_list_push_mru(cache, ghosts, slot);
    zev_trim_ghosts(cache, ghosts, cap);
}

/* Remove a resident entry. With remember set its id stays as a ghost in
 * the same slot; otherwise the slot returns to the pool. */
static void zev_retire(zevict *cache, uint32_t slot, bool remember)
{
    zevict_slot *s = &cache->slots[slot];
    bool from_t1 = s->where == ZEVICT_T1;
    if (from_t1) {
        zev_list_unlink(cache, &cache->t1, slot);
        cache->stats.evicted_t1++;
    } else {
        zev_list_unlink(cache, &cache->t2, slot);
        cache->stats.evicted_t2++;
    }
    cache->resident_bytes -= s->bytes;
    cache->stats.evicted_bytes += s->bytes;
    if (!remember) {
        zev_slot_release(cache, slot);
    } else if (from_t1) {
        zev_remember(cache, slot, &cache->b1, ZEVICT_B1, cache->target);
    } else {
        zev_remember(cache, slot, &cache->b2, ZEVICT_B2,
                     cache->byte_budget - cache->target);
    }
}

typedef struct zev_plan {
    zev_stepper stepper;
    uint32_t count;     /* victims, in order */
    uint64_t bytes;     /* payload bytes they free */
    uint32_t drop;      /* ghost to discard first for a slot, or none */
    bool release_first; /* no ghost free: the first victim is forgotten */
} zev_plan;

/* The least-recent ghost of the fuller list is the cheapest slot source. */
static uint32_t zev_ghost_victim(const zevict *cache)
{
    if (cache->b1.count == 0)
        return cache->b2.count > 0 ? cache->b2.lru : ZEVICT_NONE;
    if (cache->b2.count == 0)
        return cache->b1.lru;
    return cache->b1.bytes >= cache->b2.bytes ? cache->b1.lru
                                              : cache->b2.lru;
}

/* Slots a victim must supply: none when a ghost can be discarded instead. */
static uint32_t zev_plan_slots(zev_plan *plan, const zevict *cache,
                               bool need_slot)
{
    if (!need_slot)
        return 0;
    plan->drop = zev_ghost_victim(cache);
    if (plan->drop == ZEVICT_NONE)
        plan->release_first = true;
    return plan->release_first ? 1 : 0;
}

/* Fill the plan. False when the victim order runs dry before the request
 * is met; the cache is untouched either way. */
static bool zev_plan_fill(zev_plan *plan, zevict *cache, uint64_t bytes,
                          bool need_slot)
{
    uint64_t free_bytes = cache->byte_budget - cache->resident_bytes;
    uint64_t need_bytes = bytes > free_bytes ? bytes - free_bytes : 0;
    uint32_t need_slots = zev_plan_slots(plan, cache, need_slot);
    while (plan->bytes < need_bytes || plan->count < need_slots) {
        uint32_t slot = zev_next_victim(cache, &plan->stepper);
        if (slot == ZEVICT_NONE)
            return false;
        plan->bytes += cache->slots[slot].bytes;
        plan->count++;
    }
    return true;
}

static void zev_plan_apply(zev_plan *plan, zevict *cache, bool b2_hit)
{
    uint32_t i;
    if (plan->drop != ZEVICT_NONE)
        zev_drop_ghost(cache, plan->drop);
    zev_stepper_start(&plan->stepper, cache, b2_hit);
    for (i = 0; i < plan->count; i++) {
        uint32_t slot = zev_next_victim(cache, &plan->stepper);
        zev_retire(cache, slot, !(plan->release_first && i == 0));
    }
}

static zevict_status zev_shortfall(const zevict *cache)
{
    uint32_t residents = cache->t1.count + cache->t2.count;
    if (residents > 0 && cache->pinned_count == residents)
        return ZEVICT_ALL_PINNED;
    return ZEVICT_CAPACITY;
}

zevict_status zev_make_room(zevict *cache, uint64_t bytes, bool need_slot,
                            bool b2_hit, uint64_t *evicted)
{
    zev_plan plan = {0};
    plan.drop = ZEVICT_NONE;
    zev_stepper_start(&plan.stepper, cache, b2_hit);
    if (!zev_plan_fill(&plan, cache, bytes, need_slot))
        return zev_shortfall(cache);
    zev_plan_apply(&plan, cache, b2_hit);
    if (evicted != NULL)
        *evicted = plan.bytes;
    return ZEVICT_OK;
}
