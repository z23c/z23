/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: admission, ghost promotion and target adaptation. */
#include "zev_internal.h"

/* One adaptation step: the budget divided by the table size, at least a
 * byte. It stands for the size of one typical entry. */
static uint64_t zev_step(const zevict *cache)
{
    uint64_t step = cache->byte_budget / cache->slot_count;
    return step > 0 ? step : 1;
}

/* One when the promoted ghost's list is at least as long as the other,
 * else the ratio of the other list to it: a dominant other list moves
 * target further. own is at least 1 for a promoted ghost. */
static uint64_t zev_ratio(uint32_t own, uint32_t other)
{
    if (own == 0 || own >= other)
        return 1;
    return other / own;
}

/* step times ratio, saturating at the budget. */
static uint64_t zev_shift(const zevict *cache, uint32_t own, uint32_t other)
{
    uint64_t ratio = zev_ratio(own, other);
    uint64_t step = zev_step(cache);
    if (ratio > cache->byte_budget / step)
        return cache->byte_budget;
    return ratio * step;
}

uint64_t zev_target_after_b1(const zevict *cache)
{
    uint64_t raised =
        cache->target + zev_shift(cache, cache->b1.count, cache->b2.count);
    return raised > cache->byte_budget ? cache->byte_budget : raised;
}

uint64_t zev_target_after_b2(const zevict *cache)
{
    uint64_t shift = zev_shift(cache, cache->b2.count, cache->b1.count);
    return shift > cache->target ? 0 : cache->target - shift;
}

static zevict_status zev_enter_t1(zevict *cache, uint64_t id,
                                  uint64_t bytes, uint8_t tier)
{
    uint32_t slot = zev_slot_take(cache);
    zevict_slot *s;
    if (slot == ZEVICT_NONE)
        return ZEVICT_CAPACITY; /* unreachable: room making kept a slot */
    s = &cache->slots[slot];
    s->id = id;
    s->bytes = bytes;
    s->tier = tier;
    s->pins = 0;
    s->where = ZEVICT_T1;
    zev_list_push_mru(cache, &cache->t1, slot);
    cache->stats.admitted_t1++;
    return ZEVICT_OK;
}

/* A returning ghost becomes a T2 entry in its own slot. Room making may
 * have trimmed it meanwhile; then any free slot serves, since the id is
 * written again either way. */
static zevict_status zev_promote(zevict *cache, uint32_t slot, bool b2_hit,
                                 uint64_t id, uint64_t bytes, uint8_t tier)
{
    zevict_list *ghosts = b2_hit ? &cache->b2 : &cache->b1;
    zevict_slot *s;
    if (b2_hit)
        cache->stats.adapted_down++;
    else
        cache->stats.adapted_up++;
    if (cache->slots[slot].where == ZEVICT_NOWHERE) {
        slot = zev_slot_take(cache);
        if (slot == ZEVICT_NONE)
            return ZEVICT_CAPACITY; /* unreachable: trimming freed a slot */
    } else {
        zev_list_unlink(cache, ghosts, slot);
    }
    s = &cache->slots[slot];
    s->id = id;
    s->bytes = bytes;
    s->tier = tier;
    s->pins = 0;
    s->where = ZEVICT_T2;
    zev_list_push_mru(cache, &cache->t2, slot);
    cache->stats.admitted_t2++;
    return ZEVICT_OK;
}

zevict_status zevict_admit(zevict *cache, uint64_t id, uint64_t bytes,
                           uint8_t tier)
{
    uint64_t old_target;
    uint32_t slot;
    bool b2_hit = false;
    bool fresh;
    zevict_status status;

    if (cache == NULL || bytes == 0)
        return ZEVICT_INVALID;
    if (bytes > cache->byte_budget)
        return ZEVICT_OVERSIZE;
    slot = zev_find(cache, id);
    fresh = slot == ZEVICT_NONE;
    if (!fresh && zev_resident(cache, slot))
        return ZEVICT_DUPLICATE;
    /* The adapted target steers this admission's victim choice; it is
     * restored untouched when room cannot be made. */
    old_target = cache->target;
    if (!fresh) {
        b2_hit = cache->slots[slot].where == ZEVICT_B2;
        cache->target =
            b2_hit ? zev_target_after_b2(cache) : zev_target_after_b1(cache);
    }
    status = zev_make_room(cache, bytes, fresh && cache->free_count == 0,
                           b2_hit, NULL);
    if (status != ZEVICT_OK) {
        cache->target = old_target;
        return status;
    }
    zev_trim_all(cache); /* the shifted target tightens one ghost cap */
    if (fresh)
        status = zev_enter_t1(cache, id, bytes, tier);
    else
        status = zev_promote(cache, slot, b2_hit, id, bytes, tier);
    if (status != ZEVICT_OK)
        return status;
    cache->resident_bytes += bytes;
    return ZEVICT_OK;
}
