/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: intrusive list primitives, the slot pool and id lookup. */
#include "zev_internal.h"

void zev_list_init(zevict_list *list)
{
    list->mru = ZEVICT_NONE;
    list->lru = ZEVICT_NONE;
    list->count = 0;
    list->bytes = 0;
}

/* The slot's bytes field must already hold its size: the list sums it. */
void zev_list_push_mru(zevict *cache, zevict_list *list, uint32_t slot)
{
    zevict_slot *s = &cache->slots[slot];
    s->prev = ZEVICT_NONE;
    s->next = list->mru;
    if (list->mru != ZEVICT_NONE)
        cache->slots[list->mru].prev = slot;
    else
        list->lru = slot;
    list->mru = slot;
    list->count++;
    list->bytes += s->bytes;
}

void zev_list_unlink(zevict *cache, zevict_list *list, uint32_t slot)
{
    zevict_slot *s = &cache->slots[slot];
    if (s->prev != ZEVICT_NONE)
        cache->slots[s->prev].next = s->next;
    else
        list->mru = s->next;
    if (s->next != ZEVICT_NONE)
        cache->slots[s->next].prev = s->prev;
    else
        list->lru = s->prev;
    s->prev = ZEVICT_NONE;
    s->next = ZEVICT_NONE;
    list->count--;
    list->bytes -= s->bytes;
}

void zev_list_move_mru(zevict *cache, zevict_list *from,
                       zevict_list *to, uint32_t slot)
{
    zev_list_unlink(cache, from, slot);
    zev_list_push_mru(cache, to, slot);
}

uint32_t zev_slot_take(zevict *cache)
{
    uint32_t slot = cache->free_head;
    if (slot == ZEVICT_NONE)
        return ZEVICT_NONE;
    cache->free_head = cache->slots[slot].next;
    cache->free_count--;
    cache->slots[slot].next = ZEVICT_NONE;
    return slot;
}

void zev_slot_release(zevict *cache, uint32_t slot)
{
    zevict_slot *s = &cache->slots[slot];
    s->id = 0;
    s->bytes = 0;
    s->prev = ZEVICT_NONE;
    s->next = cache->free_head;
    s->pins = 0;
    s->where = ZEVICT_NOWHERE;
    s->tier = 0;
    cache->free_head = slot;
    cache->free_count++;
}

uint32_t zev_find(const zevict *cache, uint64_t id)
{
    uint32_t i;
    for (i = 0; i < cache->slot_count; i++) {
        const zevict_slot *s = &cache->slots[i];
        if (s->where != ZEVICT_NOWHERE && s->id == id)
            return i;
    }
    return ZEVICT_NONE;
}

bool zev_resident(const zevict *cache, uint32_t slot)
{
    uint8_t where = cache->slots[slot].where;
    return where == ZEVICT_T1 || where == ZEVICT_T2;
}
