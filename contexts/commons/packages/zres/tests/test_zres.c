/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zres/zres.h"
#include <assert.h>

static void handles(void)
{
    zres_store s;
    zres_slot slots[2];
    assert(!zres_init(&s, slots, 0, 0));
    assert(!zres_init(&s, slots, 65537, 0));
    assert(zres_init(&s, slots, 2, 0));
    zres_handle a = zres_insert(&s, 0, 0, 0, 5);
    assert(a && zres_find(&s, 0, 0) == a);
    assert(!zres_insert(&s, 0, 0, 1, 1));
    zres_handle b = zres_insert(&s, UINT16_MAX, 0, 0, 3);
    assert(b && zres_find_hash(&s, UINT16_MAX, 0) == b);
    assert(!zres_insert(&s, 1, 1, 1, 1));
    assert(!zres_get(&s, 0));
    assert(!zres_get(&s, a ^ ((uint64_t)1 << 48)));
    assert(!zres_get(&s, a | UINT16_MAX));
    assert(s.bytes == 8 && zres_evict_to_budget(&s));
    zres_handle c = zres_insert(&s, 0, 0, 0, 5);
    assert(c && c != a && !zres_get(&s, a));
    assert(!zres_acquire(&s, a) && !zres_reload(&s, a, 0, 0));
    assert(!zres_add_dep(&s, c, b));
    assert(zres_evict_to_budget(&s));
    slots[0].generation = UINT32_MAX - 1;
    zres_handle last = zres_insert(&s, 0, 0, 0, 1);
    assert(last && slots[0].generation == UINT32_MAX);
    assert(zres_evict_to_budget(&s) && slots[0].state == ZRES_RETIRED);
    assert(zres_insert(&s, 0, 0, 0, 1));
    assert(!zres_insert(&s, 0, 1, 0, 1) && !zres_get(&s, last));
}

static void eviction(void)
{
    zres_store s;
    zres_slot slots[5];
    assert(zres_init(&s, slots, 5, 21));
    zres_handle a = zres_insert(&s, 1, 1, 1, 7);
    assert(zres_pin(&s, a));
    assert(zres_pin(&s, a));
    zres_handle b = zres_insert(&s, 1, 2, 2, 8);
    assert(zres_acquire(&s, b));
    assert(zres_acquire(&s, b));
    zres_handle c = zres_insert(&s, 1, 3, 3, 5);
    zres_handle d = zres_insert(&s, 1, 4, 4, 2);
    zres_handle e = zres_insert(&s, 1, 5, 5, 1);
    assert(zres_acquire(&s, c));
    assert(zres_release(&s, c));
    assert(zres_find(&s, 1, 4) == d);
    assert(zres_evict_to_budget(&s));
    assert(!zres_get(&s, d));
    assert(s.bytes == 21);
    s.byte_budget = 20;
    assert(zres_evict_to_budget(&s));
    assert(!zres_get(&s, e));
    assert(zres_get(&s, c));
    assert(zres_release(&s, b));
    assert(zres_unpin(&s, a));
    s.byte_budget = 0;
    assert(!zres_evict_to_budget(&s));
    assert(s.bytes == 15);
    assert(zres_get(&s, a));
    assert(zres_get(&s, b));
    assert(!zres_get(&s, c));
    assert(zres_unpin(&s, a));
    assert(!zres_unpin(&s, a));
    assert(!zres_evict_to_budget(&s));
    assert(s.bytes == 8);
    assert(zres_release(&s, b));
    assert(!zres_release(&s, b));
    assert(zres_evict_to_budget(&s));
    assert(!s.bytes);
    assert(!s.oldest);
    assert(!s.newest);
}

static void graph(void)
{
    zres_store s;
    zres_slot slots[4];
    assert(zres_init(&s, slots, 4, 3));
    zres_handle a = zres_insert(&s, 1, 1, 10, 1);
    zres_handle b = zres_insert(&s, 1, 2, 20, 1);
    zres_handle c = zres_insert(&s, 1, 3, 30, 1);
    zres_handle d = zres_insert(&s, 1, 4, 40, 1);
    assert(zres_add_dep(&s, b, a) && zres_add_dep(&s, c, b));
    assert(zres_add_dep(&s, a, c) && zres_add_dep(&s, a, a));
    assert(zres_reload(&s, a, 11, 6) && s.bytes == 9);
    assert(!zres_find_hash(&s, 1, 10) && zres_find_hash(&s, 1, 11) == a);
    assert(zres_get(&s, a)->state == ZRES_READY && zres_get(&s, a)->revision == 2);
    assert(zres_get(&s, b)->state == ZRES_STALE && zres_get(&s, c)->state == ZRES_STALE);
    assert(zres_get(&s, d)->state == ZRES_READY);
    assert(zres_add_dep(&s, d, c) && zres_reload(&s, a, 11, 1));
    assert(zres_get(&s, d)->state == ZRES_STALE && s.bytes == 4);
    assert(zres_reload(&s, b, 21, 1) && zres_get(&s, b)->state == ZRES_READY);
    assert(zres_get(&s, a)->state == ZRES_STALE);
}

static void edges(void)
{
    zres_store s;
    zres_slot slots[ZRES_MAX_DEPS + 2];
    assert(zres_init(&s, slots, ZRES_MAX_DEPS + 2, ZRES_MAX_DEPS + 1));
    zres_handle p = zres_insert(&s, 0, 0, 0, 1);
    assert(zres_pin(&s, p));
    for (unsigned i = 1; i <= ZRES_MAX_DEPS; ++i) {
        zres_handle child = zres_insert(&s, 0, i, i, 1);
        assert(zres_add_dep(&s, p, child));
        assert(zres_add_dep(&s, p, child));
    }
    zres_handle extra = zres_insert(&s, 0, 99, 99, 1);
    assert(!zres_add_dep(&s, p, extra));
    assert(zres_evict_to_budget(&s) && zres_get(&s, p)->state == ZRES_STALE);
    assert(zres_add_dep(&s, p, extra) && zres_reload(&s, p, 0, 1));
    zres_handle replacement = zres_insert(&s, 0, 1, 1, 1);
    assert(zres_reload(&s, replacement, 2, 1));
    assert(zres_get(&s, p)->state == ZRES_READY);
}

static void overflow(void)
{
    zres_store s;
    zres_slot slots[3];
    assert(zres_init(&s, slots, 3, SIZE_MAX));
    zres_handle a = zres_insert(&s, 1, 1, 1, SIZE_MAX - 1);
    assert(zres_insert(&s, 1, 2, 2, 1));
    assert(!zres_insert(&s, 1, 3, 3, 1));
    assert(!zres_reload(&s, a, 3, SIZE_MAX) && s.bytes == SIZE_MAX);
    assert(slots[0].hash == 1 && slots[0].revision == 1);
    slots[0].revision = UINT64_MAX;
    slots[0].pins = slots[0].refs = UINT32_MAX;
    assert(!zres_reload(&s, a, 2, 0) && !zres_pin(&s, a) && !zres_acquire(&s, a));
    assert(slots[0].pins == UINT32_MAX && slots[0].refs == UINT32_MAX);
}

int main(void)
{
    handles();
    eviction();
    graph();
    edges();
    overflow();
    return 0;
}
