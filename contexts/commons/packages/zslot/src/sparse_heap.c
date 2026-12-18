/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: caller-owned dense sparse set and binary min-heap
 * (see include/zslot/zslot.h). */

#include "zslot/zslot.h"

#include <string.h>

/* ---- Dense sparse set ----------------------------------------------- */

/* Invariant: dense[0..count) holds exactly the members, and for
 * every member v, sparse[v] is v's index in dense. `sparse` is
 * zeroed at init so an absent value always reads a valid index. */

bool zslot_ss_init(struct zslot_sparse_set *s, uint32_t *sparse,
                   uint32_t *dense, uint32_t capacity)
{
    if (!s)
        return false;
    memset(s, 0, sizeof(*s));
    if (!capacity || !sparse || !dense)
        return false;
    s->sparse = sparse;
    s->dense = dense;
    s->capacity = capacity;
    s->count = 0;
    memset(sparse, 0, (size_t)capacity * sizeof(*sparse));
    memset(dense, 0, (size_t)capacity * sizeof(*dense));
    return true;
}

bool zslot_ss_contains(const struct zslot_sparse_set *s, uint32_t value)
{
    if (!s || value >= s->capacity)
        return false;
    uint32_t idx = s->sparse[value];
    return idx < s->count && s->dense[idx] == value;
}

bool zslot_ss_insert(struct zslot_sparse_set *s, uint32_t value)
{
    if (!s || value >= s->capacity || s->count >= s->capacity)
        return false;
    if (zslot_ss_contains(s, value))
        return false;
    uint32_t n = s->count;
    s->sparse[value] = n;
    s->dense[n] = value;
    s->count = n + 1u;
    return true;
}

bool zslot_ss_remove(struct zslot_sparse_set *s, uint32_t value)
{
    if (!s || value >= s->capacity)
        return false;
    uint32_t idx = s->sparse[value];
    if (idx >= s->count || s->dense[idx] != value)
        return false;
    /* Swap the last member into the vacated slot. Removing the last
     * member rewrites its own entry, which is harmless. */
    uint32_t last = s->dense[s->count - 1u];
    s->dense[idx] = last;
    s->sparse[last] = idx;
    s->count--;
    return true;
}

/* ---- Binary min-heap ------------------------------------------------ */

/* Invariant: every parent key <= the keys of its children, so the
 * minimum is at items[0]. Ties are resolved by insertion history
 * only through the sift path; callers must not rely on pop order
 * among equal keys. */

static void heap_sift_up(struct zslot_sort_item *items, uint32_t i)
{
    struct zslot_sort_item item = items[i];
    while (i > 0u) {
        uint32_t parent = (i - 1u) / 2u;
        if (items[parent].key <= item.key)
            break;
        items[i] = items[parent];
        i = parent;
    }
    items[i] = item;
}

static void heap_sift_down(struct zslot_sort_item *items, uint32_t count,
                           uint32_t i)
{
    struct zslot_sort_item item = items[i];
    for (;;) {
        /* 64-bit arithmetic: 2*i+1 cannot wrap even for i near 2^32. */
        uint64_t left = 2u * (uint64_t)i + 1u;
        if (left >= count)
            break;
        uint32_t child = (uint32_t)left;
        uint32_t right = child + 1u;
        if (right < count && items[right].key < items[child].key)
            child = right;
        if (items[child].key >= item.key)
            break;
        items[i] = items[child];
        i = child;
    }
    items[i] = item;
}

bool zslot_heap_init(struct zslot_heap *h, struct zslot_sort_item *items,
                     uint32_t capacity)
{
    if (!h)
        return false;
    memset(h, 0, sizeof(*h));
    if (!items || !capacity)
        return false;
    h->items = items;
    h->capacity = capacity;
    h->count = 0;
    return true;
}

bool zslot_heap_push(struct zslot_heap *h, uint64_t key, uint32_t value)
{
    if (!h || !h->items || h->count >= h->capacity)
        return false;
    uint32_t i = h->count;
    h->count = i + 1u;
    h->items[i].key = key;
    h->items[i].value = value;
    heap_sift_up(h->items, i);
    return true;
}

bool zslot_heap_pop(struct zslot_heap *h, struct zslot_sort_item *out)
{
    if (!h || !out || h->count == 0u)
        return false;
    *out = h->items[0];
    h->count--;
    if (h->count != 0u) {
        h->items[0] = h->items[h->count];
        heap_sift_down(h->items, h->count, 0u);
    }
    return true;
}

bool zslot_heap_peek(const struct zslot_heap *h, struct zslot_sort_item *out)
{
    if (!h || !out || h->count == 0u)
        return false;
    *out = h->items[0];
    return true;
}
