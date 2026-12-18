/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zres/zres.h"

bool zres_init(zres_store *s, zres_slot *slots, size_t capacity, size_t byte_budget)
{
    if (!s || !slots || !capacity || capacity - 1 > UINT16_MAX ||
        capacity > SIZE_MAX / sizeof *slots)
        return false;
    *s = (zres_store){.slots = slots, .capacity = capacity, .byte_budget = byte_budget};
    for (size_t i = 0; i < capacity; ++i)
        slots[i] = (zres_slot){0};
    return true;
}

static zres_handle id(const zres_store *s, const zres_slot *slot)
{
    return ((uint64_t)slot->kind_tag << 48) | ((uint64_t)slot->generation << 16) |
           (uint16_t)(slot - s->slots);
}

static zres_slot *resolve(const zres_store *s, zres_handle h)
{
    size_t index = (uint16_t)h;
    if (!s || index >= s->capacity)
        return NULL;
    zres_slot *slot = &s->slots[index];
    if (slot->state != ZRES_READY && slot->state != ZRES_STALE)
        return NULL;
    return id(s, slot) == h ? slot : NULL;
}

const zres_slot *zres_get(const zres_store *s, zres_handle h)
{
    return resolve(s, h);
}

zres_handle zres_find(const zres_store *s, uint16_t kind, uint64_t key)
{
    for (zres_slot *p = s ? s->oldest : NULL; p; p = p->newer)
        if (p->kind_tag == kind && p->key == key)
            return id(s, p);
    return 0;
}

zres_handle zres_find_hash(const zres_store *s, uint16_t kind, uint64_t hash)
{
    for (zres_slot *p = s ? s->newest : NULL; p; p = p->older)
        if (p->kind_tag == kind && p->hash == hash)
            return id(s, p);
    return 0;
}

static void detach(zres_store *s, zres_slot *p)
{
    if (p->older)
        p->older->newer = p->newer;
    else
        s->oldest = p->newer;
    if (p->newer)
        p->newer->older = p->older;
    else
        s->newest = p->older;
}

static void append(zres_store *s, zres_slot *p)
{
    p->older = s->newest;
    p->newer = NULL;
    if (s->newest)
        s->newest->newer = p;
    else
        s->oldest = p;
    s->newest = p;
}

zres_handle zres_insert(zres_store *s, uint16_t kind, uint64_t key, uint64_t hash, size_t size)
{
    if (!s || size > SIZE_MAX - s->bytes || zres_find(s, kind, key))
        return 0;
    for (size_t i = 0; i < s->capacity; ++i) {
        zres_slot *p = &s->slots[i];
        if (p->state != ZRES_EMPTY)
            continue;
        *p = (zres_slot){.generation = p->generation + 1, .kind_tag = kind,
                         .key = key, .hash = hash, .size = size,
                         .revision = 1, .state = ZRES_READY};
        s->bytes += size;
        append(s, p);
        return id(s, p);
    }
    return 0;
}

static bool hold(zres_store *s, zres_handle h, bool pin, bool take)
{
    zres_slot *p = resolve(s, h);
    if (!p)
        return false;
    uint32_t *count = pin ? &p->pins : &p->refs;
    if (take) {
        if (*count == UINT32_MAX)
            return false;
        ++*count;
        detach(s, p);
        append(s, p);
    } else {
        if (!*count)
            return false;
        --*count;
    }
    return true;
}

bool zres_acquire(zres_store *s, zres_handle h)
{
    return hold(s, h, false, true);
}

bool zres_release(zres_store *s, zres_handle h)
{
    return hold(s, h, false, false);
}

bool zres_pin(zres_store *s, zres_handle h)
{
    return hold(s, h, true, true);
}

bool zres_unpin(zres_store *s, zres_handle h)
{
    return hold(s, h, true, false);
}

/* Return the matching edge or the first unused edge, preferring a match. */
static zres_handle *edge(zres_slot *parent, zres_handle child)
{
    zres_handle *unused = NULL;
    for (size_t i = 0; i < ZRES_MAX_DEPS; ++i) {
        if (parent->deps[i] == child)
            return &parent->deps[i];
        if (!parent->deps[i] && !unused)
            unused = &parent->deps[i];
    }
    return unused;
}

bool zres_add_dep(zres_store *s, zres_handle parent, zres_handle child)
{
    zres_slot *p = resolve(s, parent);
    if (!p || !resolve(s, child))
        return false;
    zres_handle *link = edge(p, child);
    if (!link)
        return false;
    *link = child;
    return true;
}

/* Walk reverse edges. A previously stale parent can have new dependents,
   so visitation belongs to this walk alone. Seed the root to break cycles. */
static void invalidate(zres_store *s, zres_slot *root, bool removing)
{
    for (zres_slot *p = s->oldest; p; p = p->newer)
        p->visited = false;
    root->visited = true;
    zres_slot *stack = root;
    while (stack) {
        zres_slot *child = stack;
        stack = child->pending;
        child->pending = NULL;
        zres_handle h = id(s, child);
        for (zres_slot *p = s->oldest; p; p = p->newer) {
            zres_handle *link = edge(p, h);
            if (!link || *link != h)
                continue;
            if (removing && child == root)
                *link = 0;
            if (p->visited)
                continue;
            p->visited = true;
            p->state = ZRES_STALE;
            p->pending = stack;
            stack = p;
        }
    }
}

bool zres_reload(zres_store *s, zres_handle h, uint64_t hash, size_t size)
{
    zres_slot *p = resolve(s, h);
    if (!p || p->revision == UINT64_MAX)
        return false;
    size_t other = s->bytes - p->size;
    if (size > SIZE_MAX - other)
        return false;
    s->bytes = other + size;
    p->hash = hash;
    p->size = size;
    ++p->revision;
    p->state = ZRES_READY;
    detach(s, p);
    append(s, p);
    invalidate(s, p, false);
    return true;
}

bool zres_evict_to_budget(zres_store *s)
{
    if (!s)
        return false;
    zres_slot *p = s->oldest;
    while (p && s->bytes > s->byte_budget) {
        zres_slot *next = p->newer;
        if (!p->refs && !p->pins) {
            invalidate(s, p, true);
            detach(s, p);
            s->bytes -= p->size;
            *p = (zres_slot){.generation = p->generation,
                             .state = p->generation == UINT32_MAX ? ZRES_RETIRED : ZRES_EMPTY};
        }
        p = next;
    }
    return s->bytes <= s->byte_budget;
}
