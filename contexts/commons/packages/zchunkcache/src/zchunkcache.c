/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkcache/zchunkcache.h"
#include <string.h>

static bool valid(const struct zcc_cache *c)
{
    return c && c->slab && c->slots && c->count && c->count <= ZCC_MAX_SLOTS
        && c->stride && c->stride <= SIZE_MAX / c->count;
}

static void wipe(volatile uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        p[i] = 0;
}

enum zcc_status zcc_init(struct zcc_cache *c, uint8_t *slab, size_t slab_len,
                         struct zcc_slot *slots, size_t count, size_t stride)
{
    if (!c)
        return ZCC_ERR_INVALID;
    *c = (struct zcc_cache){0};
    if (!slab || !slots || !count || !stride)
        return ZCC_ERR_INVALID;
    if (count > ZCC_MAX_SLOTS)
        return ZCC_ERR_CAPACITY;
    if (stride > slab_len / count)
        return ZCC_ERR_INVALID;
    *c = (struct zcc_cache){slab, slots, count, stride, 0};
    wipe(slab, count * stride);
    memset(slots, 0, count * sizeof *slots);
    return ZCC_OK;
}

static size_t lookup(const struct zcc_cache *c, const zcc_id id)
{
    for (size_t i = 0; i < c->count; ++i)
        if (c->slots[i].byte_len && !memcmp(c->slots[i].chunk_id, id, sizeof(zcc_id)))
            return i;
    return c->count;
}

/* Preserve recency across clock rollover by replacing ticks with ranks. */
static void rebase(struct zcc_cache *c)
{
    uint64_t ranks[ZCC_MAX_SLOTS] = {0};
    for (size_t i = 0; i < c->count; ++i) {
        if (!c->slots[i].byte_len)
            continue;
        ranks[i] = 1;
        for (size_t j = 0; j < c->count; ++j)
            if (c->slots[j].byte_len && c->slots[j].last_tick < c->slots[i].last_tick)
                ++ranks[i];
    }
    for (size_t i = 0; i < c->count; ++i)
        c->slots[i].last_tick = ranks[i];
    c->tick = c->count;
}

static void touch(struct zcc_cache *c, size_t i)
{
    if (c->tick == UINT64_MAX)
        rebase(c);
    c->slots[i].last_tick = ++c->tick;
}

static void discard(struct zcc_cache *c, size_t i)
{
    if (c->slots[i].is_private)
        wipe(c->slab + i * c->stride, c->stride);
    memset(&c->slots[i], 0, sizeof c->slots[i]);
}

static size_t victim(const struct zcc_cache *c)
{
    size_t oldest = c->count;
    for (size_t i = 0; i < c->count; ++i) {
        const struct zcc_slot *s = &c->slots[i];
        if (s->pinned || !s->byte_len)
            continue;
        if (oldest == c->count || s->last_tick < c->slots[oldest].last_tick)
            oldest = i;
    }
    return oldest;
}

enum zcc_status zcc_evict_one(struct zcc_cache *c)
{
    if (!valid(c))
        return ZCC_ERR_INVALID;
    size_t i = victim(c);
    if (i == c->count) {
        for (size_t j = 0; j < c->count; ++j)
            if (c->slots[j].byte_len)
                return ZCC_ERR_ALL_PINNED;
        return ZCC_ERR_MISS;
    }
    discard(c, i);
    return ZCC_OK;
}

enum zcc_status zcc_flush_private(struct zcc_cache *c)
{
    if (!valid(c))
        return ZCC_ERR_INVALID;
    for (size_t i = 0; i < c->count; ++i)
        if (c->slots[i].is_private)
            discard(c, i);
    return ZCC_OK;
}

static size_t available(const struct zcc_cache *c)
{
    for (size_t i = 0; i < c->count; ++i)
        if (!c->slots[i].byte_len)
            return i;
    return victim(c);
}

enum zcc_status zcc_put(struct zcc_cache *c, const zcc_id id, const uint8_t *data,
                        size_t len, uint64_t epoch, bool pinned, bool is_private)
{
    if (!valid(c) || !id || !data || !len)
        return ZCC_ERR_INVALID;
    if (len > c->stride)
        return ZCC_ERR_OVERSIZE;
    size_t i = lookup(c, id);
    if (i == c->count) {
        i = available(c);
        if (i == c->count)
            return ZCC_ERR_ALL_PINNED;
        discard(c, i);
        memcpy(c->slab + i * c->stride, data, len);
        memcpy(c->slots[i].chunk_id, id, sizeof(zcc_id));
        c->slots[i].byte_len = len;
    } else if (c->slots[i].byte_len != len ||
               memcmp(c->slab + i * c->stride, data, len)) {
        return ZCC_ERR_CONFLICT;
    }
    struct zcc_slot *s = &c->slots[i];
    s->pinned |= pinned;
    s->is_private |= is_private;
    s->verified_epoch = epoch;
    touch(c, i);
    return ZCC_OK;
}

enum zcc_status zcc_get(struct zcc_cache *c, const zcc_id id,
                        const uint8_t **data, size_t *len)
{
    if (data)
        *data = NULL;
    if (len)
        *len = 0;
    if (!valid(c) || !id || !data || !len)
        return ZCC_ERR_INVALID;
    size_t i = lookup(c, id);
    if (i == c->count)
        return ZCC_ERR_MISS;
    touch(c, i);
    *data = c->slab + i * c->stride;
    *len = c->slots[i].byte_len;
    return ZCC_OK;
}

enum zcc_status zcc_pin(struct zcc_cache *c, const zcc_id id, bool pinned)
{
    if (!valid(c) || !id)
        return ZCC_ERR_INVALID;
    size_t i = lookup(c, id);
    if (i == c->count)
        return ZCC_ERR_MISS;
    c->slots[i].pinned = pinned;
    return ZCC_OK;
}

static bool queued(const zcc_id *queue, size_t n, const zcc_id id)
{
    for (size_t i = 0; i < n; ++i)
        if (!memcmp(queue[i], id, sizeof(zcc_id)))
            return true;
    return false;
}

static void heat(struct zcc_cache *c, const zcc_id *ids, size_t n)
{
    for (size_t j = 0; j < n; ++j) {
        size_t i = lookup(c, ids[j]);
        if (i != c->count)
            touch(c, i);
    }
}

enum zcc_status zcc_plan_prefetch(struct zcc_cache *c, const zcc_id *ids,
                                  size_t n, zcc_id *queue, size_t capacity,
                                  struct zcc_plan *plan)
{
    if (plan)
        *plan = (struct zcc_plan){0};
    if (!queue || capacity > SIZE_MAX / sizeof(zcc_id))
        return ZCC_ERR_INVALID;
    memset(queue, 0, capacity * sizeof(zcc_id));
    if (!valid(c) || !ids || !plan || n > SIZE_MAX / sizeof(zcc_id))
        return ZCC_ERR_INVALID;

    struct zcc_plan result = {0};
    bool seen[ZCC_MAX_SLOTS] = {0};
    for (size_t j = 0; j < n; ++j) {
        size_t i = lookup(c, ids[j]);
        if (i != c->count) {
            if (!seen[i]) {
                seen[i] = true;
                ++result.hits;
                result.bytes_saved += c->slots[i].byte_len;
            }
        } else if (!queued(queue, result.missing, ids[j])) {
            if (result.missing == capacity) {
                memset(queue, 0, capacity * sizeof(zcc_id));
                return ZCC_ERR_CAPACITY;
            }
            memcpy(queue[result.missing++], ids[j], sizeof(zcc_id));
        }
    }
    /* Commit heat only after the complete queue fits. */
    heat(c, ids, n);
    *plan = result;
    return ZCC_OK;
}
