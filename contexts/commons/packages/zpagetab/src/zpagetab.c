/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: hashing, table identity, storage validation, initialization,
 * lookup, status text and the deterministic table digest. */
#include "zpagetab_internal.h"

#include <string.h>

uint64_t zpti_hash_bytes(uint64_t hash, const void *bytes, size_t count)
{
    const unsigned char *p = bytes;
    for (size_t i = 0; i < count; ++i) {
        hash ^= p[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

uint64_t zpti_hash_u64(uint64_t hash, uint64_t value)
{
    unsigned char encoded[8];
    for (size_t i = 0; i < sizeof encoded; ++i) {
        encoded[i] = (unsigned char)value;
        value >>= 8;
    }
    return zpti_hash_bytes(hash, encoded, sizeof encoded);
}

size_t zpt_entry_count(const struct zpt_config *config)
{
    size_t total = 0;
    if (!config || !config->page_counts || config->resource_count == 0)
        return SIZE_MAX;
    for (size_t i = 0; i < config->resource_count; ++i) {
        uint32_t count = config->page_counts[i];
        if (count == 0 || total > SIZE_MAX - count)
            return SIZE_MAX;
        total += count;
    }
    return total;
}

size_t zpti_index(const struct zpt_table *t, uint32_t rid, uint32_t pid)
{
    if (!t || !t->entries || rid >= t->resource_count)
        return ZPT_NONE;
    if (pid >= t->resources[rid].count)
        return ZPT_NONE;
    return (size_t)t->resources[rid].base + pid;
}

struct zpt_pte *zpti_entry(struct zpt_table *t, uint32_t rid, uint32_t pid)
{
    size_t index = zpti_index(t, rid, pid);
    return index == ZPT_NONE ? NULL : &t->entries[index];
}

enum zpt_status zpti_resolve(const struct zpt_table *t, struct zpt_token token,
                             struct zpt_pte **out_entry, size_t *out_frame)
{
    size_t index = zpti_index(t, token.resource_id, token.page_index);
    if (index == ZPT_NONE)
        return ZPT_INVALID;
    struct zpt_pte *entry = &t->entries[index];
    bool mapped = entry->state == ZPT_RESIDENT || entry->state == ZPT_EVICTING;
    if (!mapped || token.frame >= t->frame_count || entry->frame != token.frame ||
        entry->generation != token.generation)
        return ZPT_STALE;
    *out_entry = entry;
    *out_frame = token.frame;
    return ZPT_OK;
}

/* Byte ranges [a, a + a_bytes) and [b, b + b_bytes). Empty ranges never
 * overlap; otherwise the lower start owns the comparison and the
 * subtraction cannot wrap. */
static bool zpt_overlap(uintptr_t a, size_t a_bytes, uintptr_t b, size_t b_bytes)
{
    if (a_bytes == 0 || b_bytes == 0)
        return false;
    if (a > b) {
        uintptr_t swap_address = a;
        size_t swap_bytes = a_bytes;
        a = b;
        a_bytes = b_bytes;
        b = swap_address;
        b_bytes = swap_bytes;
    }
    return b - a < a_bytes;
}

bool zpti_live(const struct zpt_table *t)
{
    return t && t->entries;
}

bool zpti_out_ok(const struct zpt_table *t, const void *out, size_t bytes)
{
    if (!out)
        return false;
    if (!zpti_live(t))
        return true;
    uintptr_t target = (uintptr_t)out;
    if (zpt_overlap(target, bytes, (uintptr_t)t, sizeof *t))
        return false;
    if (zpt_overlap(target, bytes, (uintptr_t)t->entries,
                    t->entry_count * sizeof *t->entries))
        return false;
    if (zpt_overlap(target, bytes, (uintptr_t)t->frames,
                    t->frame_count * sizeof *t->frames))
        return false;
    if (zpt_overlap(target, bytes, (uintptr_t)t->queue,
                    t->queue_capacity * sizeof *t->queue))
        return false;
    return !zpt_overlap(target, bytes, (uintptr_t)t->resources,
                        t->resource_count * sizeof *t->resources);
}

struct zpt_range {
    uintptr_t start;
    size_t bytes;
};

static bool zpt_clash(const struct zpt_range *ranges, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (size_t j = i + 1; j < count; ++j)
            if (zpt_overlap(ranges[i].start, ranges[i].bytes, ranges[j].start, ranges[j].bytes))
                return true;
    return false;
}

/* Sizes must be addressable: uint32_t frame, resource and base fields. */
static bool zpt_sizes_fit(const struct zpt_config *c, size_t entries)
{
    return entries <= UINT32_MAX && c->resource_count <= UINT32_MAX &&
           c->frame_count <= UINT32_MAX &&
           entries <= SIZE_MAX / sizeof(struct zpt_pte) &&
           c->resource_count <= SIZE_MAX / sizeof(struct zpt_resource) &&
           c->frame_count <= SIZE_MAX / sizeof(struct zpt_frame) &&
           c->queue_capacity <= SIZE_MAX / sizeof(struct zpt_request);
}

static bool zpt_ranges_clash(struct zpt_table *t, const struct zpt_config *c,
                             const struct zpt_storage *s, size_t entries)
{
    struct zpt_range ranges[6] = {
        { (uintptr_t)t, sizeof *t },
        { (uintptr_t)c->page_counts, c->resource_count * sizeof *c->page_counts },
        { (uintptr_t)s->resources, c->resource_count * sizeof *s->resources },
        { (uintptr_t)s->entries, entries * sizeof *s->entries },
        { (uintptr_t)s->frames, c->frame_count * sizeof *s->frames },
        { (uintptr_t)s->queue, c->queue_capacity * sizeof *s->queue },
    };
    return zpt_clash(ranges, 6);
}

static void zpt_fill(struct zpt_table *t, const struct zpt_config *c,
                     const struct zpt_storage *s, size_t entries)
{
    uint32_t base = 0;
    memset(s->resources, 0, c->resource_count * sizeof *s->resources);
    memset(s->entries, 0, entries * sizeof *s->entries);
    memset(s->frames, 0, c->frame_count * sizeof *s->frames);
    memset(s->queue, 0, c->queue_capacity * sizeof *s->queue);
    t->resources = s->resources;
    t->entries = s->entries;
    t->frames = s->frames;
    t->queue = s->queue;
    t->resource_count = c->resource_count;
    t->entry_count = entries;
    t->frame_count = c->frame_count;
    t->queue_capacity = c->queue_capacity;
    t->free_count = c->frame_count;
    t->byte_budget = c->byte_budget;
    for (size_t i = 0; i < c->resource_count; ++i) {
        t->resources[i] = (struct zpt_resource){ base, c->page_counts[i] };
        base += c->page_counts[i];
    }
}

enum zpt_status zpt_init(struct zpt_table *t, const struct zpt_config *c,
                         const struct zpt_storage *s)
{
    struct zpt_config config;
    struct zpt_storage storage;
    size_t entries;
    if (!t)
        return ZPT_INVALID;
    if (!c || !s) {
        *t = (struct zpt_table){0};
        return ZPT_INVALID;
    }
    /* The inputs are read before the table is cleared: a table placed over
     * the caller's input storage must not zero them first, and the copies
     * stay readable while the managed arrays are cleared in zpt_fill. */
    config = *c;
    storage = *s;
    *t = (struct zpt_table){0};
    entries = zpt_entry_count(&config);
    if (!storage.resources || !storage.entries || !storage.frames || !storage.queue ||
        config.frame_count == 0 || config.queue_capacity == 0)
        return ZPT_INVALID;
    if (!zpt_sizes_fit(&config, entries) || zpt_ranges_clash(t, &config, &storage, entries))
        return ZPT_INVALID;
    zpt_fill(t, &config, &storage, entries);
    return ZPT_OK;
}

enum zpt_status zpt_lookup(const struct zpt_table *t, uint32_t rid, uint32_t pid,
                           struct zpt_mapping *out)
{
    if (!zpti_out_ok(t, out, sizeof *out))
        return ZPT_INVALID;
    size_t index = zpti_index(t, rid, pid);
    *out = (struct zpt_mapping){0};
    if (index == ZPT_NONE)
        return ZPT_INVALID;
    const struct zpt_pte *entry = &t->entries[index];
    out->state = entry->state;
    if (entry->state == ZPT_RESIDENT || entry->state == ZPT_EVICTING)
        out->token = (struct zpt_token){ entry->generation, rid, pid, entry->frame };
    return ZPT_OK;
}

static uint64_t zpt_digest_shape(const struct zpt_table *t, uint64_t hash)
{
    hash = zpti_hash_u64(hash, t->resource_count);
    hash = zpti_hash_u64(hash, t->entry_count);
    hash = zpti_hash_u64(hash, t->frame_count);
    hash = zpti_hash_u64(hash, t->queue_capacity);
    hash = zpti_hash_u64(hash, t->byte_budget);
    for (size_t i = 0; i < t->resource_count; ++i) {
        hash = zpti_hash_u64(hash, t->resources[i].base);
        hash = zpti_hash_u64(hash, t->resources[i].count);
    }
    return hash;
}

static uint64_t zpt_digest_content(const struct zpt_table *t, uint64_t hash)
{
    for (size_t i = 0; i < t->entry_count; ++i) {
        const struct zpt_pte *e = &t->entries[i];
        hash = zpti_hash_u64(hash, e->generation);
        hash = zpti_hash_u64(hash, e->bytes);
        hash = zpti_hash_u64(hash, e->frame);
        hash = zpti_hash_u64(hash, (uint64_t)e->state);
    }
    for (size_t i = 0; i < t->frame_count; ++i) {
        const struct zpt_frame *f = &t->frames[i];
        hash = zpti_hash_u64(hash, f->used);
        hash = zpti_hash_u64(hash, f->resource_id);
        hash = zpti_hash_u64(hash, f->page_index);
        hash = zpti_hash_u64(hash, f->pin_count);
        hash = zpti_hash_u64(hash, f->last_access);
    }
    /* The queue hashes in first-in order, independent of the ring head. */
    for (size_t i = 0; i < t->queue_count; ++i) {
        const struct zpt_request *r = &t->queue[(t->queue_head + i) % t->queue_capacity];
        hash = zpti_hash_u64(hash, r->resource_id);
        hash = zpti_hash_u64(hash, r->page_index);
    }
    return hash;
}

static uint64_t zpt_digest_counters(const struct zpt_table *t, uint64_t hash)
{
    hash = zpti_hash_u64(hash, t->queue_count);
    hash = zpti_hash_u64(hash, t->resident_count);
    hash = zpti_hash_u64(hash, t->free_count);
    hash = zpti_hash_u64(hash, t->requested_count);
    hash = zpti_hash_u64(hash, t->evicting_count);
    hash = zpti_hash_u64(hash, t->active_bytes);
    hash = zpti_hash_u64(hash, t->tick);
    hash = zpti_hash_u64(hash, t->generation);
    hash = zpti_hash_u64(hash, t->faults);
    return zpti_hash_u64(hash, t->hits);
}

uint64_t zpt_digest(const struct zpt_table *t)
{
    if (!t || !t->entries)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = zpt_digest_shape(t, hash);
    hash = zpt_digest_content(t, hash);
    return zpt_digest_counters(t, hash);
}

const char *zpt_status_string(enum zpt_status status)
{
    static const char *const names[] = {
        "ok",
        "miss: page requested",
        "hit: resident page touched",
        "pending: page already requested",
        "empty: nothing queued or resident",
        "invalid argument",
        "stale token",
        "not resident",
        "evicting",
        "pinned",
        "invalid state for the operation",
        "capacity exhausted",
        "no evictable page",
        "byte budget exceeded",
    };
    unsigned index = (unsigned)status;
    static_assert(sizeof names / sizeof names[0] == ZPT_BUDGET + 1,
                  "status names cover every zpt_status value");
    return index < sizeof names / sizeof names[0] ? names[index] : "unknown status";
}
