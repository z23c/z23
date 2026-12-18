/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrp_internal.h"

#include <string.h>

static bool key_equal(const struct zrp_key *a, const struct zrp_key *b)
{
    return a->kind == b->kind && a->digest64 == b->digest64 &&
           zcontract_asset_id_equal(&a->asset, &b->asset);
}

bool zrp_kind_valid(enum zrp_kind kind)
{
    return kind >= ZRP_MESH && kind <= ZRP_SHADER;
}

bool zrp_key_valid(const struct zrp_key *key)
{
    return key && zrp_kind_valid(key->kind) &&
           (key->digest64 != 0 || !zcontract_asset_id_is_zero(&key->asset));
}

uint32_t zrp_key_bucket(const struct zrp_pool *pool, const struct zrp_key *key)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = (hash ^ (uint8_t)key->kind) * UINT64_C(1099511628211);
    for (unsigned shift = 0; shift < 64; shift += 8) {
        uint8_t byte = (uint8_t)(key->digest64 >> shift);
        hash = (hash ^ byte) * UINT64_C(1099511628211);
    }
    for (size_t i = 0; i < sizeof key->asset.sha3_256; ++i)
        hash = (hash ^ key->asset.sha3_256[i]) * UINT64_C(1099511628211);
    return (uint32_t)(hash % pool->bucket_count);
}

uint32_t zrp_find_key(const struct zrp_pool *pool, const struct zrp_key *key)
{
    uint32_t index = pool->buckets[zrp_key_bucket(pool, key)];
    while (index != ZRP_NIL) {
        if (key_equal(&pool->slots[index].key, key))
            return index;
        index = pool->slots[index].hash_next;
    }
    return ZRP_NIL;
}

zrp_handle zrp_slot_handle(const struct zrp_pool *pool, uint32_t index)
{
    const struct zrp_slot *slot = &pool->slots[index];
    return zcontract_handle_pack(index, slot->generation, (uint8_t)slot->key.kind);
}

enum zrp_err zrp_lookup(const struct zrp_pool *pool, zrp_handle handle,
                        uint32_t *out_index)
{
    if (!zrp_pool_valid(pool) || !out_index)
        return ZRP_INVALID_ARG;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (!zcontract_handle_is_valid(handle) || parts.index >= pool->slot_capacity)
        return ZRP_STALE_HANDLE;
    const struct zrp_slot *slot = &pool->slots[parts.index];
    if (slot->state == ZRP_EMPTY || slot->generation != parts.generation)
        return ZRP_STALE_HANDLE;
    if (parts.type_tag != (uint8_t)slot->key.kind)
        return ZRP_WRONG_KIND;
    *out_index = parts.index;
    return ZRP_OK;
}

static enum zrp_err config_valid(const struct zrp_config *config)
{
    if (!config || !config->slots || !config->buckets || !config->retire_queue)
        return ZRP_INVALID_ARG;
    if (!config->slot_capacity || !config->bucket_count ||
        config->retire_capacity < config->slot_capacity)
        return ZRP_INVALID_ARG;
    if (!config->max_cpu_bytes || !config->max_gpu_bytes)
        return ZRP_INVALID_ARG;
    return ZRP_OK;
}

enum zrp_err zrp_init(struct zrp_pool *pool, const struct zrp_config *config)
{
    if (!pool)
        return ZRP_INVALID_ARG;
    memset(pool, 0, sizeof *pool);
    enum zrp_err valid = config_valid(config);
    if (valid != ZRP_OK)
        return valid;

    pool->slots = config->slots;
    pool->buckets = config->buckets;
    pool->retire_queue = config->retire_queue;
    pool->slot_capacity = config->slot_capacity;
    pool->bucket_count = config->bucket_count;
    pool->retire_capacity = config->retire_capacity;
    pool->defer_frames = config->defer_frames;
    pool->max_cpu_bytes = config->max_cpu_bytes;
    pool->max_gpu_bytes = config->max_gpu_bytes;
    pool->retire_head = ZRP_NIL;
    pool->retire_tail = ZRP_NIL;

    for (uint32_t i = 0; i < pool->bucket_count; ++i)
        pool->buckets[i] = ZRP_NIL;
    for (uint32_t i = 0; i < pool->slot_capacity; ++i) {
        pool->slots[i] = (struct zrp_slot){
            .generation = 1,
            .hash_next = i + 1u < pool->slot_capacity ? i + 1u : ZRP_NIL,
            .state = ZRP_EMPTY
        };
        pool->retire_queue[i] = (struct zrp_retire_node){ZRP_NIL, ZRP_NIL};
    }
    pool->magic = ZRP_MAGIC;
    return ZRP_OK;
}

enum zrp_err zrp_resolve(const struct zrp_pool *pool, zrp_handle handle,
                         enum zrp_kind expected, struct zrp_view *out)
{
    if (!out)
        return ZRP_INVALID_ARG;
    memset(out, 0, sizeof *out);
    if (expected != ZRP_KIND_NONE && !zrp_kind_valid(expected))
        return ZRP_INVALID_ARG;
    uint32_t index;
    enum zrp_err result = zrp_lookup(pool, handle, &index);
    if (result != ZRP_OK)
        return result;
    const struct zrp_slot *slot = &pool->slots[index];
    if (expected != ZRP_KIND_NONE && expected != slot->key.kind)
        return ZRP_WRONG_KIND;
    *out = (struct zrp_view){
        .key = slot->key,
        .data = slot->data,
        .cpu_bytes = slot->cpu_bytes,
        .gpu_bytes = slot->gpu_bytes,
        .asset_rev = slot->asset_rev,
        .refcount = slot->refcount,
        .state = slot->state,
        .pinned = slot->pinned
    };
    return ZRP_OK;
}

static void stats_add(struct zrp_kind_stats *stats, const struct zrp_slot *slot)
{
    stats->cpu_bytes += slot->cpu_bytes;
    stats->gpu_bytes += slot->gpu_bytes;
    stats->resident_count++;
    stats->evictable_count += slot->state == ZRP_EVICTABLE;
    stats->pinned_count += slot->pinned;
}

enum zrp_err zrp_stats(const struct zrp_pool *pool, struct zrp_stats *out)
{
    if (!out)
        return ZRP_INVALID_ARG;
    memset(out, 0, sizeof *out);
    if (!zrp_pool_valid(pool))
        return ZRP_INVALID_ARG;
    for (uint32_t i = 0; i < pool->slot_capacity; ++i) {
        const struct zrp_slot *slot = &pool->slots[i];
        if (slot->state == ZRP_EMPTY)
            continue;
        stats_add(&out->by_kind[slot->key.kind], slot);
        stats_add(&out->total, slot);
    }
    out->dedup_hits = pool->dedup_hits;
    out->eviction_count = pool->eviction_count;
    out->resurrection_count = pool->resurrection_count;
    return ZRP_OK;
}

const char *zrp_err_str(enum zrp_err error)
{
    static const char *const names[] = {
        "OK", "INVALID_ARG", "OUT_OF_RANGE", "CAPACITY", "DENIED", "NOT_FOUND",
        "STALE_HANDLE", "CORRUPT", "OVERFLOW", "BUDGET_EXCEEDED", "WRONG_KIND",
        "UNDERFLOW", "NOT_PINNED"
    };
    static_assert(sizeof names / sizeof names[0] == ZRP_NOT_PINNED + 1);
    return (unsigned)error <= ZRP_NOT_PINNED ? names[error] : "UNKNOWN";
}
