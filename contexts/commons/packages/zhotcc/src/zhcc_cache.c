/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhcc_internal.h"

enum zhcc_status zhcc_cache_init(struct zhcc_cache *cache,
                                 uint8_t *pool, size_t pool_cap)
{
    if (!cache || !pool || pool_cap < ZHCC_CACHE_SLOTS)
        return ZHCC_ERR_INVALID;
    memset(cache, 0, sizeof(*cache));
    cache->pool = pool;
    cache->pool_cap = pool_cap;
    cache->slot_stride = pool_cap / ZHCC_CACHE_SLOTS;
    return ZHCC_OK;
}

static bool slot_matches_key(const struct zhcc_cache_slot *slot,
                             enum zhcc_target target,
                             const uint8_t abi_hash[ZHCC_DIGEST_LEN],
                             const uint8_t source_digest[ZHCC_DIGEST_LEN])
{
    return slot->occupied &&
           slot->target == target &&
           zsha256_compare(slot->abi_hash, abi_hash) == 0 &&
           zsha256_compare(slot->source_digest, source_digest) == 0;
}

static uint32_t choose_store_slot(const struct zhcc_cache *cache,
                                  const struct zhcc_bin_capsule *capsule)
{
    for (uint32_t i = 0; i < ZHCC_CACHE_SLOTS; ++i) {
        if (slot_matches_key(&cache->slots[i], capsule->target,
                             capsule->abi_hash, capsule->source_digest))
            return i;
    }
    uint32_t victim = 0;
    uint64_t oldest_seq = UINT64_MAX;
    for (uint32_t i = 0; i < ZHCC_CACHE_SLOTS; ++i) {
        if (!cache->slots[i].occupied)
            return i;
        if (cache->slots[i].seq < oldest_seq) {
            oldest_seq = cache->slots[i].seq;
            victim = i;
        }
    }
    return victim;
}

enum zhcc_status zhcc_cache_store(struct zhcc_cache *cache,
                                  const struct zhcc_bin_capsule *capsule)
{
    if (!cache || !cache->pool || !capsule)
        return ZHCC_ERR_INVALID;
    enum zhcc_status st = zhcc_verify_capsule(capsule, NULL);
    if (st != ZHCC_OK)
        return st;
    if ((size_t)capsule->binary_len > cache->slot_stride)
        return ZHCC_ERR_CAPACITY;
    if (cache->next_seq == UINT64_MAX)
        return ZHCC_ERR_OVERFLOW;

    uint32_t idx = choose_store_slot(cache, capsule);
    struct zhcc_cache_slot *slot = &cache->slots[idx];
    bool was_occupied = slot->occupied;
    uint8_t *dst = cache->pool + (size_t)idx * cache->slot_stride;

    memmove(dst, capsule->binary, capsule->binary_len);
    slot->occupied = true;
    slot->target = capsule->target;
    slot->generation = capsule->generation;
    slot->seq = ++cache->next_seq;
    memcpy(slot->abi_hash, capsule->abi_hash, ZHCC_DIGEST_LEN);
    memcpy(slot->source_digest, capsule->source_digest, ZHCC_DIGEST_LEN);
    memcpy(slot->image_digest, capsule->image_digest, ZHCC_DIGEST_LEN);
    memcpy(slot->capsule_digest, capsule->capsule_digest, ZHCC_DIGEST_LEN);
    slot->compile_us = capsule->compile_us;
    slot->link_us = capsule->link_us;
    slot->pch_hit = capsule->pch_hit;
    slot->binary_len = capsule->binary_len;
    if (!was_occupied)
        cache->count++;
    return ZHCC_OK;
}

static void export_slot(const struct zhcc_cache *cache, uint32_t idx,
                        struct zhcc_bin_capsule *out)
{
    const struct zhcc_cache_slot *slot = &cache->slots[idx];
    memset(out, 0, sizeof(*out));
    out->abi_version = ZHCC_ABI_VERSION;
    out->target = slot->target;
    out->generation = slot->generation;
    memcpy(out->abi_hash, slot->abi_hash, ZHCC_DIGEST_LEN);
    memcpy(out->source_digest, slot->source_digest, ZHCC_DIGEST_LEN);
    memcpy(out->image_digest, slot->image_digest, ZHCC_DIGEST_LEN);
    memcpy(out->capsule_digest, slot->capsule_digest, ZHCC_DIGEST_LEN);
    out->compile_us = slot->compile_us;
    out->link_us = slot->link_us;
    out->pch_hit = slot->pch_hit;
    out->binary = cache->pool + (size_t)idx * cache->slot_stride;
    out->binary_len = slot->binary_len;
}

enum zhcc_status zhcc_cache_lookup(const struct zhcc_cache *cache,
                                   enum zhcc_target target,
                                   const uint8_t abi_hash[ZHCC_DIGEST_LEN],
                                   const uint8_t source_digest[ZHCC_DIGEST_LEN],
                                   struct zhcc_bin_capsule *out)
{
    if (!cache || !cache->pool || !abi_hash || !source_digest || !out)
        return ZHCC_ERR_INVALID;
    if (!zhcc_target_valid(target))
        return ZHCC_ERR_TARGET;
    for (uint32_t i = 0; i < ZHCC_CACHE_SLOTS; ++i) {
        if (slot_matches_key(&cache->slots[i], target, abi_hash, source_digest)) {
            export_slot(cache, i, out);
            return ZHCC_OK;
        }
    }
    return ZHCC_ERR_NOT_FOUND;
}

static bool slot_eligible_rollback(const struct zhcc_cache_slot *s,
                                   enum zhcc_target target,
                                   const uint8_t abi_hash[ZHCC_DIGEST_LEN],
                                   uint64_t current_generation)
{
    if (!s->occupied || s->target != target ||
        s->generation >= current_generation)
        return false;
    return zsha256_compare(s->abi_hash, abi_hash) == 0;
}

static bool slot_is_newer_rollback(const struct zhcc_cache_slot *s,
                                   bool found, uint64_t best_gen,
                                   uint64_t best_seq)
{
    if (!found || s->generation > best_gen)
        return true;
    return s->generation == best_gen && s->seq > best_seq;
}

enum zhcc_status zhcc_cache_rollback(const struct zhcc_cache *cache,
                                     enum zhcc_target target,
                                     const uint8_t abi_hash[ZHCC_DIGEST_LEN],
                                     uint64_t current_generation,
                                     struct zhcc_bin_capsule *out)
{
    if (!cache || !cache->pool || !abi_hash || !out)
        return ZHCC_ERR_INVALID;
    if (!zhcc_target_valid(target))
        return ZHCC_ERR_TARGET;

    bool found = false;
    uint32_t best_idx = 0;
    uint64_t best_gen = 0;
    uint64_t best_seq = 0;

    for (uint32_t i = 0; i < ZHCC_CACHE_SLOTS; ++i) {
        const struct zhcc_cache_slot *s = &cache->slots[i];
        if (!slot_eligible_rollback(s, target, abi_hash, current_generation))
            continue;
        if (slot_is_newer_rollback(s, found, best_gen, best_seq)) {
            found = true;
            best_idx = i;
            best_gen = s->generation;
            best_seq = s->seq;
        }
    }
    if (!found)
        return ZHCC_ERR_NOT_FOUND;
    export_slot(cache, best_idx, out);
    return ZHCC_OK;
}
