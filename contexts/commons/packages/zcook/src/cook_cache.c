/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Recipe keys, the budgeted LRU cache and the incremental build driver.
 */
#include "zcook_internal.h"
#include <string.h>

static int hash_cmp(const struct zcook_hash *a, const struct zcook_hash *b)
{
    return memcmp(a->b, b->b, ZCOOK_HASH_BYTES);
}

void zcook_sha3_sorted_hashes(struct zcook_sha3 *s, const struct zcook_hash *hashes,
                             uint32_t count)
{
    uint8_t order[ZCOOK_MAX_NODE_DEPS];
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t j = i;
        while (j && hash_cmp(&hashes[order[j - 1]], &hashes[i]) > 0) {
            order[j] = order[j - 1];
            --j;
        }
        order[j] = (uint8_t)i;
    }
    for (uint32_t i = 0; i < count; ++i)
        zcook_sha3_update(s, hashes[order[i]].b, ZCOOK_HASH_BYTES);
}

enum zcook_status zcook_recipe_key(enum zcook_kind kind,
                                   const struct zcook_hash *source_hash,
                                   uint32_t importer_version, uint32_t target_profile,
                                   const struct zcook_hash *dep_hashes, uint32_t dep_count,
                                   struct zcook_hash *out)
{
    static const char domain[] = "zcook.recipe.v1";
    if (kind < ZCOOK_KIND_MESH || kind > ZCOOK_KIND_SCENE || !source_hash || !out ||
        dep_count > ZCOOK_MAX_NODE_DEPS || (dep_count && !dep_hashes))
        return ZCOOK_ERR_ARG;
    struct zcook_sha3 s;
    zcook_sha3_init(&s);
    zcook_sha3_update(&s, domain, sizeof domain);
    zcook_sha3_u32(&s, kind);
    zcook_sha3_update(&s, source_hash->b, ZCOOK_HASH_BYTES);
    zcook_sha3_u32(&s, importer_version);
    zcook_sha3_u32(&s, target_profile);
    zcook_sha3_u32(&s, dep_count);
    zcook_sha3_sorted_hashes(&s, dep_hashes, dep_count);
    zcook_sha3_final(&s, out);
    return ZCOOK_OK;
}

enum zcook_status zcook_cache_init(struct zcook_cache *cache,
                                   struct zcook_cache_entry *entries, uint32_t capacity,
                                   uint64_t vram_budget, uint64_t disk_budget)
{
    if (!cache || !entries || !capacity)
        return ZCOOK_ERR_ARG;
    memset(cache, 0, sizeof *cache);
    memset(entries, 0, capacity * sizeof *entries);
    cache->entries = entries;
    cache->capacity = capacity;
    cache->vram_budget = vram_budget;
    cache->disk_budget = disk_budget;
    return ZCOOK_OK;
}

static uint32_t find_key(const struct zcook_cache *cache, const struct zcook_hash *key)
{
    for (uint32_t i = 0; i < cache->count; ++i)
        if (!hash_cmp(&cache->entries[i].key, key))
            return i;
    return cache->count;
}

const struct zcook_cooked *zcook_cache_peek(const struct zcook_cache *cache,
                                           const struct zcook_hash *key)
{
    uint32_t i = find_key(cache, key);
    return i < cache->count ? &cache->entries[i].cooked : nullptr;
}

bool zcook_cache_lookup(struct zcook_cache *cache, const struct zcook_hash *key,
                        struct zcook_cooked *out)
{
    if (!cache || !key)
        return false;
    uint32_t i = find_key(cache, key);
    if (i == cache->count)
        return false;
    cache->entries[i].stamp = ++cache->clock;
    if (out)
        *out = cache->entries[i].cooked;
    return true;
}

static void drop(struct zcook_cache *cache, uint32_t i)
{
    cache->vram_used -= cache->entries[i].cooked.vram_bytes;
    cache->disk_used -= cache->entries[i].cooked.disk_bytes;
    cache->entries[i] = cache->entries[--cache->count];
    memset(&cache->entries[cache->count], 0, sizeof cache->entries[0]);
}

static uint32_t oldest(const struct zcook_cache *cache)
{
    uint32_t best = 0;
    for (uint32_t i = 1; i < cache->count; ++i)
        if (cache->entries[i].stamp < cache->entries[best].stamp)
            best = i;
    return best;
}

static bool fits(const struct zcook_cache *cache, const struct zcook_cooked *cooked)
{
    return cache->count < cache->capacity &&
           cooked->vram_bytes <= cache->vram_budget - cache->vram_used &&
           cooked->disk_bytes <= cache->disk_budget - cache->disk_used;
}

enum zcook_status zcook_cache_store(struct zcook_cache *cache, const struct zcook_hash *key,
                                    const struct zcook_cooked *cooked)
{
    if (!cache || !key || !cooked)
        return ZCOOK_ERR_ARG;
    /* key and cooked may point into a slot that drop() moves or clears. */
    const struct zcook_hash key_copy = *key;
    const struct zcook_cooked record = *cooked;
    if (record.vram_bytes > cache->vram_budget || record.disk_bytes > cache->disk_budget)
        return ZCOOK_ERR_BUDGET;
    uint32_t i = find_key(cache, &key_copy);
    if (i < cache->count)
        drop(cache, i);
    while (!fits(cache, &record)) {
        drop(cache, oldest(cache));
        ++cache->evictions;
    }
    cache->entries[cache->count++] =
        (struct zcook_cache_entry){key_copy, record, ++cache->clock};
    cache->vram_used += record.vram_bytes;
    cache->disk_used += record.disk_bytes;
    return ZCOOK_OK;
}

static enum zcook_status node_key(const struct zcook_build *build,
                                  const struct zcook_node *node, struct zcook_hash *key)
{
    const struct zcook_dag *dag = build->dag;
    struct zcook_hash deps[ZCOOK_MAX_NODE_DEPS];
    for (uint32_t i = 0; i < node->dep_count; ++i) {
        uint32_t d = zcook_dag_index(dag, dag->edges[node->first_dep + i]);
        deps[i] = dag->nodes[d].cooked_hash;
    }
    return zcook_recipe_key(node->kind, &node->source_hash, build->importer_version,
                            build->target_profile, deps, node->dep_count, key);
}

static enum zcook_status cook_node(const struct zcook_build *build, struct zcook_node *node,
                                   struct zcook_report *report)
{
    struct zcook_hash key;
    enum zcook_status status = node_key(build, node, &key);
    if (status != ZCOOK_OK)
        return status;
    struct zcook_cooked cooked = {0};
    if (zcook_cache_lookup(build->cache, &key, &cooked)) {
        ++report->skipped;
    } else {
        if (!build->import(build->ctx, node, &key, &cooked))
            return ZCOOK_ERR_COOK;
        ++report->cooked;
        if (zcook_cache_store(build->cache, &key, &cooked) != ZCOOK_OK)
            ++report->uncached;
    }
    node->cooked_hash = cooked.hash;
    node->dirty = false;
    return ZCOOK_OK;
}

enum zcook_status zcook_build_run(const struct zcook_build *build,
                                  struct zcook_report *report)
{
    if (report)
        *report = (struct zcook_report){0};
    if (!report || !build || !build->dag || !build->cache || !build->import)
        return ZCOOK_ERR_ARG;
    struct zcook_plan plan;
    enum zcook_status status = zcook_dag_plan(build->dag, &plan);
    for (uint32_t i = 0; status == ZCOOK_OK && i < plan.count; ++i) {
        uint32_t at = zcook_dag_index(build->dag, plan.id[i]);
        status = cook_node(build, &build->dag->nodes[at], report);
    }
    return status;
}
