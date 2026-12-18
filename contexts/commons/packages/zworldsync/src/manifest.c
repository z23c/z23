/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

bool zws_ready(const zworldsync *sync)
{
    return sync && sync->magic == ZWORLDSYNC_MAGIC && sync->cache &&
           sync->hotload;
}

const zworldsync_asset *zws_asset(const zworldsync_revision *revision,
                                  uint32_t asset_id)
{
    for (size_t i = 0; i < revision->asset_count; ++i)
        if (revision->assets[i].asset_id == asset_id)
            return &revision->assets[i];
    return NULL;
}

static zworldsync_status workspace_ready(const zworldsync *sync,
                                         const zworldsync_revision *revision)
{
    const zworldsync_workspace *w = &sync->work;
    size_t assets = revision->asset_count;
    size_t chunks = revision->chunk_count;
    if (!w->requests || !w->missing_ids || !w->merkle_work || !w->topo_order ||
        !w->changed_assets || (revision->graph->arc_count && !w->dependencies))
        return ZWORLDSYNC_ERR_ARG;
    if (w->request_capacity < chunks || w->missing_capacity < chunks ||
        w->merkle_capacity < chunks || w->topo_capacity < assets ||
        w->changed_capacity < assets ||
        w->dependency_capacity < revision->graph->arc_count)
        return ZWORLDSYNC_ERR_CAPACITY;
    return ZWORLDSYNC_OK;
}

static bool asset_hash_matches(const zworldsync_revision *revision,
                               const zworldsync_asset *range)
{
    zag_asset asset;
    uint8_t digest[ZAG_HASH_LEN];
    return zag_find_node(revision->graph, range->asset_id, &asset) == ZAG_OK &&
           zag_sha3_256(revision->chunk_ids + range->first_chunk,
                       range->chunk_count * sizeof(zcc_id), digest) == ZAG_OK &&
           !memcmp(digest, asset.content_hash, sizeof(digest));
}

static zworldsync_status chunk_table_valid(zworldsync *sync,
                                           const zworldsync_revision *revision)
{
    size_t covered = 0;
    memset(sync->work.merkle_work, 0,
           revision->chunk_count * sizeof(*sync->work.merkle_work));
    for (size_t i = 0; i < revision->graph->node_count; ++i) {
        uint32_t id = sync->work.topo_order[i];
        const zworldsync_asset *asset = zws_asset(revision, id);
        if (!asset || !asset->chunk_count ||
            asset->first_chunk > revision->chunk_count ||
            asset->chunk_count > revision->chunk_count - asset->first_chunk ||
            !asset_hash_matches(revision, asset))
            return ZWORLDSYNC_ERR_MANIFEST;
        covered += asset->chunk_count;
        for (size_t j = 0; j < asset->chunk_count; ++j) {
            size_t at = asset->first_chunk + j;
            if (sync->work.merkle_work[at]) return ZWORLDSYNC_ERR_MANIFEST;
            sync->work.merkle_work[at] = 1;
        }
    }
    return covered == revision->chunk_count ? ZWORLDSYNC_OK
                                            : ZWORLDSYNC_ERR_MANIFEST;
}

static bool chunk_ids_valid(const zworldsync_revision *revision)
{
    for (size_t i = 0; i < revision->chunk_count; ++i) {
        if (!revision->chunks[i].length) return false;
        for (size_t j = i + 1; j < revision->chunk_count; ++j)
            if (!memcmp(revision->chunk_ids[i], revision->chunk_ids[j],
                        sizeof(zcc_id)))
                return false;
    }
    return true;
}

static zworldsync_status revision_shape(const zworldsync_revision *revision)
{
    if (!revision || !revision->graph || !revision->assets ||
        !revision->chunks || !revision->chunk_ids)
        return ZWORLDSYNC_ERR_ARG;
    if (!revision->revision_id || !revision->asset_count ||
        !revision->chunk_count || revision->chunk_count > ZCS_MAX_CHUNKS ||
        revision->asset_count != revision->graph->node_count)
        return ZWORLDSYNC_ERR_MANIFEST;
    return ZWORLDSYNC_OK;
}

static void encode_u64(uint8_t out[8], uint64_t value)
{
    for (size_t i = 0; i < 8; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static void chunk_root(const zworldsync_revision *revision, size_t first,
                       size_t count, uint8_t out[ZAG_HASH_LEN])
{
    if (count == 1) {
        const zcs_chunk *chunk = &revision->chunks[first];
        uint8_t leaf[1 + 24 + ZAG_HASH_LEN] = {0};
        encode_u64(leaf + 1, chunk->offset);
        encode_u64(leaf + 9, chunk->length);
        encode_u64(leaf + 17, chunk->digest);
        memcpy(leaf + 25, revision->chunk_ids[first], ZAG_HASH_LEN);
        zag_sha3_256(leaf, sizeof(leaf), out);
        return;
    }
    uint8_t branch[1 + 2 * ZAG_HASH_LEN] = {1};
    size_t left = count / 2;
    chunk_root(revision, first, left, branch + 1);
    chunk_root(revision, first + left, count - left, branch + 1 + ZAG_HASH_LEN);
    zag_sha3_256(branch, sizeof(branch), out);
}

zworldsync_status zworldsync_revision_root(const zworldsync_revision *revision,
                                           uint8_t out[ZAG_HASH_LEN])
{
    if (!out) return ZWORLDSYNC_ERR_ARG;
    zworldsync_status status = revision_shape(revision);
    if (status != ZWORLDSYNC_OK) return status;
    // The canonical graph digest binds asset content hashes and dependencies.
    uint8_t header[1 + 24 + 2 * ZAG_HASH_LEN] = {2};
    encode_u64(header + 1, revision->revision_id);
    encode_u64(header + 9, revision->asset_count);
    encode_u64(header + 17, revision->chunk_count);
    if (zag_digest(revision->graph, header + 25) != ZAG_OK)
        return ZWORLDSYNC_ERR_MANIFEST;
    chunk_root(revision, 0, revision->chunk_count, header + 25 + ZAG_HASH_LEN);
    uint8_t range_record[1 + ZAG_HASH_LEN + 24] = {3};
    zag_sha3_256(header, sizeof(header), range_record + 1);
    for (size_t i = 0; i < revision->asset_count; ++i) {
        const zworldsync_asset *range = &revision->assets[i];
        encode_u64(range_record + 1 + ZAG_HASH_LEN, range->asset_id);
        encode_u64(range_record + 9 + ZAG_HASH_LEN, range->first_chunk);
        encode_u64(range_record + 17 + ZAG_HASH_LEN, range->chunk_count);
        zag_sha3_256(range_record, sizeof(range_record), range_record + 1);
    }
    memcpy(out, range_record + 1, ZAG_HASH_LEN);
    return ZWORLDSYNC_OK;
}

zworldsync_status zws_revision_valid(zworldsync *sync,
                                     const zworldsync_revision *revision)
{
    zworldsync_status status = revision_shape(revision);
    if (status != ZWORLDSYNC_OK) return status;
    status = workspace_ready(sync, revision);
    if (status != ZWORLDSYNC_OK) return status;
    uint32_t count = 0;
    if (zag_topo_sort(revision->graph, sync->work.topo_order,
                      revision->asset_count, &count) != ZAG_OK ||
        count != revision->asset_count)
        return ZWORLDSYNC_ERR_DEPENDENCY;
    if (!chunk_ids_valid(revision)) return ZWORLDSYNC_ERR_MANIFEST;
    status = chunk_table_valid(sync, revision);
    if (status != ZWORLDSYNC_OK) return status;
    uint8_t root[ZAG_HASH_LEN];
    status = zworldsync_revision_root(revision, root);
    if (status != ZWORLDSYNC_OK) return status;
    return memcmp(root, revision->merkle_root, sizeof(root))
        ? ZWORLDSYNC_ERR_ROOT : ZWORLDSYNC_OK;
}

static enum zcc_status evict_corrupt(struct zcc_cache *cache, const zcc_id id)
{
    uint64_t restore = 0;
    // Temporarily exclude every other LRU candidate from eviction.
    for (size_t i = 0; i < cache->count; ++i) {
        const struct zcc_slot *slot = &cache->slots[i];
        if (slot->byte_len && !slot->pinned &&
            memcmp(slot->chunk_id, id, sizeof(zcc_id))) {
            zcc_pin(cache, slot->chunk_id, true);
            restore |= UINT64_C(1) << i;
        }
    }
    zcc_pin(cache, id, false);
    enum zcc_status status = zcc_evict_one(cache);
    for (size_t i = 0; i < cache->count; ++i)
        if (restore & (UINT64_C(1) << i))
            zcc_pin(cache, cache->slots[i].chunk_id, false);
    return status;
}

zworldsync_status zws_cache_chunk(zworldsync *sync,
                                  const zworldsync_revision *revision,
                                  size_t chunk_index, bool pin)
{
    const uint8_t *data = NULL;
    size_t length = 0;
    enum zcc_status status = zcc_get(sync->cache,
                                     revision->chunk_ids[chunk_index],
                                     &data, &length);
    if (status == ZCC_ERR_MISS) return ZWORLDSYNC_ERR_INCOMPLETE;
    if (status != ZCC_OK) return zws_from_zcc(status);
    uint8_t digest[ZAG_HASH_LEN];
    if (length > sync->cache->stride ||
        zag_sha3_256(data, length, digest) != ZAG_OK ||
        memcmp(digest, revision->chunk_ids[chunk_index], sizeof(digest))) {
        if (!pin) return ZWORLDSYNC_ERR_INCOMPLETE;
        status = evict_corrupt(sync->cache, revision->chunk_ids[chunk_index]);
        return status == ZCC_OK ? ZWORLDSYNC_ERR_INCOMPLETE
                                : zws_from_zcc(status);
    }
    if (length != revision->chunks[chunk_index].length ||
        zcs_fnv1a64(data, length) != revision->chunks[chunk_index].digest)
        return ZWORLDSYNC_ERR_MANIFEST;
    if (pin && zcc_pin(sync->cache, revision->chunk_ids[chunk_index], true) !=
                   ZCC_OK)
        return ZWORLDSYNC_ERR_CACHE;
    return ZWORLDSYNC_OK;
}

zworldsync_status zws_revision_cached(zworldsync *sync,
                                      const zworldsync_revision *revision,
                                      bool pin)
{
    for (size_t i = 0; i < revision->chunk_count; ++i) {
        zworldsync_status status = zws_cache_chunk(sync, revision, i, pin);
        if (status != ZWORLDSYNC_OK) return status;
    }
    return ZWORLDSYNC_OK;
}

static bool same_asset(const zag_asset *a, const zag_asset *b)
{
    return a->asset_id == b->asset_id && a->version == b->version &&
           a->kind == b->kind &&
           !memcmp(a->content_hash, b->content_hash, ZAG_HASH_LEN);
}

static bool same_parents(const zag_dag *a, const zag_dag *b, uint32_t id)
{
    if (a->nodes[id].in_degree != b->nodes[id].in_degree) return false;
    uint32_t ai = a->nodes[id].first_in, bi = b->nodes[id].first_in;
    // Incoming arcs are sorted by parent ID.
    for (; ai != ZAG_NIL; ai = a->arcs[ai].next_in, bi = b->arcs[bi].next_in) {
        uint32_t parent = a->arcs[ai].parent;
        if (parent != b->arcs[bi].parent ||
            memcmp(a->nodes[parent].asset.content_hash,
                   b->nodes[parent].asset.content_hash, ZAG_HASH_LEN))
            return false;
    }
    return true;
}

static bool same_chunks(const zworldsync_revision *active,
                        const zworldsync_revision *target,
                        const zworldsync_asset *a,
                        const zworldsync_asset *b)
{
    if (a->chunk_count != b->chunk_count) return false;
    for (size_t i = 0; i < a->chunk_count; ++i) {
        size_t ai = a->first_chunk + i;
        size_t bi = b->first_chunk + i;
        if (active->chunks[ai].length != target->chunks[bi].length ||
            memcmp(active->chunk_ids[ai], target->chunk_ids[bi], sizeof(zcc_id)))
            return false;
    }
    return true;
}

static zworldsync_status active_matches(const zworldsync *sync,
                                        const zag_asset *asset)
{
    zhotload_view view;
    zhotload_status status = zhotload_lookup(sync->hotload, asset->asset_id,
                                             &view);
    if (status != ZHOTLOAD_OK) return zws_from_hotload(status);
    if (view.revision_id != asset->version ||
        memcmp(view.content_digest, asset->content_hash, ZAG_HASH_LEN))
        return ZWORLDSYNC_ERR_STATE;
    return ZWORLDSYNC_OK;
}

zworldsync_status zws_active_matches(const zworldsync *sync)
{
    for (size_t i = 0; i < sync->active->asset_count; ++i) {
        zag_asset asset;
        uint32_t id = sync->active->assets[i].asset_id;
        if (zag_find_node(sync->active->graph, id, &asset) != ZAG_OK)
            return ZWORLDSYNC_ERR_MANIFEST;
        zworldsync_status status = active_matches(sync, &asset);
        if (status != ZWORLDSYNC_OK) return status;
    }
    return ZWORLDSYNC_OK;
}

zworldsync_status zws_collect_changed(zworldsync *sync,
                                     const zworldsync_revision *active,
                                     const zworldsync_revision *target)
{
    sync->changed_count = 0;
    if (active->asset_count != target->asset_count) return ZWORLDSYNC_ERR_MANIFEST;
    for (size_t i = 0; i < target->asset_count; ++i) {
        uint32_t id = sync->work.topo_order[i];
        zag_asset old_asset, new_asset;
        if (zag_find_node(active->graph, id, &old_asset) != ZAG_OK ||
            zag_find_node(target->graph, id, &new_asset) != ZAG_OK)
            return ZWORLDSYNC_ERR_MANIFEST;
        zworldsync_status status = active_matches(sync, &old_asset);
        if (status != ZWORLDSYNC_OK) return status;
        const zworldsync_asset *a = zws_asset(active, id);
        const zworldsync_asset *b = zws_asset(target, id);
        if (!a || !b) return ZWORLDSYNC_ERR_MANIFEST;
        if (!same_asset(&old_asset, &new_asset)) {
            if (sync->changed_count == ZCC_MAX_SLOTS) return ZWORLDSYNC_ERR_CAPACITY;
            sync->work.changed_assets[sync->changed_count++] = id;
        } else if (!same_parents(active->graph, target->graph, id)) {
            return ZWORLDSYNC_ERR_DEPENDENCY;
        } else if (!same_chunks(active, target, a, b)) {
            return ZWORLDSYNC_ERR_MANIFEST;
        }
    }
    return ZWORLDSYNC_OK;
}

zworldsync_status zws_from_zcs(zcs_status status)
{
    switch (status) {
    case ZCS_OK: return ZWORLDSYNC_OK;
    case ZCS_ERR_ARG: return ZWORLDSYNC_ERR_ARG;
    case ZCS_ERR_BOUND:
    case ZCS_ERR_SPACE: return ZWORLDSYNC_ERR_CAPACITY;
    case ZCS_ERR_UNAVAILABLE: return ZWORLDSYNC_ERR_UNAVAILABLE;
    case ZCS_ERR_DIGEST: return ZWORLDSYNC_ERR_DIGEST;
    case ZCS_ERR_MISSING_DEP:
    case ZCS_ERR_CYCLE:
    case ZCS_ERR_DUPLICATE: return ZWORLDSYNC_ERR_DEPENDENCY;
    default: return ZWORLDSYNC_ERR_STATE;
    }
}

zworldsync_status zws_from_zcc(enum zcc_status status)
{
    switch (status) {
    case ZCC_OK: return ZWORLDSYNC_OK;
    case ZCC_ERR_INVALID: return ZWORLDSYNC_ERR_ARG;
    case ZCC_ERR_MISS: return ZWORLDSYNC_ERR_INCOMPLETE;
    case ZCC_ERR_OVERSIZE:
    case ZCC_ERR_ALL_PINNED:
    case ZCC_ERR_CAPACITY: return ZWORLDSYNC_ERR_CAPACITY;
    default: return ZWORLDSYNC_ERR_CACHE;
    }
}

zworldsync_status zws_from_hotload(zhotload_status status)
{
    switch (status) {
    case ZHOTLOAD_OK: return ZWORLDSYNC_OK;
    case ZHOTLOAD_ERR_NULL: return ZWORLDSYNC_ERR_ARG;
    case ZHOTLOAD_ERR_CAPACITY: return ZWORLDSYNC_ERR_CAPACITY;
    case ZHOTLOAD_ERR_OVERFLOW: return ZWORLDSYNC_ERR_OVERFLOW;
    case ZHOTLOAD_ERR_DEPENDENCY: return ZWORLDSYNC_ERR_DEPENDENCY;
    case ZHOTLOAD_ERR_VALIDATION: return ZWORLDSYNC_ERR_VALIDATION;
    default: return ZWORLDSYNC_ERR_ACTIVATION;
    }
}

void zws_mark_received(zcs_swarm *swarm, size_t chunk_index)
{
    swarm->received[chunk_index / 64] |= UINT64_C(1) << (chunk_index % 64);
    ++swarm->received_count;
}

void zws_unmark_received(zcs_swarm *swarm, size_t chunk_index)
{
    swarm->received[chunk_index / 64] &= ~(UINT64_C(1) << (chunk_index % 64));
    --swarm->received_count;
}
