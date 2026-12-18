/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Primary unit of the package: the canonical state digest. Records are
 * visited in a logical order (node id,
 * cache recency, request id), never in storage order, and padding is never
 * read.
 */
#include "zcook_internal.h"

static void add_dag(struct zcook_sha3 *s, const struct zcook_dag *dag)
{
    zcook_sha3_u32(s, dag ? dag->node_count : 0);
    for (uint32_t i = 0; dag && i < dag->node_count; ++i) {
        const struct zcook_node *n = &dag->nodes[i];
        zcook_sha3_u32(s, n->id);
        zcook_sha3_u32(s, n->kind);
        zcook_sha3_update(s, n->source_hash.b, ZCOOK_HASH_BYTES);
        zcook_sha3_update(s, n->cooked_hash.b, ZCOOK_HASH_BYTES);
        zcook_sha3_u32(s, n->dirty);
        zcook_sha3_u32(s, n->dep_count);
        for (uint32_t j = 0; j < n->dep_count; ++j)
            zcook_sha3_u32(s, dag->edges[n->first_dep + j]);
    }
}

/* Stamps are unique and non-zero, so this walks oldest to newest. */
static const struct zcook_cache_entry *next_used(const struct zcook_cache *cache,
                                                 uint64_t after)
{
    const struct zcook_cache_entry *next = nullptr;
    for (uint32_t i = 0; i < cache->count; ++i) {
        const struct zcook_cache_entry *e = &cache->entries[i];
        if (e->stamp > after && (!next || e->stamp < next->stamp))
            next = e;
    }
    return next;
}

static void add_cache(struct zcook_sha3 *s, const struct zcook_cache *cache)
{
    zcook_sha3_u32(s, cache ? cache->count : 0);
    uint64_t after = 0;
    for (uint32_t i = 0; cache && i < cache->count; ++i) {
        const struct zcook_cache_entry *e = next_used(cache, after);
        after = e->stamp;
        zcook_sha3_update(s, e->key.b, ZCOOK_HASH_BYTES);
        zcook_sha3_update(s, e->cooked.hash.b, ZCOOK_HASH_BYTES);
        zcook_sha3_u64(s, e->cooked.vram_bytes);
        zcook_sha3_u64(s, e->cooked.disk_bytes);
    }
}

static const struct zcook_request *next_request(const struct zcook_stream *stream,
                                                uint32_t after)
{
    const struct zcook_request *next = nullptr;
    for (uint32_t i = 0; i < stream->count; ++i) {
        const struct zcook_request *r = &stream->requests[i];
        if (r->asset_id > after && (!next || r->asset_id < next->asset_id))
            next = r;
    }
    return next;
}

static void add_stream(struct zcook_sha3 *s, const struct zcook_stream *stream)
{
    zcook_sha3_u32(s, stream ? stream->count : 0);
    uint32_t after = 0;
    for (uint32_t i = 0; stream && i < stream->count; ++i) {
        const struct zcook_request *r = next_request(stream, after);
        after = r->asset_id;
        zcook_sha3_u32(s, r->asset_id);
        zcook_sha3_u32(s, r->tier);
        zcook_sha3_u32(s, (uint32_t)r->pos.x);
        zcook_sha3_u32(s, (uint32_t)r->pos.y);
        zcook_sha3_u32(s, (uint32_t)r->pos.z);
        zcook_sha3_u64(s, r->total_bytes);
        zcook_sha3_u64(s, r->sent_bytes);
    }
}

enum zcook_status zcook_digest(const struct zcook_dag *dag, const struct zcook_cache *cache,
                               const struct zcook_stream *stream, struct zcook_hash *out)
{
    static const char domain[] = "zcook.state.v1";
    if (!out)
        return ZCOOK_ERR_ARG;
    struct zcook_sha3 s;
    zcook_sha3_init(&s);
    zcook_sha3_update(&s, domain, sizeof domain);
    add_dag(&s, dag);
    add_cache(&s, cache);
    add_stream(&s, stream);
    zcook_sha3_final(&s, out);
    return ZCOOK_OK;
}
