/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

zworldsync_status zworldsync_init(zworldsync *sync, struct zcc_cache *cache,
                                  zhotload *hotload,
                                  const zworldsync_workspace *workspace)
{
    if (!sync) return ZWORLDSYNC_ERR_ARG;
    memset(sync, 0, sizeof(*sync));
    if (!cache || !hotload || !workspace) return ZWORLDSYNC_ERR_ARG;
    sync->cache = cache;
    sync->hotload = hotload;
    sync->work = *workspace;
    sync->magic = ZWORLDSYNC_MAGIC;
    sync->state = ZWORLDSYNC_IDLE;
    return ZWORLDSYNC_OK;
}

zworldsync_status zworldsync_schedule(zworldsync *sync,
                                      const zcs_request **requests_out,
                                      size_t *request_count_out)
{
    if (requests_out) *requests_out = NULL;
    if (request_count_out) *request_count_out = 0;
    if (!zws_ready(sync) || !requests_out || !request_count_out)
        return ZWORLDSYNC_ERR_ARG;
    if (sync->state != ZWORLDSYNC_STAGING && sync->state != ZWORLDSYNC_READY)
        return ZWORLDSYNC_ERR_STATE;
    size_t count = 0;
    zcs_status status = zcs_swarm_plan(&sync->swarm, sync->work.requests,
                                       sync->target->chunk_count, &count);
    if (status != ZCS_OK) return zws_from_zcs(status);
    sync->state = sync->swarm.received_count == sync->target->chunk_count
        ? ZWORLDSYNC_READY : ZWORLDSYNC_STAGING;
    *requests_out = sync->work.requests;
    *request_count_out = count;
    return ZWORLDSYNC_OK;
}

static zworldsync_status pin_target_hits(zworldsync *sync)
{
    for (size_t i = 0; i < sync->target->chunk_count; ++i) {
        zworldsync_status status = zws_cache_chunk(sync, sync->target, i, true);
        if (status == ZWORLDSYNC_ERR_INCOMPLETE) continue;
        if (status != ZWORLDSYNC_OK) return status;
        zws_mark_received(&sync->swarm, i);
    }
    return ZWORLDSYNC_OK;
}

static bool revision_has_chunk(const zworldsync_revision *revision, const zcc_id id)
{
    for (size_t i = 0; i < revision->chunk_count; ++i)
        if (!memcmp(revision->chunk_ids[i], id, sizeof(zcc_id))) return true;
    return false;
}

void zws_unpin_exclusive(zworldsync *sync, const zworldsync_revision *from,
                         const zworldsync_revision *keep)
{
    for (size_t i = 0; i < from->chunk_count; ++i)
        if (!keep || !revision_has_chunk(keep, from->chunk_ids[i]))
            zcc_pin(sync->cache, from->chunk_ids[i], false);
}

static void release_session_pins(zworldsync *sync, const zworldsync_revision *keep)
{
    if (sync->state == ZWORLDSYNC_STAGING || sync->state == ZWORLDSYNC_READY)
        zws_unpin_exclusive(sync, sync->target, keep);
    if (sync->state != ZWORLDSYNC_IDLE)
        zws_unpin_exclusive(sync, sync->active, keep);
}

static zworldsync_status pin_active_hits(zworldsync *sync)
{
    for (size_t i = 0; i < sync->active->chunk_count; ++i) {
        zworldsync_status status = zws_cache_chunk(sync, sync->active, i, true);
        if (status != ZWORLDSYNC_OK && status != ZWORLDSYNC_ERR_INCOMPLETE)
            return status;
    }
    return ZWORLDSYNC_OK;
}

static zworldsync_status start_swarm(zworldsync *sync,
                                     const zcs_peer *peers, size_t peer_count)
{
    zcs_status zcs = zcs_swarm_init(&sync->swarm, sync->target->chunks,
                                    sync->target->chunk_count, peers, peer_count);
    if (zcs != ZCS_OK) return zws_from_zcs(zcs);
    zworldsync_status status = pin_active_hits(sync);
    if (status != ZWORLDSYNC_OK) return status;
    status = pin_target_hits(sync);
    if (status != ZWORLDSYNC_OK) return status;
    struct zcc_plan cache_plan;
    enum zcc_status zcc = zcc_plan_prefetch(
        sync->cache, sync->target->chunk_ids, sync->target->chunk_count,
        sync->work.missing_ids, sync->target->chunk_count, &cache_plan);
    if (zcc != ZCC_OK) return zws_from_zcc(zcc);
    sync->plan.cached_chunks = cache_plan.hits;
    sync->plan.missing_chunks = cache_plan.missing;
    return ZWORLDSYNC_OK;
}

static zworldsync_status prepare_sync(zworldsync *sync, const zcs_peer *peers,
                                      size_t peer_count, zworldsync_plan *plan_out)
{
    zworldsync_status status = start_swarm(sync, peers, peer_count);
    if (status == ZWORLDSYNC_OK) {
        sync->plan.changed_assets = sync->changed_count;
        sync->state = ZWORLDSYNC_STAGING;
        const zcs_request *requests = NULL;
        status = zworldsync_schedule(sync, &requests, &sync->plan.request_count);
    }
    if (status != ZWORLDSYNC_OK) {
        zws_unpin_exclusive(sync, sync->target, sync->active);
        zws_unpin_exclusive(sync, sync->active, NULL);
        sync->state = ZWORLDSYNC_IDLE;
        return status;
    }
    *plan_out = sync->plan;
    return ZWORLDSYNC_OK;
}

zworldsync_status zworldsync_begin(zworldsync *sync,
                                   const zworldsync_revision *active,
                                   const zworldsync_revision *target,
                                   const zcs_peer *peers, size_t peer_count,
                                   zworldsync_plan *plan_out)
{
    if (plan_out) *plan_out = (zworldsync_plan){0};
    if (!zws_ready(sync) || !active || !target || !peers || !plan_out)
        return ZWORLDSYNC_ERR_ARG;
    if (sync->hotload->tx_active) return ZWORLDSYNC_ERR_STATE;
    zworldsync_status status = zws_revision_valid(sync, active);
    if (status == ZWORLDSYNC_OK) status = zws_revision_valid(sync, target);
    if (status == ZWORLDSYNC_OK) status = zws_collect_changed(sync, active, target);
    release_session_pins(sync, status == ZWORLDSYNC_OK ? active : NULL);
    sync->active = active;
    sync->target = target;
    sync->previous = NULL;
    sync->plan = (zworldsync_plan){0};
    sync->fetched_chunks = 0;
    sync->rejected_chunks = 0;
    sync->state = ZWORLDSYNC_IDLE;
    if (status != ZWORLDSYNC_OK) return status;
    return prepare_sync(sync, peers, peer_count, plan_out);
}

static uint64_t fold_bytes(uint64_t hash, const uint8_t *bytes, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t fold_u64(uint64_t hash, uint64_t value)
{
    uint8_t encoded[8];
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        encoded[i] = (uint8_t)value;
        value >>= 8;
    }
    return fold_bytes(hash, encoded, sizeof(encoded));
}

uint64_t zworldsync_digest(const zworldsync *sync)
{
    if (!zws_ready(sync)) return 0;
    uint64_t hash = fold_u64(UINT64_C(14695981039346656037), sync->state);
    hash = fold_u64(hash, sync->active ? sync->active->revision_id : 0);
    hash = fold_u64(hash, sync->target ? sync->target->revision_id : 0);
    hash = fold_u64(hash, sync->plan.cached_chunks);
    hash = fold_u64(hash, sync->plan.missing_chunks);
    hash = fold_u64(hash, sync->plan.changed_assets);
    hash = fold_u64(hash, sync->fetched_chunks);
    hash = fold_u64(hash, sync->rejected_chunks);
    hash = fold_u64(hash, sync->swarm.received_count);
    hash = fold_u64(hash, zhotload_table_digest(sync->hotload));
    for (size_t i = 0; i < sync->swarm.peer_count; ++i)
        hash = fold_u64(hash, sync->swarm.peers[i].banned);
    if (sync->target) {
        for (size_t i = 0; i < sync->target->chunk_count; ++i) {
            hash = fold_u64(hash, zcs_swarm_received(&sync->swarm, i));
            hash = fold_bytes(hash, sync->target->chunk_ids[i], sizeof(zcc_id));
        }
    }
    return hash;
}

const char *zworldsync_status_name(zworldsync_status status)
{
    static const char *const names[] = {
        "ok", "invalid argument", "invalid state", "capacity exhausted",
        "numeric overflow", "invalid manifest", "Merkle root mismatch",
        "cache conflict", "chunk digest mismatch", "chunk unavailable",
        "revision incomplete", "dependency incomplete", "validation failed",
        "activation failed"
    };
    if ((unsigned)status >= sizeof(names) / sizeof(names[0])) return "unknown";
    return names[status];
}
