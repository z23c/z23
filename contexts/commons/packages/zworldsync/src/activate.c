/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

typedef struct validation_context {
    zworldsync *sync;
    zhotload_validator validator;
    void *caller_context;
} validation_context;

static bool candidate_valid(const zhotload_candidate *candidate, void *opaque)
{
    validation_context *context = opaque;
    zag_asset asset;
    if (candidate->asset_id >= context->sync->target->graph->max_nodes ||
        zag_find_node(context->sync->target->graph,
                      (uint32_t)candidate->asset_id, &asset) != ZAG_OK ||
        candidate->revision_id != asset.version ||
        memcmp(candidate->content_digest, asset.content_hash, ZAG_HASH_LEN))
        return false;
    return !context->validator ||
           context->validator(candidate, context->caller_context);
}

static zworldsync_status recheck_target_cache(zworldsync *sync)
{
    for (size_t i = 0; i < sync->target->chunk_count; ++i) {
        zworldsync_status status = zws_cache_chunk(sync, sync->target, i, true);
        if (status == ZWORLDSYNC_ERR_INCOMPLETE) {
            zws_unmark_received(&sync->swarm, i);
            sync->state = ZWORLDSYNC_STAGING;
        } else if (status != ZWORLDSYNC_OK) {
            return status;
        }
    }
    return sync->state == ZWORLDSYNC_READY ? ZWORLDSYNC_OK
                                          : ZWORLDSYNC_ERR_INCOMPLETE;
}

static zworldsync_status complete_revision(zworldsync *sync)
{
    if (sync->state != ZWORLDSYNC_READY ||
        sync->swarm.received_count != sync->target->chunk_count)
        return ZWORLDSYNC_ERR_INCOMPLETE;
    uint32_t count = 0;
    if (zag_topo_sort(sync->target->graph, sync->work.topo_order,
                      sync->target->asset_count, &count) != ZAG_OK ||
        count != sync->target->asset_count)
        return ZWORLDSYNC_ERR_DEPENDENCY;
    return recheck_target_cache(sync);
}

static zworldsync_status make_candidate(zworldsync *sync, uint32_t id,
                                        zhotload_candidate *candidate)
{
    const zworldsync_asset *range = zws_asset(sync->target, id);
    zag_asset asset;
    if (!range || zag_find_node(sync->target->graph, id, &asset) != ZAG_OK)
        return ZWORLDSYNC_ERR_MANIFEST;
    *candidate = (zhotload_candidate){
        .asset_id = id, .revision_id = asset.version,
        .dependencies = sync->work.dependencies
    };
    memcpy(candidate->content_digest, asset.content_hash, ZAG_HASH_LEN);
    for (size_t i = 0; i < range->chunk_count; ++i) {
        size_t length = sync->target->chunks[range->first_chunk + i].length;
        if (UINT64_MAX - candidate->byte_size < length)
            return ZWORLDSYNC_ERR_OVERFLOW;
        candidate->byte_size += length;
    }
    for (uint32_t arc = sync->target->graph->nodes[id].first_in;
         arc != ZAG_NIL; arc = sync->target->graph->arcs[arc].next_in) {
        uint32_t parent = sync->target->graph->arcs[arc].parent;
        zag_asset dependency;
        if (candidate->dependency_count == sync->work.dependency_capacity ||
            zag_find_node(sync->target->graph, parent, &dependency) != ZAG_OK)
            return ZWORLDSYNC_ERR_DEPENDENCY;
        zhotload_dependency *out =
            &sync->work.dependencies[candidate->dependency_count++];
        *out = (zhotload_dependency){
            .asset_id = parent, .revision_id = dependency.version
        };
        memcpy(out->content_digest, dependency.content_hash, ZAG_HASH_LEN);
    }
    if (!candidate->dependency_count) candidate->dependencies = NULL;
    return ZWORLDSYNC_OK;
}

static zworldsync_status abort_transaction(zworldsync *sync,
                                           zworldsync_status status)
{
    if (sync->hotload->tx_active) zhotload_tx_abort(sync->hotload);
    return status;
}

static zworldsync_status stage_changed(zworldsync *sync)
{
    for (size_t i = 0; i < sync->changed_count; ++i) {
        zhotload_candidate candidate;
        zworldsync_status status = make_candidate(
            sync, sync->work.changed_assets[i], &candidate);
        if (status != ZWORLDSYNC_OK) return status;
        zhotload_status zhl = zhotload_stage(sync->hotload, &candidate);
        if (zhl != ZHOTLOAD_OK) return zws_from_hotload(zhl);
    }
    return ZWORLDSYNC_OK;
}

static zworldsync_status commit_activation(zworldsync *sync, uint64_t frame,
                                            uint64_t fence,
                                            validation_context *context)
{
    zhotload_status zhl = zhotload_tx_begin(sync->hotload);
    if (zhl != ZHOTLOAD_OK) return zws_from_hotload(zhl);
    zworldsync_status status = stage_changed(sync);
    if (status != ZWORLDSYNC_OK) return abort_transaction(sync, status);
    zhl = zhotload_tx_validate(sync->hotload, candidate_valid, context);
    if (zhl != ZHOTLOAD_OK)
        return abort_transaction(sync, zws_from_hotload(zhl));
    status = zws_active_matches(sync);
    if (status != ZWORLDSYNC_OK) return abort_transaction(sync, status);
    zhl = zhotload_tx_commit(sync->hotload, frame, fence);
    if (zhl != ZHOTLOAD_OK)
        return abort_transaction(sync, zws_from_hotload(zhl));
    return ZWORLDSYNC_OK;
}

zworldsync_status zworldsync_activate(zworldsync *sync, uint64_t frame,
                                      uint64_t fence,
                                      zhotload_validator validator,
                                      void *validator_context)
{
    if (!zws_ready(sync)) return ZWORLDSYNC_ERR_ARG;
    zworldsync_status status = complete_revision(sync);
    if (status != ZWORLDSYNC_OK) return status;
    if (sync->hotload->tx_active) return ZWORLDSYNC_ERR_STATE;
    validation_context context = {sync, validator, validator_context};
    status = sync->changed_count
        ? commit_activation(sync, frame, fence, &context)
        : zws_active_matches(sync);
    if (status != ZWORLDSYNC_OK) return status;
    zws_unpin_exclusive(sync, sync->active, sync->target);
    sync->previous = sync->active;
    sync->active = sync->target;
    sync->state = ZWORLDSYNC_ACTIVE;
    return ZWORLDSYNC_OK;
}

static bool fallback_matches(const zhotload *hotload, const zhotload_slot *slot,
                             const zag_asset *asset)
{
    if (slot->generation == UINT32_MAX ||
        slot->previous_revision >= hotload->revision_capacity)
        return false;
    const zhotload_revision *previous = &hotload->revisions[slot->previous_revision];
    return previous->state == ZHOTLOAD_REV_RETIRING &&
           previous->asset_id == asset->asset_id &&
           previous->revision_id == asset->version &&
           !memcmp(previous->content_digest, asset->content_hash, ZAG_HASH_LEN);
}

static zhotload_slot *retained_slot(zworldsync *sync, uint32_t id)
{
    zag_asset asset;
    if (zag_find_node(sync->previous->graph, id, &asset) != ZAG_OK) return NULL;
    for (size_t i = 0; i < sync->hotload->slot_count; ++i) {
        zhotload_slot *slot = &sync->hotload->slots[i];
        if (slot->asset_id == id)
            return fallback_matches(sync->hotload, slot, &asset) ? slot : NULL;
    }
    return NULL;
}

static zworldsync_status rollback_preflight(zworldsync *sync, uint64_t frame,
                                            uint64_t fence, zhotload_slot **slots)
{
    if (sync->state != ZWORLDSYNC_ACTIVE || !sync->previous ||
        sync->hotload->tx_active)
        return ZWORLDSYNC_ERR_STATE;
    zworldsync_status status = zws_active_matches(sync);
    if (status != ZWORLDSYNC_OK) return status;
    if (!sync->changed_count) return ZWORLDSYNC_OK;
    if (sync->changed_count > ZCC_MAX_SLOTS) return ZWORLDSYNC_ERR_CAPACITY;
    if (frame <= sync->hotload->current_frame || fence <= sync->hotload->issued_fence)
        return ZWORLDSYNC_ERR_ACTIVATION;
    for (size_t i = 0; i < sync->changed_count; ++i) {
        slots[i] = retained_slot(sync, sync->work.changed_assets[i]);
        if (!slots[i]) return ZWORLDSYNC_ERR_STATE;
    }
    return zws_revision_cached(sync, sync->previous, false);
}

static void commit_rollback(zhotload *hotload, zhotload_slot **slots,
                            size_t count, uint64_t frame, uint64_t fence)
{
    // Retained revisions already have slots and may have live reader handles.
    // Publish the preflighted slot switches at one externally serialized boundary.
    for (size_t i = 0; i < count; ++i) {
        zhotload_slot *slot = slots[i];
        zhotload_revision *rejected = &hotload->revisions[slot->active_revision];
        zhotload_revision *restored = &hotload->revisions[slot->previous_revision];
        rejected->state = ZHOTLOAD_REV_RETIRING;
        rejected->retired_at_frame = frame;
        rejected->retire_fence = fence;
        restored->state = ZHOTLOAD_REV_ACTIVE;
        restored->retired_at_frame = 0;
        restored->retire_fence = 0;
        slot->active_revision = slot->previous_revision;
        slot->previous_revision = ZHOTLOAD_NONE;
        ++slot->generation;
    }
    hotload->current_frame = frame;
    hotload->issued_fence = fence;
}

zworldsync_status zworldsync_rollback(zworldsync *sync, uint64_t frame,
                                      uint64_t fence)
{
    if (!zws_ready(sync)) return ZWORLDSYNC_ERR_ARG;
    zhotload_slot *slots[ZCC_MAX_SLOTS];
    zworldsync_status status = rollback_preflight(sync, frame, fence, slots);
    if (status != ZWORLDSYNC_OK) return status;
    if (sync->changed_count) {
        for (size_t i = 0; i < sync->previous->chunk_count; ++i)
            zcc_pin(sync->cache, sync->previous->chunk_ids[i], true);
        commit_rollback(sync->hotload, slots, sync->changed_count, frame, fence);
    }
    zws_unpin_exclusive(sync, sync->active, sync->previous);
    sync->active = sync->previous;
    sync->previous = NULL;
    sync->changed_count = 0;
    return ZWORLDSYNC_OK;
}
