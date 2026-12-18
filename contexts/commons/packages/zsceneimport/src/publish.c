/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

#include <string.h>

static bool accept_candidate(const zhotload_candidate *candidate, void *context)
{
    (void)candidate;
    (void)context;
    return true;
}

static bool changed_content(const zsi_pipeline *p, uint32_t id)
{
    const struct zsi_node *node = &p->nodes[id];
    const struct zcook_cooked *artifact = &p->work[id].cooked;
    return !node->built || artifact->disk_bytes != node->cooked.disk_bytes ||
        memcmp(artifact->hash.b, node->cooked.hash.b, ZCOOK_HASH_BYTES) != 0;
}

static bool changed_binding(const zsi_pipeline *p, uint32_t id,
                             const bool staged[ZSI_MAX_NODES])
{
    if (p->nodes[id].runtime_edges_changed) return true;
    for (uint32_t arc = p->graph_nodes[id].first_in; arc != ZAG_NIL;
         arc = p->arcs[arc].next_in)
        if (staged[p->arcs[arc].parent]) return true;
    return false;
}

static zhotload_status stage_product(zsi_pipeline *p, uint32_t id, uint64_t fence,
                                     const bool staged[ZSI_MAX_NODES])
{
    zhotload_dependency deps[ZSI_MAX_NODES];
    uint32_t count = 0;
    for (uint32_t arc = p->graph_nodes[id].first_in; arc != ZAG_NIL;
         arc = p->arcs[arc].next_in) {
        uint32_t parent = p->arcs[arc].parent;
        if (p->nodes[parent].tier != ZSI_DEP_RUNTIME) continue;
        uint64_t revision = fence;
        if (!staged[parent]) {
            zhotload_view view;
            zhotload_status status = zhotload_lookup(p->live, parent, &view);
            if (status != ZHOTLOAD_OK) return status;
            revision = view.revision_id;
        }
        deps[count] = (zhotload_dependency){.asset_id = parent, .revision_id = revision};
        memcpy(deps[count].content_digest, p->work[parent].cooked.hash.b, ZHOTLOAD_DIGEST_BYTES);
        ++count;
    }
    zhotload_candidate candidate = {
        .asset_id = id, .revision_id = fence, .dependencies = deps,
        .byte_size = p->work[id].cooked.disk_bytes, .dependency_count = count
    };
    memcpy(candidate.content_digest, p->work[id].cooked.hash.b, ZHOTLOAD_DIGEST_BYTES);
    return zhotload_stage(p->live, &candidate);
}

zsi_status zsi_publish(zsi_pipeline *p, uint64_t frame, uint64_t fence)
{
    bool staged[ZSI_MAX_NODES] = {0};
    uint32_t count = 0;
    /* The dirty order includes every dependent, even after a cook is pruned. */
    for (uint32_t i = 0; i < p->order_count; ++i) {
        uint32_t id = p->order[i];
        staged[id] = changed_content(p, id) || changed_binding(p, id, staged);
        count += staged[id];
    }
    if (!count) return ZSI_OK;
    if (zhotload_tx_begin(p->live) != ZHOTLOAD_OK) return ZSI_ERR_PUBLISH;
    zhotload_status status = ZHOTLOAD_OK;
    for (uint32_t i = 0; i < p->order_count && status == ZHOTLOAD_OK; ++i) {
        uint32_t id = p->order[i];
        if (staged[id]) status = stage_product(p, id, fence, staged);
    }
    zhotload_validator validator = p->validator ? p->validator : accept_candidate;
    if (status == ZHOTLOAD_OK)
        status = zhotload_tx_validate(p->live, validator, p->context);
    if (status == ZHOTLOAD_OK)
        status = zhotload_tx_commit(p->live, frame, fence);
    if (status != ZHOTLOAD_OK) {
        (void)zhotload_tx_abort(p->live);
        return ZSI_ERR_PUBLISH;
    }
    return ZSI_OK;
}
