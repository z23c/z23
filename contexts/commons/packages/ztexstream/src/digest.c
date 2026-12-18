/* SPDX-License-Identifier: Apache-2.0 */
#include "ztexstream_internal.h"

static uint64_t mix(uint64_t hash, uint64_t value)
{
    return (hash ^ value) * UINT64_C(1099511628211);
}

static uint64_t hash_texture(uint64_t hash, const zts_texture *texture)
{
    hash = mix(hash, texture->texture_id);
    hash = mix(hash, texture->width);
    hash = mix(hash, texture->height);
    hash = mix(hash, texture->mip_count);
    hash = mix(hash, texture->pinned_tail_mips);
    hash = mix(hash, texture->last_used_frame);
    hash = mix(hash, texture->target_mip);
    hash = mix(hash, texture->requested_mip);
    hash = mix(hash, texture->candidate_mip);
    hash = mix(hash, texture->candidate_frames);
    hash = mix(hash, texture->coverage);
    hash = mix(hash, texture->smoothed_coverage);
    hash = mix(hash, texture->visible);
    hash = mix(hash, texture->seen_feedback);
    hash = mix(hash, texture->pending);
    hash = mix(hash, texture->pending_mip);
    return mix(hash, texture->pending_coverage);
}

static uint64_t hash_mips(uint64_t hash, const zts_manager *m, size_t index)
{
    const zts_texture *texture = m->textures + index;
    for (uint32_t i = 0; i < texture->mip_count; ++i) {
        const zts_mip *mip = zts_mip_at_const(m, index, i);
        hash = mix(hash, mip->bytes);
        hash = mix(hash, mip->last_used_frame);
        hash = mix(hash, mip->resident);
        hash = mix(hash, mip->uploading);
        hash = mix(hash, mip->pinned);
    }
    return hash;
}

static uint64_t hash_tickets(uint64_t hash, const zts_manager *m)
{
    for (size_t i = 0; i < m->ticket_count; ++i) {
        size_t slot = m->ticket_head + i;
        if (slot >= m->ticket_capacity) slot -= m->ticket_capacity;
        const zts_ticket *ticket = m->tickets + slot;
        hash = mix(hash, ticket->upload.texture_id);
        hash = mix(hash, ticket->upload.mip);
        hash = mix(hash, ticket->upload.offset);
        hash = mix(hash, ticket->upload.bytes);
        hash = mix(hash, ticket->upload.fence);
        hash = mix(hash, ticket->span);
        hash = mix(hash, ticket->issue_frame);
    }
    return hash;
}

uint64_t ztexstream_digest(const zts_manager *m)
{
    if (!zts_manager_valid(m)) return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = mix(hash, m->config.vram_budget_bytes);
    hash = mix(hash, m->config.staging_ring_bytes);
    hash = mix(hash, m->config.max_upload_bytes_per_frame);
    hash = mix(hash, m->active_vram_bytes);
    hash = mix(hash, m->resident_vram_bytes);
    hash = mix(hash, m->inflight_vram_bytes);
    hash = mix(hash, m->staging_used_bytes);
    hash = mix(hash, m->staging_head_offset);
    hash = mix(hash, m->staging_tail_offset);
    hash = mix(hash, m->frame);
    hash = mix(hash, m->completed_fence);
    hash = mix(hash, m->next_fence);
    hash = mix(hash, m->queued_frame);
    hash = mix(hash, m->texture_count);
    hash = mix(hash, m->mip_count);
    hash = mix(hash, m->ticket_count);
    for (size_t i = 0; i < m->texture_count; ++i) {
        hash = hash_texture(hash, m->textures + i);
        hash = hash_mips(hash, m, i);
    }
    return hash_tickets(hash, m);
}
