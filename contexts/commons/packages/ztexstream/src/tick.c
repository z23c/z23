/* SPDX-License-Identifier: Apache-2.0 */
#include "ztexstream_internal.h"
#include <string.h>

typedef struct {
    size_t texture, mip;
} zts_candidate;

static void reclaim_one(zts_manager *m)
{
    zts_ticket ticket = m->tickets[m->ticket_head];
    size_t index = zts_texture_index(m, ticket.upload.texture_id);
    zts_mip *mip = zts_mip_at(m, index, ticket.upload.mip);
    mip->uploading = false;
    mip->resident = true;
    m->resident_vram_bytes += ticket.upload.bytes;
    m->inflight_vram_bytes -= ticket.upload.bytes;
    m->staging_used_bytes -= ticket.span;
    uint64_t to_end = m->config.staging_ring_bytes - m->staging_head_offset;
    m->staging_head_offset = ticket.span >= to_end
        ? ticket.span - to_end : m->staging_head_offset + ticket.span;
    memset(m->tickets + m->ticket_head, 0, sizeof *m->tickets);
    m->ticket_head = m->ticket_head + 1 == m->ticket_capacity ? 0 : m->ticket_head + 1;
    --m->ticket_count;
}

static void reclaim_completed(zts_manager *m, uint64_t fence)
{
    while (m->ticket_count &&
           m->tickets[m->ticket_head].upload.fence <= fence) reclaim_one(m);
    if (!m->ticket_count) {
        m->ticket_head = 0;
        m->staging_head_offset = 0;
        m->staging_tail_offset = 0;
    }
}

static bool needed_mip(const zts_manager *m, size_t index, size_t *result)
{
    const zts_texture *texture = m->textures + index;
    if (!texture->visible || !texture->smoothed_coverage) return false;
    for (uint32_t i = 0; i < texture->mip_count; ++i)
        if (zts_mip_at_const(m, index, i)->uploading) return false;
    uint32_t start = texture->mip_count - texture->pinned_tail_mips;
    bool found = false;
    for (uint32_t i = start; i > texture->target_mip;) {
        --i;
        const zts_mip *mip = zts_mip_at_const(m, index, i);
        if (!mip->resident && !found) {
            *result = i;
            found = true;
        }
    }
    return found;
}

static bool candidate_before(const zts_manager *m, zts_candidate a, zts_candidate b)
{
    const zts_texture *ta = m->textures + a.texture;
    const zts_texture *tb = m->textures + b.texture;
    if (ta->smoothed_coverage != tb->smoothed_coverage)
        return ta->smoothed_coverage > tb->smoothed_coverage;
    if (ta->last_used_frame != tb->last_used_frame)
        return ta->last_used_frame > tb->last_used_frame;
    return ta->texture_id < tb->texture_id;
}

static bool select_candidate(const zts_manager *m, zts_candidate after,
                             zts_candidate *best)
{
    bool found = false;
    for (size_t i = 0; i < m->texture_count; ++i) {
        zts_candidate candidate = {.texture = i};
        if (after.texture != m->texture_count && !candidate_before(m, after, candidate))
            continue;
        if (!needed_mip(m, i, &candidate.mip)) continue;
        if (!found || candidate_before(m, candidate, *best)) {
            *best = candidate;
            found = true;
        }
    }
    return found;
}

static bool protected_mip(const zts_texture *texture, size_t mip)
{
    return texture->visible && mip >= texture->target_mip;
}

static bool victim_before(const zts_manager *m, zts_candidate a, zts_candidate b)
{
    const zts_texture *ta = m->textures + a.texture;
    const zts_texture *tb = m->textures + b.texture;
    uint32_t pa = ta->visible ? ta->smoothed_coverage : 0;
    uint32_t pb = tb->visible ? tb->smoothed_coverage : 0;
    const zts_mip *ma = zts_mip_at_const(m, a.texture, (uint32_t)a.mip);
    const zts_mip *mb = zts_mip_at_const(m, b.texture, (uint32_t)b.mip);
    if (pa != pb) return pa < pb;
    if (ma->last_used_frame != mb->last_used_frame)
        return ma->last_used_frame < mb->last_used_frame;
    if (a.mip != b.mip) return a.mip < b.mip;
    return ta->texture_id < tb->texture_id;
}

static uint64_t select_victim(const zts_manager *m, zts_candidate *best)
{
    uint64_t evictable = 0;
    for (size_t i = 0; i < m->texture_count; ++i) {
        for (size_t j = 0; j < m->textures[i].mip_count; ++j) {
            const zts_mip *mip = zts_mip_at_const(m, i, (uint32_t)j);
            if (!mip->resident || mip->pinned || mip->uploading ||
                protected_mip(m->textures + i, j)) continue;
            zts_candidate candidate = {i, j};
            if (!evictable || victim_before(m, candidate, *best))
                *best = candidate;
            evictable += mip->bytes;
        }
    }
    return evictable;
}

static bool evict_for(zts_manager *m, uint64_t incoming)
{
    uint64_t available = m->config.vram_budget_bytes - m->active_vram_bytes;
    while (incoming > available) {
        zts_candidate victim = {0};
        if (select_victim(m, &victim) < incoming - available) return false;
        zts_mip *mip = zts_mip_at(m, victim.texture, (uint32_t)victim.mip);
        available += mip->bytes;
        m->active_vram_bytes -= mip->bytes;
        m->resident_vram_bytes -= mip->bytes;
        mip->resident = false;
    }
    return true;
}

static bool ring_measure(const zts_manager *m, uint64_t bytes,
                         uint64_t *offset, uint64_t *span)
{
    if (m->ticket_count == m->ticket_capacity ||
        bytes > m->config.staging_ring_bytes - m->staging_used_bytes) return false;
    uint64_t free = m->config.staging_ring_bytes - m->staging_used_bytes;
    uint64_t tail = m->staging_tail_offset;
    if (bytes <= m->config.staging_ring_bytes - tail) {
        *offset = tail;
        *span = bytes;
        return true;
    }
    uint64_t wrap = m->config.staging_ring_bytes - tail;
    if (wrap > free || bytes > free - wrap) return false;
    *offset = 0;
    *span = wrap + bytes;
    return true;
}

static size_t ticket_tail(const zts_manager *m)
{
    size_t to_end = m->ticket_capacity - m->ticket_head;
    return m->ticket_count >= to_end ? m->ticket_count - to_end
                                     : m->ticket_head + m->ticket_count;
}

static void commit_ticket(zts_manager *m, zts_candidate candidate,
                          uint64_t offset, uint64_t span, uint64_t frame)
{
    size_t texture = candidate.texture;
    zts_mip *mip = zts_mip_at(m, texture, (uint32_t)candidate.mip);
    size_t slot = ticket_tail(m);
    m->tickets[slot] = (zts_ticket){.upload = {
        m->textures[texture].texture_id, (uint32_t)candidate.mip,
        offset, mip->bytes, m->next_fence}, .span = span, .issue_frame = frame};
    ++m->next_fence;
    ++m->ticket_count;
    mip->uploading = true;
    mip->last_used_frame = frame;
    m->active_vram_bytes += mip->bytes;
    m->inflight_vram_bytes += mip->bytes;
    m->staging_used_bytes += span;
    m->staging_tail_offset = offset + mip->bytes == m->config.staging_ring_bytes
        ? 0 : offset + mip->bytes;
}

static bool issue(zts_manager *m, zts_candidate candidate, uint64_t frame,
                  zts_upload *upload)
{
    zts_mip *mip = zts_mip_at(m, candidate.texture, (uint32_t)candidate.mip);
    uint64_t offset, span;
    if (!ring_measure(m, mip->bytes, &offset, &span)) return false;
    if (!evict_for(m, mip->bytes)) return false;
    commit_ticket(m, candidate, offset, span, frame);
    *upload = m->tickets[ticket_tail(m) ? ticket_tail(m) - 1
                                       : m->ticket_capacity - 1].upload;
    return true;
}

static zts_status validate_tick(const zts_manager *m, uint64_t frame,
                                uint64_t completed_fence)
{
    if (m->frame == UINT64_MAX) return ZTS_OVERFLOW;
    if (frame != m->frame + 1 || completed_fence < m->completed_fence)
        return ZTS_STATE;
    if (completed_fence >= m->next_fence ||
        (m->queued_frame && m->queued_frame != frame)) return ZTS_STATE;
    return ZTS_OK;
}

zts_status ztexstream_tick(zts_manager *m, uint64_t frame,
                           uint64_t completed_fence, zts_upload *uploads,
                           size_t upload_capacity, size_t *upload_count)
{
    if (!upload_count) return ZTS_INVALID;
    if (!zts_manager_valid(m)) {
        *upload_count = 0;
        return ZTS_STATE;
    }
    zts_span a = {uploads, upload_capacity, sizeof *uploads};
    zts_span b = {upload_count, 1, sizeof *upload_count};
    if (!zts_external_disjoint(m, a, b)) return ZTS_INVALID;
    *upload_count = 0;
    zts_status status = validate_tick(m, frame, completed_fence);
    if (status != ZTS_OK) return status;
    reclaim_completed(m, completed_fence);
    zts_apply_feedback(m);
    uint64_t uploaded = 0;
    /* Priorities stay fixed during issue. Advance past every attempt, even failures. */
    zts_candidate after = {.texture = m->texture_count};
    while (*upload_count < upload_capacity && m->next_fence != UINT64_MAX &&
           m->ticket_count < m->ticket_capacity && uploaded < m->config.max_upload_bytes_per_frame) {
        zts_candidate candidate;
        if (!select_candidate(m, after, &candidate)) break;
        after = candidate;
        const zts_mip *mip = zts_mip_at_const(m, candidate.texture,
                                              (uint32_t)candidate.mip);
        if (mip->bytes > m->config.max_upload_bytes_per_frame - uploaded) continue;
        if (!issue(m, candidate, frame, uploads + *upload_count)) continue;
        uploaded += mip->bytes;
        ++*upload_count;
    }
    m->completed_fence = completed_fence;
    m->frame = frame;
    return ZTS_OK;
}
