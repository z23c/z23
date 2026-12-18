/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "gs_internal.h"

static bool has_active_child(const struct zgs_streamer *s, uint64_t parent_id)
{
    for (size_t i = 0; i < s->page_count; ++i) {
        const struct zgs_page *page = &s->pages[i];
        if (page->parent_page_id == parent_id && page->state != ZGS_PAGE_MISSING)
            return true;
    }
    return false;
}

static bool is_ancestor(const struct zgs_streamer *s, const struct zgs_page *page,
                        const struct zgs_page *ancestor)
{
    while (page->parent_page_id) {
        page = zgs_find_page(s, page->parent_page_id);
        if (!page) return false;
        if (page == ancestor) return true;
    }
    return false;
}

static bool required_resident(const struct zgs_streamer *s, const struct zgs_page *p,
                              const struct zgs_page *incoming)
{
    if (p->pinned || is_ancestor(s, incoming, p)) return true;
    for (size_t i = 0; i < s->page_count; ++i) {
        const struct zgs_page *child = &s->pages[i];
        if (child->state == ZGS_PAGE_MISSING || child->state == ZGS_PAGE_EVICTING)
            continue;
        if (child->state == ZGS_PAGE_RESIDENT && !child->pinned) continue;
        if (is_ancestor(s, child, p)) return true;
    }
    return false;
}

bool zgs_can_fit(const struct zgs_streamer *s, const struct zgs_page *page)
{
    /* Reserve pending jobs and their parents. Other subtrees can retire
       leaf first across multiple fences before this page uploads. */
    uint64_t remaining = s->vram_budget_bytes;
    for (size_t i = 0; i < s->page_count; ++i) {
        const struct zgs_page *p = &s->pages[i];
        if (p->state == ZGS_PAGE_MISSING || p->state == ZGS_PAGE_EVICTING) continue;
        if (p->state == ZGS_PAGE_RESIDENT && !required_resident(s, p, page)) continue;
        if (p->uncompressed_vram_bytes > remaining) return false;
        remaining -= p->uncompressed_vram_bytes;
    }
    return page->uncompressed_vram_bytes <= remaining;
}

static size_t select_victim(const struct zgs_streamer *s)
{
    size_t best = SIZE_MAX;
    for (size_t i = 0; i < s->page_count; ++i) {
        const struct zgs_page *page = &s->pages[i];
        if (page->state != ZGS_PAGE_RESIDENT || page->pinned ||
            has_active_child(s, page->page_id)) continue;
        if (best == SIZE_MAX) {
            best = i;
            continue;
        }
        const struct zgs_page *current = &s->pages[best];
        if (page->priority < current->priority ||
            (page->priority == current->priority && page->page_id < current->page_id))
            best = i;
    }
    return best;
}

static enum zgs_status evict_one(struct zgs_streamer *s, size_t index)
{
    struct zgs_page *page = &s->pages[index];
    uint64_t fence;
    enum zgs_status status = zgs_take_fence(s, &fence);
    if (status != ZGS_OK) return status;
    if (!s->callbacks.retire(s->callbacks.context, page->page_id, fence))
        return ZGS_ERR_IO;
    uint64_t bytes = page->uncompressed_vram_bytes;
    page->state = ZGS_PAGE_EVICTING;
    page->fence = fence;
    s->active_vram_bytes -= bytes;
    s->retiring_vram_bytes += bytes;
    return ZGS_OK;
}

enum zgs_status zgs_make_room(struct zgs_streamer *s, uint64_t incoming)
{
    if (incoming > s->vram_budget_bytes) return ZGS_ERR_BUDGET;
    while (incoming > s->vram_budget_bytes - s->active_vram_bytes) {
        size_t victim = select_victim(s);
        if (victim == SIZE_MAX) return ZGS_ERR_BUDGET;
        enum zgs_status status = evict_one(s, victim);
        if (status != ZGS_OK) return status;
    }
    return ZGS_OK;
}

static void retire_page(struct zgs_streamer *s, struct zgs_page *page)
{
    uint64_t bytes = page->uncompressed_vram_bytes;
    uint64_t id = page->page_id;
    page->state = ZGS_PAGE_MISSING;
    page->fence = 0;
    s->retiring_vram_bytes -= bytes;
    s->callbacks.release(s->callbacks.context, id);
}

enum zgs_status zgs_advance_fence(struct zgs_streamer *s, uint64_t completed)
{
    if (!zgs_valid_streamer(s)) return ZGS_ERR_INVALID;
    if (!zgs_valid_completion(s, completed)) return ZGS_ERR_INVALID;
    s->completed_fence = completed;
    for (size_t i = 0; i < s->page_count; ++i) {
        struct zgs_page *page = &s->pages[i];
        if (page->state == ZGS_PAGE_EVICTING && page->fence <= completed)
            retire_page(s, page);
    }
    for (size_t i = 0; i < s->job_capacity; ++i) {
        struct zgs_job *job = &s->jobs[i];
        if (job->state != ZGS_JOB_UPLOADING || job->fence > completed) continue;
        struct zgs_page *page = zgs_find_mut(s, job->page_id);
        if (!page || page->state != ZGS_PAGE_UPLOADING) return ZGS_ERR_STATE;
        page->state = ZGS_PAGE_RESIDENT;
        page->fence = 0;
        zgs_reset_job(job);
    }
    return ZGS_OK;
}

uint64_t zgs_hash_u64(uint64_t hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash = (hash ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

uint64_t zgs_residency_digest(const struct zgs_streamer *s)
{
    if (!zgs_valid_streamer(s)) return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = zgs_hash_u64(hash, s->vram_budget_bytes);
    hash = zgs_hash_u64(hash, s->active_vram_bytes);
    hash = zgs_hash_u64(hash, s->retiring_vram_bytes);
    hash = zgs_hash_u64(hash, s->completed_fence);
    hash = zgs_hash_u64(hash, s->threshold_priority);
    hash = zgs_hash_u64(hash, s->page_count);
    for (size_t i = 0; i < s->page_count; ++i) {
        const struct zgs_page *p = &s->pages[i];
        hash = zgs_hash_u64(hash, p->page_id);
        hash = zgs_hash_u64(hash, p->parent_page_id);
        hash = zgs_hash_u64(hash, p->compressed_bytes);
        hash = zgs_hash_u64(hash, p->uncompressed_vram_bytes);
        hash = zgs_hash_u64(hash, p->priority);
        hash = zgs_hash_u64(hash, p->fence);
        hash = zgs_hash_u64(hash, (uint64_t)p->state);
        hash = zgs_hash_u64(hash, p->pinned);
    }
    return hash;
}
