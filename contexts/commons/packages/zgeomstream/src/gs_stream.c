/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "gs_internal.h"

static bool parent_resident(const struct zgs_streamer *s, const struct zgs_page *page)
{
    if (!page->parent_page_id) return true;
    const struct zgs_page *parent = zgs_find_page(s, page->parent_page_id);
    return parent && parent->state == ZGS_PAGE_RESIDENT;
}

static size_t available_job(const struct zgs_streamer *s, const struct zgs_page *page)
{
    for (size_t i = 0; i < s->job_capacity; ++i) {
        const struct zgs_job *job = &s->jobs[i];
        if (job->state == ZGS_JOB_EMPTY &&
            page->compressed_bytes <= job->compressed_capacity &&
            page->uncompressed_vram_bytes <= job->uncompressed_capacity) return i;
    }
    return SIZE_MAX;
}

enum zgs_status zgs_request_page(struct zgs_streamer *s, uint64_t id)
{
    if (!zgs_valid_streamer(s) || !id) return ZGS_ERR_INVALID;
    struct zgs_page *page = zgs_find_mut(s, id);
    if (!page) return ZGS_ERR_NOT_FOUND;
    if (page->state != ZGS_PAGE_MISSING || !parent_resident(s, page))
        return ZGS_ERR_STATE;
    if (page->uncompressed_vram_bytes > s->vram_budget_bytes) return ZGS_ERR_BUDGET;
    size_t index = available_job(s, page);
    if (index == SIZE_MAX) return ZGS_ERR_CAPACITY;
    struct zgs_job *job = &s->jobs[index];
    job->page_id = id;
    job->state = ZGS_JOB_READ;
    page->state = ZGS_PAGE_READING;
    if (!s->callbacks.read_begin(s->callbacks.context, id, job->compressed,
                                 job->compressed_capacity)) {
        page->state = ZGS_PAGE_MISSING;
        zgs_reset_job(job);
        return ZGS_ERR_IO;
    }
    return ZGS_OK;
}

static const struct zgs_page *best_missing(const struct zgs_streamer *s,
                                            const struct zgs_page *after,
                                            uint64_t remaining)
{
    const struct zgs_page *best = NULL;
    for (size_t i = 0; i < s->page_count; ++i) {
        const struct zgs_page *page = &s->pages[i];
        if (page->state != ZGS_PAGE_MISSING || page->priority < s->threshold_priority ||
            page->uncompressed_vram_bytes > remaining || !parent_resident(s, page))
            continue;
        if (after && !zgs_better(after, page)) continue;
        if ((!best || zgs_better(page, best)) && available_job(s, page) != SIZE_MAX)
            best = page;
    }
    return best;
}

enum zgs_status zgs_schedule_budgeted(struct zgs_streamer *s, size_t maximum,
                                      uint64_t remaining, size_t *started_count)
{
    if (!zgs_valid_streamer(s) || !started_count) return ZGS_ERR_INVALID;
    *started_count = 0;
    const struct zgs_page *page = NULL;
    while (*started_count < maximum && remaining) {
        /* Advance even when read_begin fails and restores the missing state. */
        page = best_missing(s, page, remaining);
        if (!page) break;
        if (!zgs_can_fit(s, page)) continue;
        enum zgs_status status = zgs_request_page(s, page->page_id);
        if (status == ZGS_ERR_IO) continue;
        if (status != ZGS_OK) return status;
        remaining -= page->uncompressed_vram_bytes;
        ++*started_count;
    }
    return ZGS_OK;
}

enum zgs_status zgs_schedule(struct zgs_streamer *s, size_t maximum,
                             size_t *started_count)
{
    return zgs_schedule_budgeted(s, maximum, UINT64_MAX, started_count);
}

static enum zgs_status fail_load(struct zgs_streamer *s, struct zgs_job *job)
{
    struct zgs_page *page = zgs_find_mut(s, job->page_id);
    if (!page) return ZGS_ERR_STATE;
    page->state = ZGS_PAGE_MISSING;
    page->fence = 0;
    zgs_reset_job(job);
    return ZGS_ERR_IO;
}

static enum zgs_status poll_reads(struct zgs_streamer *s)
{
    for (size_t i = 0; i < s->job_capacity; ++i) {
        struct zgs_job *job = &s->jobs[i];
        if (job->state != ZGS_JOB_READ) continue;
        enum zgs_io_result result = s->callbacks.read_poll(s->callbacks.context,
                                                           job->page_id);
        if (result == ZGS_IO_PENDING) continue;
        if (result != ZGS_IO_COMPLETE) return fail_load(s, job);
        struct zgs_page *page = zgs_find_mut(s, job->page_id);
        if (!page) return ZGS_ERR_STATE;
        page->state = ZGS_PAGE_DECODING;
        job->state = ZGS_JOB_DECODE;
    }
    return ZGS_OK;
}

static enum zgs_status decode_pages(struct zgs_streamer *s)
{
    for (size_t i = 0; i < s->job_capacity; ++i) {
        struct zgs_job *job = &s->jobs[i];
        if (job->state != ZGS_JOB_DECODE) continue;
        struct zgs_page *page = zgs_find_mut(s, job->page_id);
        if (!page) return ZGS_ERR_STATE;
        bool ok = s->callbacks.decompress(s->callbacks.context, page->page_id,
                                          job->compressed, (size_t)page->compressed_bytes,
                                          job->uncompressed,
                                          (size_t)page->uncompressed_vram_bytes);
        if (!ok) return fail_load(s, job);
        page->state = ZGS_PAGE_UPLOAD_READY;
        job->state = ZGS_JOB_UPLOAD;
    }
    return ZGS_OK;
}

static enum zgs_status upload_one(struct zgs_streamer *s, struct zgs_job *job,
                                  struct zgs_page *page)
{
    uint64_t bytes = page->uncompressed_vram_bytes;
    enum zgs_status status = zgs_make_room(s, bytes);
    if (status != ZGS_OK) return status;
    if (s->retiring_vram_bytes > s->vram_budget_bytes - s->active_vram_bytes - bytes)
        return ZGS_ERR_DEFERRED;
    uint64_t fence;
    status = zgs_take_fence(s, &fence);
    if (status != ZGS_OK) return status;
    if (!s->callbacks.upload(s->callbacks.context, page->page_id, job->uncompressed,
                             (size_t)bytes, fence)) return fail_load(s, job);
    page->state = ZGS_PAGE_UPLOADING;
    page->fence = fence;
    job->state = ZGS_JOB_UPLOADING;
    job->fence = fence;
    s->active_vram_bytes += bytes;
    s->uploaded_last_frame += bytes;
    return ZGS_OK;
}

static enum zgs_status upload_pages(struct zgs_streamer *s, uint64_t budget)
{
    for (size_t i = 0; i < s->job_capacity; ++i) {
        struct zgs_job *job = &s->jobs[i];
        if (job->state != ZGS_JOB_UPLOAD) continue;
        struct zgs_page *page = zgs_find_mut(s, job->page_id);
        if (!page) return ZGS_ERR_STATE;
        uint64_t bytes = page->uncompressed_vram_bytes;
        if (bytes > budget - s->uploaded_last_frame) continue;
        enum zgs_status status = upload_one(s, job, page);
        if (status == ZGS_ERR_DEFERRED || status == ZGS_ERR_BUDGET) continue;
        if (status != ZGS_OK) return status;
    }
    return ZGS_OK;
}

enum zgs_status zgs_pump(struct zgs_streamer *s, uint64_t upload_budget,
                         uint64_t completed_fence)
{
    if (!zgs_valid_streamer(s)) return ZGS_ERR_INVALID;
    if (!zgs_valid_completion(s, completed_fence)) return ZGS_ERR_INVALID;
    if (s->frame == UINT64_MAX) return ZGS_ERR_OVERFLOW;
    enum zgs_status status = zgs_advance_fence(s, completed_fence);
    if (status != ZGS_OK) return status;
    ++s->frame;
    s->uploaded_last_frame = 0;
    status = poll_reads(s);
    if (status != ZGS_OK) return status;
    status = decode_pages(s);
    if (status != ZGS_OK) return status;
    return upload_pages(s, upload_budget);
}

const char *zgs_status_string(enum zgs_status status)
{
    static const char *const names[] = {
        "ok", "invalid", "not found", "duplicate", "cycle", "capacity",
        "aliasing", "overflow", "state", "budget", "I/O", "deferred"
    };
    if ((unsigned)status >= sizeof(names) / sizeof(names[0])) return "unknown";
    return names[status];
}
