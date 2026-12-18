/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "gs_internal.h"

#include <math.h>
#include <string.h>

bool zgs_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    if (!a || !b || !an || !bn) return false;
    uintptr_t ap = (uintptr_t)a, bp = (uintptr_t)b;
    if (an > UINTPTR_MAX - ap || bn > UINTPTR_MAX - bp) return true;
    return ap < bp + bn && bp < ap + an;
}

bool zgs_valid_streamer(const struct zgs_streamer *s)
{
    if (!s || !s->pages || !s->jobs || !s->page_capacity || !s->job_capacity)
        return false;
    if (s->page_count > s->page_capacity || !s->vram_budget_bytes ||
        !s->next_fence) return false;
    return s->active_vram_bytes <= s->vram_budget_bytes &&
           s->retiring_vram_bytes <= s->vram_budget_bytes - s->active_vram_bytes;
}

size_t zgs_lower_bound(const struct zgs_page *pages, size_t count, uint64_t id)
{
    size_t low = 0, high = count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (pages[middle].page_id < id) low = middle + 1;
        else high = middle;
    }
    return low;
}

struct zgs_page *zgs_find_mut(struct zgs_streamer *s, uint64_t id)
{
    size_t index = zgs_lower_bound(s->pages, s->page_count, id);
    if (index == s->page_count || s->pages[index].page_id != id) return NULL;
    return &s->pages[index];
}

const struct zgs_page *zgs_find_page(const struct zgs_streamer *s, uint64_t id)
{
    if (!zgs_valid_streamer(s) || !id) return NULL;
    size_t index = zgs_lower_bound(s->pages, s->page_count, id);
    if (index == s->page_count || s->pages[index].page_id != id) return NULL;
    return &s->pages[index];
}

static bool valid_callbacks(const struct zgs_callbacks *c)
{
    return c && c->read_begin && c->read_poll && c->decompress && c->upload &&
           c->retire && c->release;
}

static enum zgs_status validate_storage(const struct zgs_streamer *s,
                                        const struct zgs_page *pages, size_t pc,
                                        const struct zgs_job *jobs, size_t jc)
{
    if (!s || !pages || !jobs || !pc || !jc) return ZGS_ERR_INVALID;
    if (pc > SIZE_MAX / sizeof(*pages) || jc > SIZE_MAX / sizeof(*jobs))
        return ZGS_ERR_OVERFLOW;
    size_t pn = pc * sizeof(*pages), jn = jc * sizeof(*jobs);
    if (zgs_overlap(s, sizeof(*s), pages, pn) ||
        zgs_overlap(s, sizeof(*s), jobs, jn) || zgs_overlap(pages, pn, jobs, jn))
        return ZGS_ERR_ALIAS;
    return ZGS_OK;
}

static bool job_buffer_valid(const struct zgs_job *job)
{
    return job->compressed && job->uncompressed && job->compressed_capacity &&
           job->uncompressed_capacity;
}

static enum zgs_status validate_jobs(const struct zgs_streamer *s,
                                     const struct zgs_page *pages, size_t pc,
                                     struct zgs_job *jobs, size_t jc)
{
    size_t pn = pc * sizeof(*pages), jn = jc * sizeof(*jobs);
    for (size_t i = 0; i < jc; ++i) {
        struct zgs_job *job = &jobs[i];
        if (!job_buffer_valid(job)) return ZGS_ERR_INVALID;
        if (zgs_overlap(job->compressed, job->compressed_capacity,
                        job->uncompressed, job->uncompressed_capacity))
            return ZGS_ERR_ALIAS;
        if (zgs_overlap(job->compressed, job->compressed_capacity, s, sizeof(*s)) ||
            zgs_overlap(job->uncompressed, job->uncompressed_capacity, s, sizeof(*s)) ||
            zgs_overlap(job->compressed, job->compressed_capacity, pages, pn) ||
            zgs_overlap(job->uncompressed, job->uncompressed_capacity, pages, pn) ||
            zgs_overlap(job->compressed, job->compressed_capacity, jobs, jn) ||
            zgs_overlap(job->uncompressed, job->uncompressed_capacity, jobs, jn))
            return ZGS_ERR_ALIAS;
        for (size_t j = 0; j < i; ++j) {
            if (zgs_overlap(job->compressed, job->compressed_capacity,
                            jobs[j].compressed, jobs[j].compressed_capacity) ||
                zgs_overlap(job->compressed, job->compressed_capacity,
                            jobs[j].uncompressed, jobs[j].uncompressed_capacity) ||
                zgs_overlap(job->uncompressed, job->uncompressed_capacity,
                            jobs[j].compressed, jobs[j].compressed_capacity) ||
                zgs_overlap(job->uncompressed, job->uncompressed_capacity,
                            jobs[j].uncompressed, jobs[j].uncompressed_capacity))
                return ZGS_ERR_ALIAS;
        }
    }
    return ZGS_OK;
}

enum zgs_status zgs_streamer_init(struct zgs_streamer *s,
                                  struct zgs_page *pages, size_t pc,
                                  struct zgs_job *jobs, size_t jc,
                                  uint64_t budget, const struct zgs_callbacks *callbacks)
{
    enum zgs_status status = validate_storage(s, pages, pc, jobs, jc);
    if (status != ZGS_OK) return status;
    if (!budget || !valid_callbacks(callbacks)) return ZGS_ERR_INVALID;
    status = validate_jobs(s, pages, pc, jobs, jc);
    if (status != ZGS_OK) return status;
    struct zgs_callbacks copy = *callbacks;
    memset(s, 0, sizeof(*s));
    s->pages = pages;
    s->page_capacity = pc;
    s->jobs = jobs;
    s->job_capacity = jc;
    s->callbacks = copy;
    s->vram_budget_bytes = budget;
    s->next_fence = 1;
    for (size_t i = 0; i < jc; ++i) zgs_reset_job(&jobs[i]);
    return ZGS_OK;
}

static bool finite_center(const double center[3])
{
    return isfinite(center[0]) && isfinite(center[1]) && isfinite(center[2]);
}

static enum zgs_status valid_desc(const struct zgs_page_desc *d)
{
    if (!d || !d->page_id || d->parent_page_id == d->page_id ||
        !d->compressed_bytes || !d->uncompressed_vram_bytes ||
        !finite_center(d->center) || !isfinite(d->radius) || d->radius < 0 ||
        !isfinite(d->screen_error_metric) || d->screen_error_metric < 0)
        return ZGS_ERR_INVALID;
    if (d->compressed_bytes > SIZE_MAX || d->uncompressed_vram_bytes > SIZE_MAX)
        return ZGS_ERR_OVERFLOW;
    return ZGS_OK;
}

static bool creates_cycle(const struct zgs_streamer *s, const struct zgs_page_desc *d)
{
    uint64_t cursor = d->parent_page_id;
    for (size_t steps = 0; steps <= s->page_count; ++steps) {
        if (!cursor) return false;
        if (cursor == d->page_id) return true;
        size_t index = zgs_lower_bound(s->pages, s->page_count, cursor);
        if (index == s->page_count || s->pages[index].page_id != cursor) return false;
        cursor = s->pages[index].parent_page_id;
    }
    return true;
}

enum zgs_status zgs_register_page(struct zgs_streamer *s,
                                  const struct zgs_page_desc *desc)
{
    if (!zgs_valid_streamer(s)) return ZGS_ERR_INVALID;
    struct zgs_page_desc d;
    if (desc) d = *desc;
    enum zgs_status status = valid_desc(desc ? &d : NULL);
    if (status != ZGS_OK) return status;
    size_t index = zgs_lower_bound(s->pages, s->page_count, d.page_id);
    if (index < s->page_count && s->pages[index].page_id == d.page_id)
        return ZGS_ERR_DUPLICATE;
    if (creates_cycle(s, &d)) return ZGS_ERR_CYCLE;
    if (s->page_count == s->page_capacity) return ZGS_ERR_CAPACITY;
    memmove(s->pages + index + 1, s->pages + index,
            (s->page_count - index) * sizeof(*s->pages));
    s->pages[index] = (struct zgs_page){
        .page_id = d.page_id, .parent_page_id = d.parent_page_id,
        .compressed_bytes = d.compressed_bytes,
        .uncompressed_vram_bytes = d.uncompressed_vram_bytes,
        .screen_error_metric = d.screen_error_metric, .radius = d.radius,
        .pinned = d.pinned, .center = {d.center[0], d.center[1], d.center[2]}
    };
    ++s->page_count;
    return ZGS_OK;
}

enum zgs_status zgs_set_vram_budget(struct zgs_streamer *s, uint64_t budget)
{
    if (!zgs_valid_streamer(s) || !budget) return ZGS_ERR_INVALID;
    if (s->active_vram_bytes > budget ||
        s->retiring_vram_bytes > budget - s->active_vram_bytes)
        return ZGS_ERR_BUDGET;
    s->vram_budget_bytes = budget;
    return ZGS_OK;
}

enum zgs_status zgs_take_fence(struct zgs_streamer *s, uint64_t *fence)
{
    if (!fence || s->next_fence == UINT64_MAX) return ZGS_ERR_OVERFLOW;
    *fence = s->next_fence++;
    return ZGS_OK;
}
