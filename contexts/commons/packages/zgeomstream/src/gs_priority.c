/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "gs_internal.h"

#include <float.h>
#include <math.h>

static bool valid_view(const struct zgs_view *v)
{
    if (!v || !isfinite(v->projection_scale) || v->projection_scale <= 0 ||
        !isfinite(v->prediction_seconds) || v->prediction_seconds < 0 ||
        !isfinite(v->error_threshold) || v->error_threshold < 0)
        return false;
    for (size_t i = 0; i < 3; ++i)
        if (!isfinite(v->position[i]) || !isfinite(v->velocity[i])) return false;
    return true;
}

static uint64_t quantize(long double value)
{
    const long double limit = (long double)UINT64_MAX /
                              (1u << ZGS_PRIORITY_FRACTION_BITS);
    if (!(value > 0)) return 0;
    if (value >= limit) return UINT64_MAX;
    return (uint64_t)(value * (1u << ZGS_PRIORITY_FRACTION_BITS));
}

static long double distance_to(const double center[3], const double eye[3])
{
    long double delta[3], scale = 0;
    for (size_t i = 0; i < 3; ++i) {
        delta[i] = (long double)center[i] - eye[i];
        long double magnitude = fabsl(delta[i]);
        if (magnitude > scale) scale = magnitude;
    }
    if (!scale) return 0;
    long double sum = 0;
    for (size_t i = 0; i < 3; ++i) {
        long double unit = delta[i] / scale;
        sum += unit * unit;
    }
    long double root = sqrtl(sum);
    if (scale > LDBL_MAX / root) return LDBL_MAX;
    return scale * root;
}

static uint64_t page_priority(const struct zgs_page *page, const double eye[3],
                              long double projection)
{
    if (!page->screen_error_metric) return 0;
    long double distance = distance_to(page->center, eye);
    long double surface = distance - (long double)page->radius;
    if (surface <= 0) return UINT64_MAX;
    long double error = (long double)page->screen_error_metric * projection / surface;
    return quantize(error);
}

enum zgs_status zgs_update_view(struct zgs_streamer *s, const struct zgs_view *view)
{
    if (!zgs_valid_streamer(s) || !view) return ZGS_ERR_INVALID;
    if (!valid_view(view)) return ZGS_ERR_INVALID;
    double eye[3];
    for (size_t i = 0; i < 3; ++i) {
        eye[i] = view->position[i] + view->velocity[i] * view->prediction_seconds;
        if (!isfinite(eye[i])) return ZGS_ERR_OVERFLOW;
    }
    uint64_t threshold = quantize((long double)view->error_threshold);
    long double projection = (long double)view->projection_scale;
    for (size_t i = 0; i < s->page_count; ++i)
        s->pages[i].priority = page_priority(&s->pages[i], eye, projection);
    s->threshold_priority = threshold;
    return ZGS_OK;
}

static bool eligible(const struct zgs_streamer *s, const struct zgs_page *page)
{
    if (page->state != ZGS_PAGE_MISSING || page->priority < s->threshold_priority)
        return false;
    if (!page->parent_page_id) return true;
    const struct zgs_page *parent = zgs_find_page(s, page->parent_page_id);
    return parent && parent->state == ZGS_PAGE_RESIDENT;
}

bool zgs_better(const struct zgs_page *candidate, const struct zgs_page *current)
{
    if (candidate->priority != current->priority)
        return candidate->priority > current->priority;
    return candidate->page_id < current->page_id;
}

static bool emitted(const uint64_t *ids, size_t count, uint64_t id)
{
    for (size_t i = 0; i < count; ++i) if (ids[i] == id) return true;
    return false;
}

static size_t eligible_count(const struct zgs_streamer *s)
{
    size_t count = 0;
    for (size_t i = 0; i < s->page_count; ++i) count += eligible(s, &s->pages[i]);
    return count;
}

static bool selection_alias(const struct zgs_streamer *s, const uint64_t *ids,
                            size_t count)
{
    return zgs_overlap(ids, count * sizeof(*ids), s, sizeof(*s)) ||
           zgs_overlap(ids, count * sizeof(*ids), s->pages,
                       s->page_capacity * sizeof(*s->pages)) ||
           zgs_overlap(ids, count * sizeof(*ids), s->jobs,
                       s->job_capacity * sizeof(*s->jobs));
}

enum zgs_status zgs_select_pages(const struct zgs_streamer *s, uint64_t *ids,
                                 size_t capacity, size_t *selected_count)
{
    if (!zgs_valid_streamer(s) || !selected_count || (capacity && !ids))
        return ZGS_ERR_INVALID;
    if (capacity > SIZE_MAX / sizeof(*ids)) return ZGS_ERR_OVERFLOW;
    size_t count = eligible_count(s);
    *selected_count = count;
    if (count > capacity) return ZGS_ERR_CAPACITY;
    if (selection_alias(s, ids, count)) return ZGS_ERR_ALIAS;
    for (size_t out = 0; out < count; ++out) {
        const struct zgs_page *best = NULL;
        for (size_t i = 0; i < s->page_count; ++i) {
            const struct zgs_page *page = &s->pages[i];
            if (!eligible(s, page) || emitted(ids, out, page->page_id)) continue;
            if (!best || zgs_better(page, best)) best = page;
        }
        ids[out] = best->page_id;
    }
    return ZGS_OK;
}
