/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: the physical frame pool: recency stamps, free-frame allocation,
 * least-recently-used victim selection, release and take. */
#include "zpagetab_internal.h"

/* Every touch advances the tick and stamps the frame, so strict order of
 * last_access is exact order of recency. The tick saturates rather than
 * wrap; equal stamps then resolve to the lower frame index. */
void zpti_touch(struct zpt_table *t, size_t frame)
{
    if (t->tick != UINT64_MAX)
        ++t->tick;
    t->frames[frame].last_access = t->tick;
}

/* Read-only scan from free_hint, which never rises above the lowest free
 * frame. The hint keeps sequential allocation out of the pool scan. */
size_t zpti_free_frame(const struct zpt_table *t)
{
    for (size_t i = t->free_hint; i < t->frame_count; ++i)
        if (!t->frames[i].used)
            return i;
    return ZPT_NONE;
}

size_t zpti_alloc_frame(struct zpt_table *t)
{
    size_t frame = zpti_free_frame(t);
    t->free_hint = frame == ZPT_NONE ? t->frame_count : frame + 1;
    return frame;
}

/* The victim is the RESIDENT page with the smallest stamp and no pins.
 * EVICTING pages already hold their frame for a release in progress. */
size_t zpti_victim(const struct zpt_table *t)
{
    size_t best = ZPT_NONE;
    for (size_t i = 0; i < t->frame_count; ++i) {
        const struct zpt_frame *f = &t->frames[i];
        if (!f->used || f->pin_count != 0)
            continue;
        size_t index = zpti_index(t, f->resource_id, f->page_index);
        if (index == ZPT_NONE || t->entries[index].state != ZPT_RESIDENT)
            continue;
        if (best != ZPT_NONE && f->last_access >= t->frames[best].last_access)
            continue;
        best = i;
    }
    return best;
}

void zpti_release(struct zpt_table *t, size_t frame)
{
    struct zpt_frame *f = &t->frames[frame];
    struct zpt_pte *entry = zpti_entry(t, f->resource_id, f->page_index);
    t->active_bytes -= entry->bytes;
    *entry = (struct zpt_pte){0};
    *f = (struct zpt_frame){0};
    ++t->free_count;
    --t->resident_count;
    if (frame < t->free_hint)
        t->free_hint = frame;
}

void zpti_take(struct zpt_table *t, struct zpt_pte *entry, uint32_t rid, uint32_t pid,
               size_t frame, uint64_t bytes, struct zpt_token *out)
{
    struct zpt_frame *f = &t->frames[frame];
    if (entry->state == ZPT_REQUESTED) {
        zpti_queue_remove(t, rid, pid);
        --t->requested_count;
    }
    ++t->generation;
    entry->generation = t->generation;
    entry->bytes = bytes;
    entry->frame = (uint32_t)frame;
    entry->state = ZPT_RESIDENT;
    f->used = true;
    f->resource_id = rid;
    f->page_index = pid;
    f->pin_count = 0;
    ++t->resident_count;
    --t->free_count;
    t->active_bytes += bytes;
    zpti_touch(t, frame);
    out->generation = t->generation;
    out->resource_id = rid;
    out->page_index = pid;
    out->frame = (uint32_t)frame;
}
