/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: page installation with and without replacement, the two-phase
 * eviction and unmapping. Each call plans first and writes only once every
 * check has passed, so a rejection leaves the accounting untouched. */
#include "zpagetab_internal.h"

/* Chooses the frame for an installation without changing anything. With
 * permission, a full pool contributes its least recently used victim, and
 * the bytes that victim would release. */
static enum zpt_status zpt_plan(struct zpt_table *t, bool evict, size_t *out_frame,
                                uint64_t *out_freed_bytes)
{
    *out_frame = zpti_free_frame(t);
    *out_freed_bytes = 0;
    if (*out_frame != ZPT_NONE)
        return ZPT_OK;
    if (!evict)
        return ZPT_CAPACITY;
    *out_frame = zpti_victim(t);
    if (*out_frame == ZPT_NONE)
        return ZPT_ALL_PINNED;
    const struct zpt_frame *victim = &t->frames[*out_frame];
    size_t index = zpti_index(t, victim->resource_id, victim->page_index);
    *out_freed_bytes = t->entries[index].bytes;
    return ZPT_OK;
}

static enum zpt_status zpt_install_page(struct zpt_table *t, uint32_t rid, uint32_t pid,
                                        uint64_t bytes, struct zpt_token *out, bool evict)
{
    struct zpt_pte *entry = zpti_entry(t, rid, pid);
    size_t frame;
    uint64_t freed_bytes;
    if (!zpti_out_ok(t, out, sizeof *out))
        return ZPT_INVALID;
    *out = (struct zpt_token){0};
    if (!entry || bytes == 0)
        return ZPT_INVALID;
    if (entry->state == ZPT_RESIDENT || entry->state == ZPT_EVICTING)
        return ZPT_STATE;
    if (t->generation == UINT64_MAX)
        return ZPT_STATE;
    enum zpt_status status = zpt_plan(t, evict, &frame, &freed_bytes);
    if (status != ZPT_OK)
        return status;
    /* Both subtractions are safe: a victim never outweighs active_bytes and
     * active_bytes never exceeds the budget, so nothing here can wrap. */
    if (bytes > t->byte_budget - (t->active_bytes - freed_bytes))
        return ZPT_BUDGET;
    if (t->frames[frame].used)
        zpti_release(t, frame);
    zpti_take(t, entry, rid, pid, zpti_alloc_frame(t), bytes, out);
    return ZPT_OK;
}

enum zpt_status zpt_install(struct zpt_table *t, uint32_t rid, uint32_t pid,
                            uint64_t bytes, struct zpt_token *out)
{
    return zpt_install_page(t, rid, pid, bytes, out, false);
}

enum zpt_status zpt_demand(struct zpt_table *t, uint32_t rid, uint32_t pid,
                           uint64_t bytes, struct zpt_token *out)
{
    return zpt_install_page(t, rid, pid, bytes, out, true);
}

enum zpt_status zpt_evict_begin(struct zpt_table *t, struct zpt_token *out_victim)
{
    if (!zpti_out_ok(t, out_victim, sizeof *out_victim))
        return ZPT_INVALID;
    *out_victim = (struct zpt_token){0};
    if (!zpti_live(t))
        return ZPT_INVALID;
    if (t->resident_count == 0)
        return ZPT_EMPTY;
    size_t frame = zpti_victim(t);
    if (frame == ZPT_NONE)
        return ZPT_ALL_PINNED;
    struct zpt_frame *f = &t->frames[frame];
    struct zpt_pte *entry = zpti_entry(t, f->resource_id, f->page_index);
    entry->state = ZPT_EVICTING;
    ++t->evicting_count;
    *out_victim = (struct zpt_token){ entry->generation, f->resource_id, f->page_index,
                                      (uint32_t)frame };
    return ZPT_OK;
}

enum zpt_status zpt_evict_commit(struct zpt_table *t, struct zpt_token victim)
{
    struct zpt_pte *entry;
    size_t frame;
    enum zpt_status status = zpti_resolve(t, victim, &entry, &frame);
    if (status != ZPT_OK)
        return status;
    if (entry->state != ZPT_EVICTING)
        return ZPT_STATE;
    zpti_release(t, frame);
    --t->evicting_count;
    return ZPT_OK;
}

/* Restores the page exactly as it was, stamp included; call zpt_access
 * afterwards if it should not be selected again at once. */
enum zpt_status zpt_evict_abort(struct zpt_table *t, struct zpt_token victim)
{
    struct zpt_pte *entry;
    size_t frame;
    enum zpt_status status = zpti_resolve(t, victim, &entry, &frame);
    if (status != ZPT_OK)
        return status;
    if (entry->state != ZPT_EVICTING)
        return ZPT_STATE;
    entry->state = ZPT_RESIDENT;
    --t->evicting_count;
    return ZPT_OK;
}

enum zpt_status zpt_unmap(struct zpt_table *t, uint32_t rid, uint32_t pid)
{
    struct zpt_pte *entry = zpti_entry(t, rid, pid);
    if (!entry)
        return ZPT_INVALID;
    switch (entry->state) {
    case ZPT_UNMAPPED:
        return ZPT_NOT_RESIDENT;
    case ZPT_REQUESTED:
        zpti_queue_remove(t, rid, pid);
        *entry = (struct zpt_pte){0};
        --t->requested_count;
        return ZPT_OK;
    case ZPT_EVICTING:
        return ZPT_MID_EVICTION;
    case ZPT_RESIDENT:
        break;
    }
    if (t->frames[entry->frame].pin_count != 0)
        return ZPT_PINNED;
    zpti_release(t, entry->frame);
    return ZPT_OK;
}
