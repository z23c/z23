/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Purpose: the page-fault request queue, token-checked access and pin
 * counting. Every rejection here returns before the first write. */
#include "zpagetab_internal.h"

/* A request is appended only when the queue has room; the page keeps its
 * state when it does not. */
static enum zpt_status zpt_enqueue(struct zpt_table *t, uint32_t rid, uint32_t pid)
{
    if (t->queue_count == t->queue_capacity)
        return ZPT_CAPACITY;
    size_t slot = (t->queue_head + t->queue_count) % t->queue_capacity;
    t->queue[slot].resource_id = rid;
    t->queue[slot].page_index = pid;
    ++t->queue_count;
    return ZPT_OK;
}

void zpti_queue_remove(struct zpt_table *t, uint32_t rid, uint32_t pid)
{
    for (size_t i = 0; i < t->queue_count; ++i) {
        size_t slot = (t->queue_head + i) % t->queue_capacity;
        if (t->queue[slot].resource_id != rid || t->queue[slot].page_index != pid)
            continue;
        /* Newer requests shift one slot toward the head; their order and
         * the head position are both preserved. */
        for (size_t j = i + 1; j < t->queue_count; ++j) {
            size_t next = (t->queue_head + j) % t->queue_capacity;
            t->queue[slot] = t->queue[next];
            slot = next;
        }
        t->queue[slot] = (struct zpt_request){0};
        --t->queue_count;
        return;
    }
}

enum zpt_status zpt_fault(struct zpt_table *t, uint32_t rid, uint32_t pid)
{
    struct zpt_pte *entry = zpti_entry(t, rid, pid);
    enum zpt_status status;
    if (!entry)
        return ZPT_INVALID;
    switch (entry->state) {
    case ZPT_RESIDENT:
        zpti_touch(t, entry->frame);
        ++t->hits;
        status = ZPT_HIT;
        break;
    case ZPT_REQUESTED:
        status = ZPT_PENDING;
        break;
    case ZPT_EVICTING:
        return ZPT_MID_EVICTION;
    default:
        status = zpt_enqueue(t, rid, pid);
        if (status == ZPT_OK) {
            entry->state = ZPT_REQUESTED;
            ++t->requested_count;
            status = ZPT_MISS;
        }
        break;
    }
    /* A miss the queue could not hold is not recorded as a fault. */
    if (status != ZPT_CAPACITY)
        ++t->faults;
    return status;
}

enum zpt_status zpt_request_front(const struct zpt_table *t, struct zpt_request *out)
{
    if (!zpti_out_ok(t, out, sizeof *out))
        return ZPT_INVALID;
    *out = (struct zpt_request){0};
    if (!zpti_live(t))
        return ZPT_INVALID;
    if (t->queue_count == 0)
        return ZPT_EMPTY;
    *out = t->queue[t->queue_head];
    return ZPT_OK;
}

enum zpt_status zpt_request_pop(struct zpt_table *t, struct zpt_request *out)
{
    enum zpt_status status = zpt_request_front(t, out);
    if (status != ZPT_OK)
        return status;
    t->queue[t->queue_head] = (struct zpt_request){0};
    t->queue_head = (t->queue_head + 1) % t->queue_capacity;
    --t->queue_count;
    return ZPT_OK;
}

enum zpt_status zpt_access(struct zpt_table *t, struct zpt_token token, uint32_t *out_frame)
{
    struct zpt_pte *entry;
    size_t frame;
    if (!zpti_out_ok(t, out_frame, sizeof *out_frame))
        return ZPT_INVALID;
    enum zpt_status status = zpti_resolve(t, token, &entry, &frame);
    if (status == ZPT_OK && entry->state != ZPT_RESIDENT)
        status = ZPT_MID_EVICTION;
    if (status != ZPT_OK) {
        *out_frame = 0;
        return status;
    }
    zpti_touch(t, frame);
    *out_frame = token.frame;
    return ZPT_OK;
}

/* Pin and unpin share the token check: a stale token must never change the
 * pin count of a newer residency that happens to hold the same frame. */
static enum zpt_status zpt_pin_change(struct zpt_table *t, struct zpt_token token, bool pin)
{
    struct zpt_pte *entry;
    size_t frame;
    enum zpt_status status = zpti_resolve(t, token, &entry, &frame);
    if (status != ZPT_OK)
        return status;
    if (entry->state != ZPT_RESIDENT)
        return ZPT_MID_EVICTION;
    uint32_t *pins = &t->frames[frame].pin_count;
    if (pin) {
        if (*pins == UINT32_MAX)
            return ZPT_STATE;
        ++*pins;
        return ZPT_OK;
    }
    if (*pins == 0)
        return ZPT_STATE;
    --*pins;
    return ZPT_OK;
}

enum zpt_status zpt_pin(struct zpt_table *t, struct zpt_token token)
{
    return zpt_pin_change(t, token, true);
}

enum zpt_status zpt_unpin(struct zpt_table *t, struct zpt_token token)
{
    return zpt_pin_change(t, token, false);
}
