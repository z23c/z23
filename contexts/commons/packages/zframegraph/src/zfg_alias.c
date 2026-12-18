/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfg_internal.h"

bool zfg_align_up(uint64_t value, uint64_t alignment, uint64_t *out)
{
    uint64_t mask = alignment - 1u;
    if (alignment == 0 || (alignment & mask) != 0 || value > UINT64_MAX - mask) return false;
    *out = (value + mask) & ~mask;
    return true;
}

bool zfg_ranges_overlap(uint64_t a, uint64_t a_size, uint64_t b, uint64_t b_size)
{
    if (a_size == 0 || b_size == 0) return false;
    return a < b ? b - a < a_size : a - b < b_size;
}

static bool zfg_lifetime_overlap(const zfg_work_resource *a, const zfg_work_resource *b)
{
    return a->first <= b->last && b->first <= a->last;
}

static bool zfg_earlier(const zfg_work *work, uint32_t a, uint32_t b)
{
    const zfg_work_resource *left = &work->resources[a], *right = &work->resources[b];
    if (left->first != right->first) return left->first < right->first;
    if (left->last != right->last) return left->last < right->last;
    return a < b;
}

static uint32_t zfg_next_allocation(const zfg_graph *graph, const zfg_work *work)
{
    uint32_t best = ZFG_NIL;
    for (uint32_t i = 0; i < graph->resource_capacity; ++i) {
        const zfg_work_resource *state = &work->resources[i];
        if (!graph->resources[i].present || !graph->resources[i].desc.transient ||
            !state->used || state->slot != ZFG_NIL) continue;
        if (best == ZFG_NIL || zfg_earlier(work, i, best)) best = i;
    }
    return best;
}

static bool zfg_slot_fits(const zfg_work *work, const zfg_slot *slot,
                          const zfg_resource_desc *resource, uint32_t id)
{
    if (resource->size > slot->size || slot->offset % resource->alignment != 0) return false;
    if (slot->last_resource == ZFG_NIL) return true;
    return !zfg_lifetime_overlap(&work->resources[slot->last_resource], &work->resources[id]);
}

static uint32_t zfg_choose_slot(const zfg_work *work, const zfg_resource_desc *resource,
                                uint32_t id)
{
    for (uint32_t i = 0; i < work->slot_count; ++i) {
        if (zfg_slot_fits(work, &work->slots[i], resource, id)) return i;
    }
    return ZFG_NIL;
}

static zfg_status zfg_new_slot(const zfg_graph *graph, zfg_work *work, zfg_plan *plan,
                               uint32_t id, uint32_t *slot_id)
{
    const zfg_resource_desc *resource = &graph->resources[id].desc;
    uint64_t offset;
    if (!zfg_align_up(plan->peak_bytes, resource->alignment, &offset) ||
        offset > UINT64_MAX - resource->size) return ZFG_ERR_OVERFLOW;
    *slot_id = work->slot_count++;
    work->slots[*slot_id] = (zfg_slot){ .offset = offset, .size = resource->size,
                                       .last_resource = ZFG_NIL };
    plan->peak_bytes = offset + resource->size;
    return ZFG_OK;
}

static zfg_status zfg_emit_allocation(zfg_plan *plan, uint32_t id,
                                      const zfg_resource_desc *resource,
                                      const zfg_work_resource *state)
{
    if (plan->allocation_count == plan->allocation_capacity) return ZFG_ERR_FULL;
    plan->allocations[plan->allocation_count++] = (zfg_allocation){
        .resource_id = id, .first_schedule = state->first, .last_schedule = state->last,
        .offset = state->offset, .size = resource->size, .alignment = resource->alignment
    };
    return ZFG_OK;
}

static zfg_status zfg_place(const zfg_graph *graph, zfg_work *work, zfg_plan *plan, uint32_t id)
{
    const zfg_resource_desc *resource = &graph->resources[id].desc;
    zfg_work_resource *state = &work->resources[id];
    if (UINT64_MAX - plan->naive_bytes < resource->size) return ZFG_ERR_OVERFLOW;
    plan->naive_bytes += resource->size;
    uint32_t slot_id = zfg_choose_slot(work, resource, id);
    if (slot_id == ZFG_NIL) {
        zfg_status status = zfg_new_slot(graph, work, plan, id, &slot_id);
        if (status != ZFG_OK) return status;
    }
    zfg_slot *slot = &work->slots[slot_id];
    state->slot = slot_id;
    state->offset = slot->offset;
    state->alias_from = slot->last_resource;
    slot->last_resource = id;
    return zfg_emit_allocation(plan, id, resource, state);
}

zfg_status zfg_allocate(const zfg_graph *graph, zfg_work *work, zfg_plan *plan)
{
    for (uint32_t placed = 0; placed < graph->resource_count; ++placed) {
        uint32_t id = zfg_next_allocation(graph, work);
        if (id == ZFG_NIL) break;
        zfg_status status = zfg_place(graph, work, plan, id);
        if (status != ZFG_OK) return status;
    }
    plan->saved_bytes = plan->naive_bytes > plan->peak_bytes ?
        plan->naive_bytes - plan->peak_bytes : 0;
    return ZFG_OK;
}
