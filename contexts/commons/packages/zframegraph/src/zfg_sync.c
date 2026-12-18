/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfg_internal.h"

static bool zfg_hazard(uint32_t old_access, uint32_t new_access)
{
    if (old_access == ZFG_ACCESS_NONE || new_access == ZFG_ACCESS_NONE) return false;
    return ((old_access | new_access) & ZFG_ACCESS_WRITE_MASK) != 0;
}

static zfg_status zfg_push_barrier(zfg_plan *plan, uint32_t pass_id, uint32_t resource_id,
                              uint32_t previous, uint32_t old_layout, uint32_t new_layout,
                              uint32_t src_access, uint32_t dst_access, uint32_t flags,
                              uint32_t src_queue, uint32_t dst_queue, uint64_t offset)
{
    if (plan->barrier_count == plan->barrier_capacity) return ZFG_ERR_FULL;
    plan->barriers[plan->barrier_count++] = (zfg_barrier){
        .pass_id = pass_id, .resource_id = resource_id, .previous_resource = previous,
        .old_layout = old_layout, .new_layout = new_layout, .src_access = src_access,
        .dst_access = dst_access, .flags = flags, .offset = offset,
        .src_queue = src_queue, .dst_queue = dst_queue
    };
    return ZFG_OK;
}

static zfg_status zfg_push_semaphore(zfg_plan *plan, uint32_t resource_id, uint32_t previous,
                                uint32_t signal_pass, uint32_t wait_pass,
                                uint32_t signal_queue, uint32_t wait_queue, uint32_t flags)
{
    if (signal_queue == wait_queue) return ZFG_OK;
    if (plan->semaphore_count == plan->semaphore_capacity) return ZFG_ERR_FULL;
    uint64_t value = (uint64_t)plan->semaphore_count + 1u;
    plan->semaphores[plan->semaphore_count++] = (zfg_semaphore){
        .resource_id = resource_id, .previous_resource = previous,
        .signal_pass = signal_pass, .wait_pass = wait_pass,
        .signal_queue = signal_queue, .wait_queue = wait_queue,
        .flags = flags, .value = value
    };
    return ZFG_OK;
}

static zfg_status zfg_alias_use(zfg_work *work, zfg_plan *plan, const zfg_usage *usage,
                                uint32_t id, uint32_t old_id, uint32_t queue)
{
    const zfg_work_resource *old = &work->resources[old_id];
    zfg_status status = zfg_push_semaphore(plan, id, old_id, old->final_pass, usage->pass_id,
                                      old->final_queue, queue, ZFG_SEMAPHORE_ALIAS);
    if (status != ZFG_OK) return status;
    return zfg_push_barrier(plan, usage->pass_id, id, old_id, ZFG_LAYOUT_UNDEFINED,
                       usage->layout, old->final_access, usage->access, ZFG_BARRIER_ALIAS,
                       old->final_queue, queue, work->resources[id].offset);
}

static zfg_status zfg_first_use(zfg_work *work, zfg_plan *plan,
                                const zfg_resource_desc *resource,
                                const zfg_usage *usage, uint32_t id, uint32_t queue)
{
    uint32_t flags = ZFG_BARRIER_INITIAL;
    if (usage->type == ZFG_DISCARD) flags |= ZFG_BARRIER_DISCARD;
    if (resource->transient && work->resources[id].alias_from != ZFG_NIL)
        return zfg_alias_use(work, plan, usage, id, work->resources[id].alias_from, queue);
    uint32_t old_layout = resource->transient || usage->type == ZFG_DISCARD ?
        ZFG_LAYOUT_UNDEFINED : resource->initial_layout;
    uint32_t old_access = resource->transient ? ZFG_ACCESS_NONE : resource->initial_access;
    if (!resource->transient && usage->type != ZFG_DISCARD &&
        old_layout == usage->layout && !zfg_hazard(old_access, usage->access)) return ZFG_OK;
    return zfg_push_barrier(plan, usage->pass_id, id, ZFG_NIL, old_layout, usage->layout,
                       old_access, usage->access, flags, queue, queue, work->resources[id].offset);
}

static zfg_status zfg_next_use(zfg_work_resource *state, zfg_plan *plan,
                               const zfg_usage *usage, uint32_t id, uint32_t queue)
{
    zfg_status status = zfg_push_semaphore(plan, id, ZFG_NIL, state->current_pass,
                                      usage->pass_id, state->current_queue, queue, 0);
    if (status != ZFG_OK) return status;
    uint32_t old_layout = usage->type == ZFG_DISCARD ? ZFG_LAYOUT_UNDEFINED : state->current_layout;
    uint32_t flags = usage->type == ZFG_DISCARD ? ZFG_BARRIER_DISCARD : 0;
    if (state->current_queue == queue && usage->type != ZFG_DISCARD && old_layout == usage->layout &&
        !zfg_hazard(state->current_access, usage->access)) return ZFG_OK;
    return zfg_push_barrier(plan, usage->pass_id, id, ZFG_NIL, old_layout, usage->layout,
                       state->current_access, usage->access, flags,
                       state->current_queue, queue, state->offset);
}

static zfg_status zfg_emit_use(zfg_work *work, zfg_plan *plan,
                               const zfg_resource_desc *resource,
                               const zfg_usage *usage, uint32_t id, uint32_t queue)
{
    zfg_work_resource *state = &work->resources[id];
    zfg_status status = !state->seen ? zfg_first_use(work, plan, resource, usage, id, queue) :
        zfg_next_use(state, plan, usage, id, queue);
    if (status != ZFG_OK) return status;
    state->seen = 1;
    state->current_layout = usage->layout;
    state->current_access = usage->access;
    state->current_queue = queue;
    state->current_pass = usage->pass_id;
    return ZFG_OK;
}

static zfg_status zfg_dependency_waits(const zfg_graph *graph, const zfg_work *work,
                                      zfg_plan *plan, const zfg_scheduled_pass *pass)
{
    for (uint32_t i = 0; i < graph->dependency_count; ++i) {
        zfg_dependency edge = graph->dependencies[i];
        if (edge.after != pass->pass_id || !work->live[edge.before]) continue;
        uint32_t queue = graph->passes[edge.before].desc.queue;
        if (queue == pass->queue) continue;
        /* Resource and alias waits already order the same pair of passes. */
        size_t j = pass->first_wait;
        while (j < plan->semaphore_count && plan->semaphores[j].signal_pass != edge.before) ++j;
        if (j != plan->semaphore_count) continue;
        zfg_status status = zfg_push_semaphore(plan, ZFG_NIL, ZFG_NIL, edge.before,
                                               edge.after, queue, pass->queue, 0);
        if (status != ZFG_OK) return status;
    }
    return ZFG_OK;
}

zfg_status zfg_synchronize(const zfg_graph *graph, zfg_work *work, zfg_plan *plan)
{
    for (uint32_t i = 0; i < graph->resource_capacity; ++i) {
        zfg_work_resource *state = &work->resources[i];
        state->current_layout = graph->resources[i].desc.initial_layout;
        state->current_access = graph->resources[i].desc.initial_access;
        state->current_queue = state->current_pass = ZFG_NIL;
    }
    for (size_t position = 0; position < plan->pass_count; ++position) {
        zfg_scheduled_pass *pass = &plan->passes[position];
        pass->first_barrier = plan->barrier_count;
        pass->first_wait = plan->semaphore_count;
        for (uint32_t id = 0; id < graph->resource_capacity; ++id) {
            const zfg_usage *usage = zfg_usage_find(graph, pass->pass_id, id);
            if (usage == NULL) continue;
            zfg_status status = zfg_emit_use(work, plan, &graph->resources[id].desc,
                                             usage, id, pass->queue);
            if (status != ZFG_OK) return status;
        }
        zfg_status status = zfg_dependency_waits(graph, work, plan, pass);
        if (status != ZFG_OK) return status;
        pass->barrier_count = plan->barrier_count - pass->first_barrier;
        pass->wait_count = plan->semaphore_count - pass->first_wait;
    }
    return ZFG_OK;
}

static void zfg_hash_byte(uint64_t *hash, uint8_t byte)
{
    *hash = (*hash ^ byte) * UINT64_C(1099511628211);
}

static void zfg_hash_u32(uint64_t *hash, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) zfg_hash_byte(hash, (uint8_t)(value >> (8u * i)));
}

static void zfg_hash_u64(uint64_t *hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) zfg_hash_byte(hash, (uint8_t)(value >> (8u * i)));
}

static void zfg_hash_barriers(uint64_t *hash, const zfg_plan *plan)
{
    for (size_t i = 0; i < plan->barrier_count; ++i) {
        const zfg_barrier *b = &plan->barriers[i];
        zfg_hash_u32(hash, b->pass_id);
        zfg_hash_u32(hash, b->resource_id);
        zfg_hash_u32(hash, b->previous_resource);
        zfg_hash_u32(hash, b->old_layout);
        zfg_hash_u32(hash, b->new_layout);
        zfg_hash_u32(hash, b->src_access);
        zfg_hash_u32(hash, b->dst_access);
        zfg_hash_u32(hash, b->src_queue);
        zfg_hash_u32(hash, b->dst_queue);
        zfg_hash_u32(hash, b->flags);
        zfg_hash_u64(hash, b->offset);
    }
}

static void zfg_hash_semaphores(uint64_t *hash, const zfg_plan *plan)
{
    for (size_t i = 0; i < plan->semaphore_count; ++i) {
        const zfg_semaphore *s = &plan->semaphores[i];
        zfg_hash_u32(hash, s->resource_id);
        zfg_hash_u32(hash, s->previous_resource);
        zfg_hash_u32(hash, s->signal_pass);
        zfg_hash_u32(hash, s->wait_pass);
        zfg_hash_u32(hash, s->signal_queue);
        zfg_hash_u32(hash, s->wait_queue);
        zfg_hash_u32(hash, s->flags);
        zfg_hash_u64(hash, s->value);
    }
}

uint64_t zfg_plan_digest(const zfg_plan *plan)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    zfg_hash_u64(&hash, UINT64_C(0x5a4647504c414e31));
    zfg_hash_u64(&hash, plan->pass_count);
    zfg_hash_u64(&hash, plan->barrier_count);
    zfg_hash_u64(&hash, plan->semaphore_count);
    zfg_hash_u64(&hash, plan->allocation_count);
    for (size_t i = 0; i < plan->pass_count; ++i) {
        const zfg_scheduled_pass *p = &plan->passes[i];
        zfg_hash_u32(&hash, p->pass_id);
        zfg_hash_u32(&hash, p->queue);
        zfg_hash_u64(&hash, p->first_barrier);
        zfg_hash_u64(&hash, p->barrier_count);
        zfg_hash_u64(&hash, p->first_wait);
        zfg_hash_u64(&hash, p->wait_count);
    }
    zfg_hash_barriers(&hash, plan);
    zfg_hash_semaphores(&hash, plan);
    for (size_t i = 0; i < plan->allocation_count; ++i) {
        const zfg_allocation *a = &plan->allocations[i];
        zfg_hash_u32(&hash, a->resource_id);
        zfg_hash_u32(&hash, a->first_schedule);
        zfg_hash_u32(&hash, a->last_schedule);
        zfg_hash_u64(&hash, a->offset);
        zfg_hash_u64(&hash, a->size);
        zfg_hash_u64(&hash, a->alignment);
    }
    zfg_hash_u64(&hash, plan->naive_bytes);
    zfg_hash_u64(&hash, plan->peak_bytes);
    zfg_hash_u64(&hash, plan->saved_bytes);
    return hash;
}
