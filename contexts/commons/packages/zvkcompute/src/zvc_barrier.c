/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvc_internal.h"

typedef struct {
    uint16_t first, last;
    uint64_t stages, read, write;
} zvc_scope;

typedef struct {
    uint16_t first, last;
    uint32_t layout, family;
    bool writes, changes_state;
    zvc_scope queue[ZVC_QUEUE_COUNT];
} zvc_epoch;

typedef struct {
    const zvc_compile_state *state;
    uint16_t resource;
    bool emit;
} zvc_resource_scan;

static uint32_t family(const zvc_resource_scan *scan, zvc_queue queue)
{
    const zvc_compile_state *s = scan->state;
    if (s->graph->resources[scan->resource].initial_family == ZVC_FAMILY_IGNORED)
        return ZVC_FAMILY_IGNORED;
    return s->config->family[queue];
}

static void add_to_epoch(const zvc_resource_scan *scan, zvc_epoch *epoch,
                         zvc_queue queue, zvc_use use)
{
    zvc_scope *scope = &epoch->queue[queue];
    if (!scope->stages)
        scope->first = use.pass;
    else
        scan->state->work->ordering[use.pass] |= zvc_bit(scope->last);
    scope->last = use.pass;
    scope->stages |= use.stages;
    scope->read |= use.read;
    scope->write |= use.write;
    epoch->last = use.pass;
}

static zvc_epoch read_epoch(const zvc_resource_scan *scan, uint64_t live, unsigned *cursor)
{
    const zvc_compile_state *s = scan->state;
    const uint16_t *uses = s->work->use_at[scan->resource];
    zvc_epoch epoch = {.first = ZVC_NONE};
    for (; *cursor < s->graph->pass_count; ++*cursor) {
        unsigned p = *cursor;
        if (!uses[p] || !(live & zvc_bit(p)))
            continue;
        zvc_use use = s->graph->uses[uses[p] - 1u];
        zvc_queue queue = s->graph->passes[p].queue;
        uint32_t owner = family(scan, queue);
        if (epoch.first == ZVC_NONE) {
            epoch.first = use.pass;
            epoch.family = owner;
            epoch.layout = use.layout;
            epoch.writes = use.write != 0;
        } else if (epoch.writes || use.write || epoch.layout != use.layout || epoch.family != owner) {
            break;
        }
        add_to_epoch(scan, &epoch, queue, use);
    }
    return epoch;
}

static zvc_result append(const zvc_resource_scan *scan, zvc_barrier barrier)
{
    if (!scan->emit)
        return ZVC_OK;
    zvc_plan *plan = scan->state->plan;
    if (plan->barrier_count == ZVC_MAX_BARRIERS)
        return ZVC_LIMIT;
    barrier.resource = scan->resource;
    plan->barriers[plan->barrier_count++] = barrier;
    return ZVC_OK;
}

static bool join(const zvc_resource_scan *scan, const zvc_epoch *prev, uint16_t dst)
{
    bool remote = false;
    zvc_queue queue = scan->state->graph->passes[dst].queue;
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        if (!prev->queue[q].stages)
            continue;
        uint16_t src = prev->queue[q].last;
        if (src == dst)
            continue;
        scan->state->work->edges[dst] |= zvc_bit(src);
        remote |= q != (unsigned)queue;
    }
    return remote;
}

static void share_transition(const zvc_resource_scan *scan, const zvc_epoch *next)
{
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        const zvc_scope *scope = &next->queue[q];
        if (scope->stages && scope->first != next->first)
            scan->state->work->edges[scope->first] |= zvc_bit(next->first);
    }
}

static zvc_result initial(const zvc_resource_scan *scan, const zvc_epoch *next)
{
    const zvc_resource *r = &scan->state->graph->resources[scan->resource];
    zvc_queue queue = scan->state->graph->passes[next->first].queue;
    const zvc_scope *dst = &next->queue[queue];
    if (scan->emit) {
        bool undefined = r->transient || (r->kind == ZVC_TILED_IMAGE && !r->initial_layout);
        if (undefined && (!dst->write || dst->read))
            return ZVC_UNINITIALIZED;
        if (!r->transient && r->initial_family != next->family)
            return ZVC_INVALID;
    }
    if (r->initial_layout == next->layout)
        return ZVC_OK;
    share_transition(scan, next);
    return append(scan, (zvc_barrier){
        .pass = next->first, .kind = ZVC_BEFORE, .hazards = ZVC_LAYOUT,
        .old_layout = r->initial_layout, .new_layout = next->layout,
        .src_family = ZVC_FAMILY_IGNORED, .dst_family = ZVC_FAMILY_IGNORED,
        .src_stage = r->transient ? 0 : ZVC_ALL_COMMANDS,
        .dst_stage = dst->stages, .dst_access = dst->read | dst->write
    });
}

static unsigned hazards(const zvc_epoch *prev, const zvc_epoch *next)
{
    unsigned result = 0;
    if (prev->layout != next->layout)
        result |= ZVC_LAYOUT;
    if (prev->family != next->family)
        result |= ZVC_OWNERSHIP;
    if (prev->writes) {
        const zvc_scope *dst = next->queue;
        for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
            if (dst[q].read || (dst[q].stages && !next->writes))
                result |= ZVC_RAW;
        }
        if (next->writes)
            result |= ZVC_WAW;
    } else if (next->writes) {
        result |= ZVC_WAR;
    }
    return result;
}

static zvc_result ownership(const zvc_resource_scan *scan, const zvc_epoch *prev,
                            const zvc_epoch *next, unsigned flags)
{
    const zvc_graph *g = scan->state->graph;
    const zvc_scope *src = &prev->queue[g->passes[prev->last].queue];
    const zvc_scope *dst = &next->queue[g->passes[next->first].queue];
    bool remote = join(scan, prev, prev->last);
    scan->state->work->edges[next->first] |= zvc_bit(prev->last);
    share_transition(scan, next);
    zvc_barrier barrier = {
        .pass = prev->last, .kind = ZVC_RELEASE, .hazards = flags,
        .old_layout = prev->layout, .new_layout = next->layout,
        .src_family = prev->family, .dst_family = next->family,
        .src_stage = remote ? ZVC_ALL_COMMANDS : src->stages, .src_access = src->write
    };
    zvc_result result = append(scan, barrier);
    if (result != ZVC_OK)
        return result;
    barrier.pass = next->first;
    barrier.kind = ZVC_ACQUIRE;
    barrier.src_stage = 0;
    barrier.src_access = 0;
    barrier.dst_stage = dst->stages;
    barrier.dst_access = dst->read | dst->write;
    return append(scan, barrier);
}

static zvc_result layout_change(const zvc_resource_scan *scan, const zvc_epoch *prev,
                                const zvc_epoch *next, unsigned flags)
{
    zvc_queue q = scan->state->graph->passes[next->first].queue;
    const zvc_scope *src = &prev->queue[q];
    const zvc_scope *dst = &next->queue[q];
    bool remote = join(scan, prev, next->first);
    share_transition(scan, next);
    return append(scan, (zvc_barrier){
        .pass = next->first, .kind = ZVC_BEFORE, .hazards = flags,
        .old_layout = prev->layout, .new_layout = next->layout,
        .src_family = ZVC_FAMILY_IGNORED, .dst_family = ZVC_FAMILY_IGNORED,
        .src_stage = remote ? ZVC_ALL_COMMANDS : src->stages, .src_access = src->write,
        .dst_stage = dst->stages, .dst_access = dst->read | dst->write
    });
}

static zvc_result memory_hazard(const zvc_resource_scan *scan, const zvc_epoch *prev,
                                const zvc_epoch *next, const zvc_epoch *writer, unsigned q)
{
    const zvc_scope *dst = &next->queue[q];
    const zvc_scope *src = &prev->queue[q];
    bool remote = join(scan, prev, dst->first);
    uint64_t stages = src->stages;
    uint64_t writes = src->write;
    unsigned flags = hazards(prev, next);
    /* The preceding write remains a memory hazard after a read epoch.
     * The reader epoch only made it visible to its read scopes. */
    if (!prev->writes && writer->first != ZVC_NONE) {
        if (!remote) {
            join(scan, writer, dst->first);
            stages |= writer->queue[q].stages;
            writes |= writer->queue[q].write;
        }
        flags |= ZVC_WAW;
        if (dst->read)
            flags |= ZVC_RAW;
    }
    if (!stages)
        return ZVC_OK;
    return append(scan, (zvc_barrier){
        .pass = dst->first, .kind = ZVC_BEFORE, .hazards = flags,
        .old_layout = next->layout, .new_layout = next->layout,
        .src_family = ZVC_FAMILY_IGNORED, .dst_family = ZVC_FAMILY_IGNORED,
        .src_stage = stages, .src_access = writes,
        .dst_stage = dst->stages,
        .dst_access = (writes || (!remote && prev->changes_state)) ? dst->read | dst->write : 0
    });
}

static zvc_result transition(const zvc_resource_scan *scan, const zvc_epoch *prev,
                             const zvc_epoch *next, const zvc_epoch *writer)
{
    if (prev->first == ZVC_NONE)
        return initial(scan, next);
    unsigned flags = hazards(prev, next);
    if (flags & ZVC_OWNERSHIP)
        return ownership(scan, prev, next, flags);
    if (flags & ZVC_LAYOUT)
        return layout_change(scan, prev, next, flags);
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        if (!next->queue[q].stages)
            continue;
        zvc_result result = memory_hazard(scan, prev, next, writer, q);
        if (result != ZVC_OK)
            return result;
    }
    return ZVC_OK;
}

zvc_result zvc_barriers(const zvc_compile_state *s, uint64_t live, bool emit)
{
    for (uint16_t r = 0; r < s->graph->resource_count; ++r) {
        const zvc_resource_scan scan = {s, r, emit};
        zvc_epoch prev = {.first = ZVC_NONE};
        zvc_epoch writer = prev;
        unsigned cursor = 0;
        for (;;) {
            zvc_epoch next = read_epoch(&scan, live, &cursor);
            if (next.first == ZVC_NONE)
                break;
            uint32_t old_layout = prev.first == ZVC_NONE ?
                s->graph->resources[r].initial_layout : prev.layout;
            next.changes_state = old_layout != next.layout ||
                (prev.first != ZVC_NONE && prev.family != next.family);
            zvc_result result = transition(&scan, &prev, &next, &writer);
            if (result != ZVC_OK)
                return result;
            if (next.writes)
                writer = next;
            prev = next;
        }
    }
    return ZVC_OK;
}
