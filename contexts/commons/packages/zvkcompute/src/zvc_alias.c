/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvc_internal.h"

static uint64_t alignment(zvc_resource resource)
{
    uint64_t minimum = resource.kind == ZVC_TILED_IMAGE ? 65536u : 256u;
    return resource.alignment > minimum ? resource.alignment : minimum;
}

static bool align_up(uint64_t value, uint64_t align, uint64_t *result)
{
    uint64_t padding = (0u - value) & (align - 1u);
    if (padding > UINT64_MAX - value)
        return false;
    *result = value + padding;
    return true;
}

static bool live_overlap(zvc_allocation a, zvc_allocation b)
{
    return a.first_pass <= b.last_pass && b.first_pass <= a.last_pass;
}

/* Compare the inclusive ranges of memory granules. The caller has already
 * established that the allocations have a nonzero, representable size. */
static bool memory_overlap(zvc_allocation a, zvc_allocation b, uint64_t granularity)
{
    return a.offset / granularity <= (b.offset + b.size - 1u) / granularity &&
           b.offset / granularity <= (a.offset + a.size - 1u) / granularity;
}

static uint64_t granularity(const zvc_graph *g, const zvc_config *config,
                            unsigned a, unsigned b)
{
    return g->resources[a].kind == g->resources[b].kind ? 1 : config->buffer_image_granularity;
}

static void find_lifetimes(const zvc_compile_state *s)
{
    zvc_plan *plan = s->plan;
    for (unsigned r = 0; r < s->graph->resource_count; ++r) {
        zvc_allocation *a = &plan->heap.allocations[r];
        a->first_pass = a->last_pass = ZVC_NONE;
        for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q)
            s->work->last_on_queue[r][q] = ZVC_NONE;
        if (!s->graph->resources[r].transient)
            continue;
        for (uint16_t i = 0; i < plan->count; ++i) {
            uint16_t p = plan->order[i];
            if (!s->work->use_at[r][p])
                continue;
            if (a->first_pass == ZVC_NONE)
                a->first_pass = i;
            a->last_pass = i;
            s->work->last_on_queue[r][s->graph->passes[p].queue] = p;
        }
    }
}

static bool next_offset(const zvc_compile_state *s, unsigned r, uint64_t *candidate)
{
    const zvc_allocation *allocs = s->plan->heap.allocations;
    zvc_allocation a = allocs[r];
    for (unsigned i = 0; i < s->graph->resource_count; ++i) {
        zvc_allocation b = allocs[i];
        if (i == r || !b.size || !live_overlap(a, b))
            continue;
        uint64_t gran = granularity(s->graph, s->config, r, i);
        if (memory_overlap(a, b, gran))
            return align_up(b.offset + b.size, gran, candidate);
    }
    return true;
}

static bool baseline_end(const zvc_graph *g, const zvc_config *cfg, unsigned r,
                         unsigned prev, uint64_t *end)
{
    zvc_resource resource = g->resources[r];
    uint64_t start = *end;
    if (prev != ZVC_NONE && !align_up(start, granularity(g, cfg, r, prev), &start))
        return false;
    if (!align_up(start, alignment(resource), &start) || resource.size > UINT64_MAX - start)
        return false;
    *end = start + resource.size;
    return true;
}

static bool place(const zvc_compile_state *s, unsigned r, unsigned prev)
{
    zvc_alias_heap *heap = &s->plan->heap;
    zvc_resource resource = s->graph->resources[r];
    zvc_allocation *a = &heap->allocations[r];
    a->size = resource.size;
    a->alignment = alignment(resource);
    if (!baseline_end(s->graph, s->config, r, prev, &heap->unaliased_bytes))
        return false;

    uint64_t candidate = 0;
    do {
        if (!align_up(candidate, a->alignment, &a->offset) ||
            a->size > UINT64_MAX - a->offset)
            return false;
        candidate = a->offset;
        if (!next_offset(s, r, &candidate))
            return false;
    } while (a->offset != candidate);
    if (a->offset + a->size > heap->bytes)
        heap->bytes = a->offset + a->size;
    return true;
}

static void order_reuse(const zvc_compile_state *s, unsigned old, uint16_t new_pass)
{
    zvc_queue dst = s->graph->passes[new_pass].queue;
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        uint16_t src = s->work->last_on_queue[old][q];
        if (src == ZVC_NONE)
            continue;
        s->work->edges[new_pass] |= zvc_bit(src);
        if (q == (unsigned)dst)
            s->plan->submissions[new_pass].alias_before = true;
    }
}

static void reuse_dependencies(const zvc_compile_state *s)
{
    const zvc_allocation *allocs = s->plan->heap.allocations;
    for (unsigned r = 0; r < s->graph->resource_count; ++r) {
        zvc_allocation a = allocs[r];
        if (!a.size)
            continue;
        uint16_t pass = s->plan->order[a.first_pass];
        bool reused = false;
        for (unsigned i = 0; i < s->graph->resource_count; ++i) {
            zvc_allocation b = allocs[i];
            uint64_t gran = granularity(s->graph, s->config, r, i);
            if (b.size && b.last_pass < a.first_pass && memory_overlap(a, b, gran)) {
                order_reuse(s, i, pass);
                reused = true;
            }
        }
        if (!reused || s->graph->resources[r].kind != ZVC_TILED_IMAGE)
            continue;
        for (unsigned i = 0; i < s->plan->barrier_count; ++i) {
            zvc_barrier *barrier = &s->plan->barriers[i];
            if (barrier->pass == pass && barrier->resource == r && barrier->kind == ZVC_BEFORE)
                barrier->src_stage = ZVC_ALL_COMMANDS;
        }
    }
}

zvc_result zvc_pack_heap(const zvc_compile_state *s)
{
    find_lifetimes(s);
    unsigned prev = ZVC_NONE;
    for (unsigned p = 0; p < s->plan->count; ++p) {
        for (unsigned r = 0; r < s->graph->resource_count; ++r) {
            if (s->plan->heap.allocations[r].first_pass != p)
                continue;
            if (!place(s, r, prev))
                return ZVC_OVERFLOW;
            prev = r;
        }
    }
    if (s->plan->heap.bytes > s->plan->heap.unaliased_bytes)
        return ZVC_OVERFLOW;
    s->plan->heap.saved_bytes = s->plan->heap.unaliased_bytes - s->plan->heap.bytes;
    reuse_dependencies(s);
    return ZVC_OK;
}

static bool verify_interval(const zvc_graph *g, const unsigned position[ZVC_MAX_PASSES],
                            unsigned r, const zvc_allocation *a)
{
    unsigned first = ZVC_NONE, last = ZVC_NONE;
    for (unsigned i = 0; g->resources[r].transient && i < g->use_count; ++i) {
        zvc_use use = g->uses[i];
        if (use.pass >= g->pass_count || use.resource >= g->resource_count)
            return false;
        unsigned p = position[use.pass];
        if (use.resource != r || p == ZVC_NONE)
            continue;
        if (p < first)
            first = p;
        if (last == ZVC_NONE || p > last)
            last = p;
    }
    return a->first_pass == first && a->last_pass == last;
}

static bool verify_intervals(const zvc_graph *g, const zvc_plan *plan)
{
    unsigned position[ZVC_MAX_PASSES];
    for (unsigned p = 0; p < ZVC_MAX_PASSES; ++p)
        position[p] = ZVC_NONE;
    uint64_t live = 0;
    for (unsigned i = 0; i < plan->count; ++i) {
        unsigned p = plan->order[i];
        if (p >= g->pass_count || position[p] != ZVC_NONE)
            return false;
        position[p] = i;
        live |= zvc_bit(p);
    }
    if (live != plan->live)
        return false;
    for (unsigned r = 0; r < g->resource_count; ++r) {
        if (!verify_interval(g, position, r, &plan->heap.allocations[r]))
            return false;
    }
    return true;
}

static bool verify_placements(const zvc_graph *g, const zvc_plan *plan)
{
    uint64_t peak = 0;
    for (unsigned r = 0; r < g->resource_count; ++r) {
        zvc_allocation a = plan->heap.allocations[r];
        if (a.first_pass == ZVC_NONE) {
            if (a.size || a.alignment || a.offset)
                return false;
            continue;
        }
        if (!a.size || a.size != g->resources[r].size || a.alignment != alignment(g->resources[r]) ||
            !zvc_power_of_two(a.alignment) || a.offset % a.alignment ||
            a.size > UINT64_MAX - a.offset)
            return false;
        if (a.offset + a.size > peak)
            peak = a.offset + a.size;
    }
    return peak == plan->heap.bytes && peak <= plan->heap.unaliased_bytes &&
           plan->heap.saved_bytes == plan->heap.unaliased_bytes - peak;
}

static bool verify_collisions(const zvc_graph *g, const zvc_config *cfg, const zvc_plan *plan)
{
    for (unsigned r = 0; r < g->resource_count; ++r) {
        zvc_allocation a = plan->heap.allocations[r];
        for (unsigned i = 0; i < r; ++i) {
            zvc_allocation b = plan->heap.allocations[i];
            if (a.size && b.size && live_overlap(a, b) &&
                memory_overlap(a, b, granularity(g, cfg, r, i)))
                return false;
        }
    }
    return true;
}

static bool verify_baseline(const zvc_graph *g, const zvc_config *cfg, const zvc_plan *plan)
{
    uint64_t end = 0;
    unsigned prev = ZVC_NONE;
    for (unsigned p = 0; p < plan->count; ++p) {
        for (unsigned r = 0; r < g->resource_count; ++r) {
            if (plan->heap.allocations[r].first_pass != p)
                continue;
            if (!baseline_end(g, cfg, r, prev, &end))
                return false;
            prev = r;
        }
    }
    return end == plan->heap.unaliased_bytes;
}

bool zvc_verify_heap(const zvc_graph *g, const zvc_config *cfg, const zvc_plan *plan)
{
    if (!g || !cfg || !plan || g->resource_count > ZVC_MAX_RESOURCES ||
        g->use_count > ZVC_MAX_USES || g->pass_count > ZVC_MAX_PASSES ||
        plan->count > g->pass_count || !zvc_power_of_two(cfg->buffer_image_granularity))
        return false;
    return verify_intervals(g, plan) && verify_placements(g, plan) &&
           verify_collisions(g, cfg, plan) && verify_baseline(g, cfg, plan);
}

double zvc_savings_percent(const zvc_alias_heap *heap)
{
    if (!heap || !heap->unaliased_bytes)
        return 0;
    return 100.0 * ((double)heap->saved_bytes / (double)heap->unaliased_bytes);
}
