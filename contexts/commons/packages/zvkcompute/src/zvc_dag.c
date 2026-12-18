/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvc_internal.h"

#include <string.h>

static bool graph_bounds(const zvc_graph *g)
{
    return g && g->pass_count <= ZVC_MAX_PASSES &&
           g->resource_count <= ZVC_MAX_RESOURCES && g->use_count <= ZVC_MAX_USES;
}

static bool valid_pass(zvc_pass pass)
{
    return (unsigned)pass.queue < ZVC_QUEUE_COUNT;
}

static bool valid_resource(zvc_resource resource)
{
    if (resource.kind != ZVC_BUFFER && resource.kind != ZVC_TILED_IMAGE)
        return false;
    if (resource.kind == ZVC_BUFFER && resource.initial_layout)
        return false;
    if (!resource.transient)
        return true;
    return resource.size && zvc_power_of_two(resource.alignment) &&
           !resource.initial_layout && !resource.sink;
}

static bool valid_use(const zvc_graph *g, zvc_use use)
{
    if (use.pass >= g->pass_count || use.resource >= g->resource_count || !use.stages)
        return false;
    if (g->resources[use.resource].kind == ZVC_BUFFER)
        return !use.layout && (use.read || use.write);
    if (use.layout == ZVC_LAYOUT_PRESENT)
        return !g->resources[use.resource].transient && !use.read && !use.write;
    return use.layout && (use.read || use.write);
}

void zvc_graph_init(zvc_graph *g)
{
    if (g)
        *g = (zvc_graph){0};
}

static zvc_result append_slot(const zvc_graph *g, bool valid, void *items,
                              uint16_t *count, uint16_t limit, size_t stride,
                              const void *item, uint16_t *id)
{
    if (!graph_bounds(g) || !valid)
        return ZVC_INVALID;
    if (*count == limit)
        return ZVC_LIMIT;
    if (id)
        *id = *count;
    memcpy((uint8_t *)items + (size_t)(*count)++ * stride, item, stride);
    return ZVC_OK;
}

zvc_result zvc_add_pass(zvc_graph *g, zvc_pass pass, uint16_t *id)
{
    return append_slot(g, valid_pass(pass), g ? g->passes : nullptr,
                       g ? &g->pass_count : nullptr, ZVC_MAX_PASSES,
                       sizeof pass, &pass, id);
}

zvc_result zvc_add_resource(zvc_graph *g, zvc_resource resource, uint16_t *id)
{
    return append_slot(g, valid_resource(resource), g ? g->resources : nullptr,
                       g ? &g->resource_count : nullptr, ZVC_MAX_RESOURCES,
                       sizeof resource, &resource, id);
}

zvc_result zvc_add_use(zvc_graph *g, zvc_use use)
{
    if (!graph_bounds(g) || !valid_use(g, use))
        return ZVC_INVALID;
    if (g->use_count == ZVC_MAX_USES)
        return ZVC_LIMIT;
    for (unsigned i = 0; i < g->use_count; ++i) {
        if (g->uses[i].pass == use.pass && g->uses[i].resource == use.resource)
            return ZVC_INVALID;
    }
    g->uses[g->use_count++] = use;
    return ZVC_OK;
}

zvc_result zvc_require(zvc_graph *g, uint16_t pass, uint16_t predecessor)
{
    if (!graph_bounds(g) || pass >= g->pass_count || predecessor >= g->pass_count)
        return ZVC_INVALID;
    if (pass == predecessor)
        return ZVC_CYCLE;
    g->requires[pass] |= zvc_bit(predecessor);
    return ZVC_OK;
}

static uint64_t pass_mask(const zvc_graph *g)
{
    return g->pass_count == ZVC_MAX_PASSES ? UINT64_MAX : zvc_bit(g->pass_count) - 1;
}

static bool index_graph(const zvc_compile_state *s, uint64_t all)
{
    const zvc_graph *g = s->graph;
    memset(s->work->use_at, 0, sizeof s->work->use_at);
    for (unsigned i = 0; i < g->pass_count; ++i) {
        if (!valid_pass(g->passes[i]) || (g->requires[i] & ~all))
            return false;
    }
    for (unsigned i = 0; i < g->resource_count; ++i) {
        if (!valid_resource(g->resources[i]))
            return false;
    }
    for (unsigned i = 0; i < g->use_count; ++i) {
        zvc_use use = g->uses[i];
        if (!valid_use(g, use) || s->work->use_at[use.resource][use.pass])
            return false;
        s->work->use_at[use.resource][use.pass] = (uint16_t)(i + 1);
    }
    return true;
}

static uint64_t cull(const zvc_compile_state *s)
{
    const zvc_graph *g = s->graph;
    uint64_t needed[ZVC_MAX_PASSES];
    memcpy(needed, g->requires, sizeof needed);
    uint64_t live = 0;
    for (unsigned p = 0; p < g->pass_count; ++p) {
        if (g->passes[p].sink)
            live |= zvc_bit(p);
    }
    for (unsigned r = 0; r < g->resource_count; ++r) {
        uint64_t writer = 0;
        for (unsigned p = 0; p < g->pass_count; ++p) {
            unsigned index = s->work->use_at[r][p];
            if (!index)
                continue;
            zvc_use use = g->uses[index - 1];
            if (use.read || use.layout == ZVC_LAYOUT_PRESENT)
                needed[p] |= writer;
            if (use.write)
                writer = zvc_bit(p);
            if (use.layout == ZVC_LAYOUT_PRESENT)
                live |= zvc_bit(p);
        }
        if (g->resources[r].sink)
            live |= writer;
    }
    uint64_t scanned = 0;
    while (scanned != live) {
        uint64_t frontier = live & ~scanned;
        scanned = live;
        for (unsigned p = 0; p < g->pass_count; ++p) {
            if (frontier & zvc_bit(p))
                live |= needed[p];
        }
    }
    return live;
}

static bool schedule(const zvc_compile_state *s, uint64_t pending, bool emit)
{
    unsigned count = 0;
    while (pending) {
        uint64_t ready = 0;
        for (unsigned p = 0; p < s->graph->pass_count; ++p) {
            uint64_t prereqs = s->work->edges[p] | s->work->ordering[p];
            if (!(pending & zvc_bit(p)) || (prereqs & pending))
                continue;
            ready |= zvc_bit(p);
            if (emit)
                s->plan->order[count++] = (uint16_t)p;
        }
        if (!ready)
            return false;
        pending &= ~ready;
    }
    if (emit)
        s->plan->count = (uint16_t)count;
    return true;
}

static void explicit_barriers(const zvc_compile_state *s, unsigned pass)
{
    const zvc_graph *g = s->graph;
    for (unsigned src = 0; src < g->pass_count; ++src) {
        if ((g->requires[pass] & zvc_bit(src)) && g->passes[src].queue == g->passes[pass].queue)
            s->plan->submissions[pass].execution_before = true;
    }
}

/* Frontier already covered by earlier waits on each destination queue.
 * available[p] also describes the upstream timeline prefixes a signal at p
 * will make available to a third queue. */
typedef struct {
    unsigned serial[ZVC_QUEUE_COUNT];
    unsigned available[ZVC_MAX_PASSES][ZVC_QUEUE_COUNT];
    unsigned seen[ZVC_QUEUE_COUNT][ZVC_QUEUE_COUNT];
} zvc_timelines;

static bool covered(const zvc_timelines *timeline, const unsigned latest[ZVC_QUEUE_COUNT],
                    unsigned queue)
{
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        if (q != queue && latest[q] != ZVC_NONE &&
            timeline->available[latest[q]][queue] >= timeline->available[latest[queue]][queue])
            return true;
    }
    return false;
}

static void wait_for(const zvc_compile_state *s, zvc_timelines *timeline,
                     unsigned pass, const unsigned latest[ZVC_QUEUE_COUNT])
{
    zvc_queue dst = s->graph->passes[pass].queue;
    unsigned *seen = timeline->seen[dst];
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        if (latest[q] == ZVC_NONE)
            continue;
        const unsigned *other = timeline->available[latest[q]];
        if (other[q] <= seen[q] || covered(timeline, latest, q))
            continue;
        uint64_t value = s->config->timeline_base[q] + other[q];
        s->plan->submissions[pass].wait[q] = value;
        s->plan->submissions[latest[q]].signal = value;
        for (unsigned upstream = 0; upstream < ZVC_QUEUE_COUNT; ++upstream) {
            if (other[upstream] > seen[upstream])
                seen[upstream] = other[upstream];
        }
    }
}

static zvc_result build_submissions(const zvc_compile_state *s)
{
    zvc_timelines timeline = {0};
    zvc_plan *plan = s->plan;
    for (unsigned i = 0; i < plan->count; ++i) {
        unsigned p = plan->order[i];
        zvc_queue dst = s->graph->passes[p].queue;
        unsigned latest[ZVC_QUEUE_COUNT] = {ZVC_NONE, ZVC_NONE, ZVC_NONE};
        unsigned wave = 0;
        for (unsigned j = 0; j < i; ++j) {
            unsigned src = plan->order[j];
            bool dependency = (s->work->edges[p] & zvc_bit(src)) != 0;
            if (!dependency && !(s->work->ordering[p] & zvc_bit(src)))
                continue;
            unsigned next = plan->submissions[src].wave + (unsigned)dependency;
            if (next > wave)
                wave = next;
            zvc_queue q = s->graph->passes[src].queue;
            if (dependency && q != dst)
                latest[q] = src;
        }
        plan->submissions[p].wave = (uint16_t)wave;
        if (wave >= plan->wave_count)
            plan->wave_count = (uint16_t)(wave + 1);
        explicit_barriers(s, p);
        if (s->config->timeline_base[dst] == UINT64_MAX - timeline.serial[dst])
            return ZVC_OVERFLOW;
        wait_for(s, &timeline, p, latest);
        timeline.seen[dst][dst] = ++timeline.serial[dst];
        memcpy(timeline.available[p], timeline.seen[dst], sizeof timeline.seen[dst]);
    }
    return ZVC_OK;
}

static zvc_result compile(const zvc_compile_state *s)
{
    uint64_t all = pass_mask(s->graph);
    if (!index_graph(s, all))
        return ZVC_INVALID;
    memset(s->work->ordering, 0, sizeof s->work->ordering);
    memcpy(s->work->edges, s->graph->requires, sizeof s->work->edges);
    zvc_result result = zvc_barriers(s, all, false);
    if (result != ZVC_OK)
        return result;
    if (!schedule(s, all, false))
        return ZVC_CYCLE;
    s->plan->live = cull(s);
    memset(s->work->ordering, 0, sizeof s->work->ordering);
    memcpy(s->work->edges, s->graph->requires, sizeof s->work->edges);
    result = zvc_barriers(s, s->plan->live, true);
    if (result != ZVC_OK)
        return result;
    if (!schedule(s, s->plan->live, true))
        return ZVC_CYCLE;
    result = zvc_pack_heap(s);
    if (result != ZVC_OK)
        return result;
    return build_submissions(s);
}

zvc_result zvc_compile(const zvc_graph *g, const zvc_config *config,
                       zvc_workspace *work, zvc_plan *plan)
{
    if (!plan)
        return ZVC_INVALID;
    memset(plan, 0, sizeof *plan);
    if (!graph_bounds(g) || !config || !work || !zvc_power_of_two(config->buffer_image_granularity))
        return ZVC_INVALID;
    for (unsigned q = 0; q < ZVC_QUEUE_COUNT; ++q) {
        if (config->family[q] >= UINT32_MAX - 2u)
            return ZVC_INVALID;
    }
    const zvc_compile_state state = {g, config, work, plan};
    zvc_result result = compile(&state);
    if (result != ZVC_OK)
        memset(plan, 0, sizeof *plan);
    return result;
}
