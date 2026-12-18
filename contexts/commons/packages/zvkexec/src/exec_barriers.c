/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zve_internal.h"
#include <string.h>

typedef struct {
    bool has_write;
    uint32_t readers, write_pass, last_pass, access;
    uint64_t stages;
    zve_layout layout;
} zve_track;

bool zve_range_valid(uint32_t begin, uint32_t count, uint32_t total)
{
    return begin <= total && count <= total - begin;
}

static bool valid_accesses(const zve_graph_desc *d, uint32_t pass)
{
    const zve_pass_desc *p = &d->passes[pass];
    for (uint32_t i = 0; i < p->access_count; ++i) {
        const zve_access_desc *a = &d->accesses[p->access_begin + i];
        if (a->resource >= d->resource_count || (uint32_t)a->usage > ZVE_USAGE_PRESENT_SRC)
            return false;
        for (uint32_t j = 0; j < i; ++j)
            if (d->accesses[p->access_begin + j].resource == a->resource)
                return false;
    }
    return true;
}

static bool valid_resources(const zve_graph_desc *d)
{
    uint64_t total = 0;
    for (uint32_t i = 0; i < d->resource_count; ++i) {
        const zve_resource_desc *r = &d->resources[i];
        if (!r->size || r->size > UINT32_MAX - (ZVE_MEMORY_ALIGNMENT - 1) ||
            r->format == ZVE_FORMAT_UNDEFINED || (uint32_t)r->format > ZVE_FORMAT_D32_FLOAT ||
            (uint32_t)r->initial_layout > ZVE_LAYOUT_PRESENT)
            return false;
        total += ((uint64_t)r->size + ZVE_MEMORY_ALIGNMENT - 1) &
                 ~(uint64_t)(ZVE_MEMORY_ALIGNMENT - 1);
    }
    return total <= UINT32_MAX;
}

static bool valid_pass(const zve_graph_desc *d, uint32_t pass)
{
    const zve_pass_desc *p = &d->passes[pass];
    if ((uint32_t)p->kind > ZVE_PASS_PRESENT ||
        (uint32_t)p->color_load_op > ZVE_LOAD_LOAD ||
        (uint32_t)p->depth_load_op > ZVE_LOAD_LOAD ||
        !zve_range_valid(p->access_begin, p->access_count, d->access_count) ||
        !zve_range_valid(p->dependency_begin, p->dependency_count,
                         d->dependency_count) || !valid_accesses(d, pass))
        return false;
    for (uint32_t j = 0; j < p->dependency_count; ++j)
        if (d->dependencies[p->dependency_begin + j] >= d->pass_count)
            return false;
    return true;
}

static bool valid_counts(const zve_graph_desc *d)
{
    return d && d->pass_count <= ZVE_MAX_PASSES &&
           d->resource_count <= ZVE_MAX_RESOURCES && d->access_count <= ZVE_MAX_ACCESSES &&
           d->dependency_count <= ZVE_MAX_DEPENDENCIES;
}

static bool valid_storage(const zve_graph_desc *d)
{
    return (!d->pass_count || d->passes) && (!d->resource_count || d->resources) &&
           (!d->access_count || d->accesses) &&
           (!d->dependency_count || d->dependencies);
}

static bool valid_desc(const zve_graph_desc *d)
{
    if (!valid_counts(d) || !valid_storage(d) || !valid_resources(d))
        return false;
    for (uint32_t i = 0; i < d->pass_count; ++i)
        if (!valid_pass(d, i))
            return false;
    return true;
}

static bool pass_is_root(const zve_graph_desc *d, uint32_t pass)
{
    const zve_pass_desc *p = &d->passes[pass];
    if (p->output)
        return true;
    for (uint32_t i = 0; i < p->access_count; ++i)
        if (d->accesses[p->access_begin + i].usage == ZVE_USAGE_PRESENT_SRC)
            return true;
    return false;
}

static uint32_t prior_writer(const zve_graph_desc *d, uint32_t pass,
                             uint32_t resource)
{
    for (uint32_t q = pass; q;) {
        --q;
        const zve_pass_desc *p = &d->passes[q];
        for (uint32_t i = 0; i < p->access_count; ++i) {
            const zve_access_desc *a = &d->accesses[p->access_begin + i];
            if (a->resource == resource && zve_usage_write(a->usage))
                return q;
        }
    }
    return d->pass_count;
}

static void build_edges(const zve_graph_desc *d,
                        bool edges[ZVE_MAX_PASSES][ZVE_MAX_PASSES])
{
    memset(edges, 0, ZVE_MAX_PASSES * sizeof(*edges));
    for (uint32_t p = 0; p < d->pass_count; ++p) {
        const zve_pass_desc *pass = &d->passes[p];
        for (uint32_t i = 0; i < pass->dependency_count; ++i)
            edges[d->dependencies[pass->dependency_begin + i]][p] = true;
        for (uint32_t i = 0; i < pass->access_count; ++i) {
            const zve_access_desc *a = &d->accesses[pass->access_begin + i];
            if (!zve_usage_read(a->usage))
                continue;
            uint32_t writer = prior_writer(d, p, a->resource);
            if (writer != d->pass_count)
                edges[writer][p] = true;
        }
    }
}

static void mark_needed(const zve_graph_desc *d,
                        const bool edges[ZVE_MAX_PASSES][ZVE_MAX_PASSES],
                        bool needed[ZVE_MAX_PASSES])
{
    uint32_t stack[ZVE_MAX_PASSES];
    uint32_t count = 0;
    memset(needed, 0, ZVE_MAX_PASSES * sizeof(*needed));
    for (uint32_t i = 0; i < d->pass_count; ++i)
        if (pass_is_root(d, i)) {
            needed[i] = true;
            stack[count++] = i;
        }
    while (count) {
        uint32_t p = stack[--count];
        for (uint32_t dep = 0; dep < d->pass_count; ++dep)
            if (edges[dep][p] && !needed[dep]) {
                needed[dep] = true;
                stack[count++] = dep;
            }
    }
}

static uint32_t select_pass(const zve_graph_desc *d, const bool needed[],
                            const bool emitted[], const uint32_t indegree[])
{
    uint32_t best = d->pass_count;
    for (uint32_t i = 0; i < d->pass_count; ++i)
        if (needed[i] && !emitted[i] && !indegree[i]) {
            best = i;
            break;
        }
    return best;
}

static bool topological_order(const zve_graph_desc *d,
                              const bool edges[ZVE_MAX_PASSES][ZVE_MAX_PASSES],
                              const bool needed[], uint32_t order[ZVE_MAX_PASSES],
                              uint32_t *live)
{
    bool emitted[ZVE_MAX_PASSES] = {false};
    uint32_t indegree[ZVE_MAX_PASSES] = {0};
    *live = 0;
    for (uint32_t i = 0; i < d->pass_count; ++i) {
        if (!needed[i])
            continue;
        ++*live;
        for (uint32_t dep = 0; dep < d->pass_count; ++dep)
            if (edges[dep][i])
                ++indegree[i];
    }
    for (uint32_t n = 0; n < *live; ++n) {
        uint32_t selected = select_pass(d, needed, emitted, indegree);
        if (selected == d->pass_count)
            return false;
        order[n] = selected;
        emitted[selected] = true;
        for (uint32_t p = 0; p < d->pass_count; ++p)
            if (needed[p] && edges[selected][p])
                --indegree[p];
    }
    return true;
}

static bool copy_live(zve_graph *out, const zve_graph_desc *d,
                      const uint32_t order[ZVE_MAX_PASSES], uint32_t live)
{
    out->pass_count = live;
    out->resource_count = d->resource_count;
    for (uint32_t i = 0; i < d->resource_count; ++i) {
        out->resources[i].size = d->resources[i].size;
        out->resources[i].format = d->resources[i].format;
        out->resources[i].initial_layout = d->resources[i].initial_layout;
        out->resources[i].transient = d->resources[i].transient;
        out->resources[i].first_pass = UINT32_MAX;
        out->resources[i].last_pass = UINT32_MAX;
    }
    for (uint32_t p = 0; p < live; ++p) {
        const zve_pass_desc *src = &d->passes[order[p]];
        if (src->access_count > ZVE_MAX_ACCESSES - out->access_count)
            return false;
        out->passes[p].kind = src->kind;
        out->passes[p].source_pass = order[p];
        out->passes[p].color_load_op = src->color_load_op;
        out->passes[p].depth_load_op = src->depth_load_op;
        out->passes[p].access_begin = out->access_count;
        out->passes[p].access_count = src->access_count;
        for (uint32_t i = 0; i < src->access_count; ++i) {
            zve_access_desc a = d->accesses[src->access_begin + i];
            uint32_t n = out->access_count++;
            out->accesses[n].resource = a.resource;
            out->accesses[n].usage = a.usage;
            zve_graph_resource *r = &out->resources[a.resource];
            if (r->first_pass == UINT32_MAX)
                r->first_pass = p;
            r->last_pass = p;
        }
    }
    return true;
}

static bool emit_barrier(zve_graph *g, uint32_t pass, uint32_t resource,
                         zve_usage usage, uint32_t hazards, zve_track *t)
{
    if (g->barrier_count == ZVE_MAX_BARRIERS)
        return false;
    zve_barrier *b = &g->barriers[g->barrier_count++];
    bool prior = t->has_write || t->readers;
    b->pass = pass;
    b->source_pass = t->has_write ? t->write_pass : (prior ? t->last_pass : pass);
    b->resource = resource;
    b->hazards = hazards;
    b->source_access = prior ? t->access : 0;
    b->source_stages = prior ? t->stages : 0;
    b->destination_access = zve_usage_access(usage);
    b->destination_stages = zve_pass_stage(g->passes[pass].kind);
    b->old_layout = t->layout;
    b->new_layout = zve_usage_layout(usage);
    return true;
}

static bool apply_usage(zve_graph *g, uint32_t pass, uint32_t resource,
                        zve_usage usage, zve_track *t)
{
    bool read = zve_usage_read(usage);
    bool write = zve_usage_write(usage);
    uint32_t hazards = 0;
    if (read && t->has_write)
        hazards |= ZVE_HAZARD_RAW;
    if (write && t->readers)
        hazards |= ZVE_HAZARD_WAR;
    if (write && t->has_write)
        hazards |= ZVE_HAZARD_WAW;
    if (hazards || t->layout != zve_usage_layout(usage))
        if (!emit_barrier(g, pass, resource, usage, hazards, t))
            return false;
    if (read && t->has_write) {
        t->has_write = false;
        t->readers = 0;
        t->access = 0;
        t->stages = 0;
    }
    if (write) {
        t->has_write = true;
        t->write_pass = pass;
        t->readers = 0;
        t->access = zve_usage_access(usage);
        t->stages = zve_pass_stage(g->passes[pass].kind);
    } else {
        t->readers |= 1u << pass;
        t->access |= zve_usage_access(usage);
        t->stages |= zve_pass_stage(g->passes[pass].kind);
    }
    t->last_pass = pass;
    t->layout = zve_usage_layout(usage);
    return true;
}

static bool compile_resource(zve_graph *g, const zve_graph_desc *d, uint32_t r)
{
    zve_track t = {.layout = d->resources[r].initial_layout};
    for (uint32_t p = 0; p < g->pass_count; ++p) {
        const zve_compiled_pass *pass = &g->passes[p];
        for (uint32_t i = 0; i < pass->access_count; ++i) {
            const zve_access_record *a = &g->accesses[pass->access_begin + i];
            if (a->resource == r && !apply_usage(g, p, r, a->usage, &t))
                return false;
        }
    }
    return true;
}

static void sort_barriers(zve_graph *g)
{
    for (uint32_t i = 1; i < g->barrier_count; ++i) {
        zve_barrier value = g->barriers[i];
        uint32_t j = i;
        while (j && (g->barriers[j - 1].pass > value.pass ||
               (g->barriers[j - 1].pass == value.pass &&
                g->barriers[j - 1].resource > value.resource))) {
            g->barriers[j] = g->barriers[j - 1];
            --j;
        }
        g->barriers[j] = value;
    }
}

static uint32_t aligned(uint32_t size)
{
    return (size + ZVE_MEMORY_ALIGNMENT - 1) & ~(ZVE_MEMORY_ALIGNMENT - 1u);
}

static bool next_conflict(const zve_graph *g, uint32_t r, uint32_t candidate,
                          const bool assigned[], uint32_t *next)
{
    const zve_graph_resource *a = &g->resources[r];
    for (uint32_t i = 0; i < g->resource_count; ++i) {
        if (!assigned[i] || i == r)
            continue;
        const zve_graph_resource *b = &g->resources[i];
        uint32_t first = b->transient ? b->first_pass : 0;
        uint32_t last = b->transient ? b->last_pass : g->pass_count - 1;
        if (a->last_pass < first || last < a->first_pass)
            continue;
        if (candidate < b->memory_offset + aligned(b->size) &&
            b->memory_offset < candidate + aligned(a->size)) {
            *next = b->memory_offset + aligned(b->size);
            return true;
        }
    }
    return false;
}

static bool place_memory(zve_graph *g)
{
    bool assigned[ZVE_MAX_RESOURCES] = {false};
    uint32_t cursor = 0;
    for (uint32_t i = 0; i < g->resource_count; ++i) {
        zve_graph_resource *r = &g->resources[i];
        if (r->first_pass != UINT32_MAX && !r->transient) {
            r->memory_offset = cursor;
            cursor += aligned(r->size);
            assigned[i] = true;
        }
    }
    for (uint32_t n = 0; n < g->resource_count; ++n) {
        zve_graph_resource *r = &g->resources[n];
        if (r->first_pass == UINT32_MAX || !r->transient)
            continue;
        uint32_t candidate = 0, next = 0;
        while (next_conflict(g, n, candidate, assigned, &next))
            candidate = next;
        r->memory_offset = candidate;
        assigned[n] = true;
        if (candidate + aligned(r->size) > g->memory_size)
            g->memory_size = candidate + aligned(r->size);
    }
    for (uint32_t i = 0; i < g->resource_count; ++i)
        if (assigned[i] && !g->resources[i].transient &&
            g->resources[i].memory_offset + aligned(g->resources[i].size) > g->memory_size)
            g->memory_size = g->resources[i].memory_offset + aligned(g->resources[i].size);
    return cursor <= UINT32_MAX;
}

bool zve_graph_compile(zve_graph *out, const zve_graph_desc *desc)
{
    bool needed[ZVE_MAX_PASSES];
    bool edges[ZVE_MAX_PASSES][ZVE_MAX_PASSES];
    uint32_t order[ZVE_MAX_PASSES], live = 0;
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!valid_desc(desc))
        return false;
    build_edges(desc, edges);
    mark_needed(desc, edges, needed);
    if (!topological_order(desc, edges, needed, order, &live))
        return false;
    if (!copy_live(out, desc, order, live)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    for (uint32_t r = 0; r < desc->resource_count; ++r)
        if (!compile_resource(out, desc, r)) {
            memset(out, 0, sizeof(*out));
            return false;
        }
    sort_barriers(out);
    if (!place_memory(out))
        memset(out, 0, sizeof(*out));
    return out->pass_count || live == 0;
}
