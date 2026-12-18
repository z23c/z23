/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zshader/zshader.h"
#include <string.h>

static uint64_t pass_bit(unsigned pass)
{
    return UINT64_C(1) << pass;
}

static bool valid_counts(const struct zrg_graph *g)
{
    return g && g->pass_count <= ZRG_MAX_PASSES &&
           g->resource_count <= ZRG_MAX_RESOURCES;
}

static bool valid_pass_kind(enum zrg_pass_kind kind)
{
    return kind == ZRG_GRAPHICS || kind == ZRG_COMPUTE || kind == ZRG_TRANSFER;
}

static bool valid_resource_kind(enum zrg_resource_kind kind)
{
    return kind == ZRG_BUFFER || kind == ZRG_IMAGE;
}

static bool valid_access(enum zrg_resource_kind kind, enum zrg_access access)
{
    switch (access) {
    case ZRG_READ_SHADER:
    case ZRG_WRITE_STORAGE:
    case ZRG_TRANSFER_SRC:
    case ZRG_TRANSFER_DST:
        return true;
    case ZRG_COLOR_ATTACHMENT:
    case ZRG_DEPTH_ATTACHMENT:
        return kind == ZRG_IMAGE;
    default:
        return false;
    }
}

static bool writes(unsigned access)
{
    return (access & (ZRG_WRITE_STORAGE | ZRG_COLOR_ATTACHMENT |
                      ZRG_DEPTH_ATTACHMENT | ZRG_TRANSFER_DST)) != 0;
}

int zrg_add_resource(struct zrg_graph *g, enum zrg_resource_kind kind,
                     bool external)
{
    if (!valid_counts(g) || g->resource_count == ZRG_MAX_RESOURCES ||
        !valid_resource_kind(kind))
        return ZRG_UNUSED;
    unsigned id = g->resource_count++;
    g->resources[id] = (struct zrg_resource){kind, external, ZRG_UNUSED, ZRG_UNUSED};
    g->compiled = false;
    return (int)id;
}

int zrg_add_pass(struct zrg_graph *g, enum zrg_pass_kind kind)
{
    if (!valid_counts(g) || g->pass_count == ZRG_MAX_PASSES || !valid_pass_kind(kind))
        return ZRG_UNUSED;
    unsigned id = g->pass_count++;
    g->passes[id] = (struct zrg_pass){.kind = kind};
    g->compiled = false;
    return (int)id;
}

bool zrg_use(struct zrg_graph *g, unsigned pass, unsigned resource,
             enum zrg_access access)
{
    if (!valid_counts(g) || pass >= g->pass_count || resource >= g->resource_count ||
        !valid_access(g->resources[resource].kind, access))
        return false;
    uint8_t *use = &g->passes[pass].access[resource];
    if (*use && *use != access)
        return false;
    *use = (uint8_t)access;
    g->compiled = false;
    return true;
}

bool zrg_depend(struct zrg_graph *g, unsigned before, unsigned after)
{
    if (!valid_counts(g) || before >= g->pass_count || after >= g->pass_count ||
        before == after)
        return false;
    g->passes[after].predecessors |= pass_bit(before);
    g->compiled = false;
    return true;
}

static uint64_t first_writer(const struct zrg_graph *g, unsigned resource)
{
    if (!g->resources[resource].external)
        for (unsigned p = 0; p < g->pass_count; ++p)
            if (writes(g->passes[p].access[resource]))
                return pass_bit(p);
    return 0;
}

static bool resource_edges(const struct zrg_graph *g, unsigned resource,
                           uint64_t *edges)
{
    uint64_t initial = first_writer(g, resource);
    uint64_t writer = initial;
    uint64_t readers = 0;
    for (unsigned p = 0; p < g->pass_count; ++p) {
        unsigned access = g->passes[p].access[resource];
        uint64_t bit = pass_bit(p);
        if (!access)
            continue;
        if (!valid_access(g->resources[resource].kind, (enum zrg_access)access))
            return false;
        if (bit == initial)
            continue;
        edges[p] |= writer;
        if (writes(access)) {
            edges[p] |= readers;
            writer = bit;
            readers = 0;
        } else {
            if (!writer && !g->resources[resource].external)
                return false;
            readers |= bit;
        }
    }
    return true;
}

static bool topo_sort(const struct zrg_graph *g, const uint64_t *edges,
                      unsigned *order)
{
    uint64_t done = 0;
    for (unsigned i = 0; i < g->pass_count; ++i) {
        unsigned p = 0;
        while (p < g->pass_count && ((done & pass_bit(p)) || (edges[p] & ~done)))
            ++p;
        if (p == g->pass_count)
            return false;
        order[i] = p;
        done |= pass_bit(p);
    }
    return true;
}

struct access_state {
    unsigned writer, readers, last;
};

static unsigned barrier_source(struct access_state *state, unsigned access,
                               enum zrg_resource_kind kind)
{
    unsigned src = 0;
    if (kind == ZRG_IMAGE && state->last != access)
        src = state->last;
    if (writes(access)) {
        if (!src)
            src = state->readers ? state->readers : state->writer;
        state->writer = access;
        state->readers = 0;
    } else {
        if (!src && !(state->readers & access) && kind == ZRG_BUFFER)
            src = state->writer;
        state->readers |= access;
    }
    state->last = access;
    return src;
}

static void build_barriers(struct zrg_graph *g)
{
    struct access_state states[ZRG_MAX_RESOURCES] = {0};
    for (unsigned i = 0; i < g->pass_count; ++i) {
        unsigned p = g->order[i];
        for (unsigned r = 0; r < g->resource_count; ++r) {
            unsigned access = g->passes[p].access[r];
            if (!access)
                continue;
            struct zrg_resource *resource = &g->resources[r];
            if (resource->first_pass == ZRG_UNUSED)
                resource->first_pass = (int)i;
            resource->last_pass = (int)i;
            unsigned src = barrier_source(&states[r], access, resource->kind);
            if (src)
                g->barriers[g->barrier_count++] = (struct zrg_barrier){p, r, src, access};
        }
    }
}

static bool graph_edges(const struct zrg_graph *g, uint64_t *edges)
{
    uint64_t valid = g->pass_count == ZRG_MAX_PASSES ?
                     UINT64_MAX : pass_bit(g->pass_count) - 1;
    for (unsigned p = 0; p < g->pass_count; ++p) {
        if (!valid_pass_kind(g->passes[p].kind) || (g->passes[p].predecessors & ~valid))
            return false;
        edges[p] = g->passes[p].predecessors;
    }
    for (unsigned r = 0; r < g->resource_count; ++r)
        if (!valid_resource_kind(g->resources[r].kind) || !resource_edges(g, r, edges))
            return false;
    return true;
}

bool zrg_compile(struct zrg_graph *g)
{
    if (!g)
        return false;
    g->compiled = false;
    g->barrier_count = 0;
    memset(g->order, 0, sizeof(g->order));
    if (!valid_counts(g))
        return false;
    for (unsigned r = 0; r < g->resource_count; ++r) {
        g->resources[r].first_pass = ZRG_UNUSED;
        g->resources[r].last_pass = ZRG_UNUSED;
    }
    uint64_t edges[ZRG_MAX_PASSES];
    unsigned order[ZRG_MAX_PASSES];
    if (!graph_edges(g, edges) || !topo_sort(g, edges, order))
        return false;
    memcpy(g->order, order, g->pass_count * sizeof(*order));
    build_barriers(g);
    g->compiled = true;
    return true;
}

static bool transient_used(const struct zrg_resource *resource)
{
    return !resource->external && resource->first_pass != ZRG_UNUSED;
}

bool zrg_can_alias(const struct zrg_graph *g, unsigned a, unsigned b)
{
    if (!valid_counts(g) || !g->compiled || a >= g->resource_count || b >= g->resource_count)
        return false;
    const struct zrg_resource *x = &g->resources[a];
    const struct zrg_resource *y = &g->resources[b];
    return transient_used(x) && transient_used(y) && x->kind == y->kind &&
           (x->last_pass < y->first_pass || y->last_pass < x->first_pass);
}
