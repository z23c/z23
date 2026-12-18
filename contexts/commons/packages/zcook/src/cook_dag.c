/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Asset dependency DAG, transitive invalidation and the wave planner.
 */
#include "zcook_internal.h"
#include <string.h>

void zcook_dag_init(struct zcook_dag *dag)
{
    if (dag)
        memset(dag, 0, sizeof *dag);
}

/* First index whose id is not below the wanted one. */
static uint32_t lower_bound(const struct zcook_dag *dag, uint32_t id)
{
    uint32_t lo = 0, hi = dag->node_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (dag->nodes[mid].id < id)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

uint32_t zcook_dag_index(const struct zcook_dag *dag, uint32_t id)
{
    uint32_t i = lower_bound(dag, id);
    return i < dag->node_count && dag->nodes[i].id == id ? i : dag->node_count;
}

const struct zcook_node *zcook_dag_find(const struct zcook_dag *dag, uint32_t id)
{
    if (!dag)
        return nullptr;
    uint32_t i = zcook_dag_index(dag, id);
    return i < dag->node_count ? &dag->nodes[i] : nullptr;
}

/* Insertion sort into out; false on a zero or repeated id. */
static bool sorted_deps(uint32_t *out, const uint32_t *deps, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t id = deps[i], j = i;
        while (j && out[j - 1] > id) {
            out[j] = out[j - 1];
            --j;
        }
        if (!id || (j && out[j - 1] == id))
            return false;
        out[j] = id;
    }
    return true;
}

static enum zcook_status check_add(const struct zcook_dag *dag, uint32_t id,
                                   enum zcook_kind kind, uint32_t dep_count)
{
    if (!id || kind < ZCOOK_KIND_MESH || kind > ZCOOK_KIND_SCENE ||
        dep_count > ZCOOK_MAX_NODE_DEPS)
        return ZCOOK_ERR_ARG;
    if (zcook_dag_index(dag, id) < dag->node_count)
        return ZCOOK_ERR_DUPLICATE;
    if (dag->node_count >= ZCOOK_MAX_NODES || dep_count > ZCOOK_MAX_EDGES - dag->edge_count)
        return ZCOOK_ERR_FULL;
    return ZCOOK_OK;
}

enum zcook_status zcook_dag_add(struct zcook_dag *dag, uint32_t id, enum zcook_kind kind,
                                const struct zcook_hash *source_hash,
                                const uint32_t *deps, uint32_t dep_count)
{
    if (!dag || !source_hash || (dep_count && !deps))
        return ZCOOK_ERR_ARG;
    enum zcook_status status = check_add(dag, id, kind, dep_count);
    if (status != ZCOOK_OK)
        return status;
    uint32_t sorted[ZCOOK_MAX_NODE_DEPS];
    if (!sorted_deps(sorted, deps, dep_count))
        return ZCOOK_ERR_ARG;
    /* source_hash may point into the node table that is shifted below. */
    const struct zcook_hash source = *source_hash;
    uint32_t at = lower_bound(dag, id);
    memmove(&dag->nodes[at + 1], &dag->nodes[at],
            (dag->node_count - at) * sizeof dag->nodes[0]);
    struct zcook_node *node = &dag->nodes[at];
    memset(node, 0, sizeof *node);
    node->id = id;
    node->kind = kind;
    node->source_hash = source;
    node->first_dep = dag->edge_count;
    node->dep_count = dep_count;
    node->dirty = true;
    if (dep_count)
        memcpy(&dag->edges[dag->edge_count], sorted, dep_count * sizeof sorted[0]);
    dag->edge_count += dep_count;
    ++dag->node_count;
    return ZCOOK_OK;
}

static bool any_marked(const struct zcook_dag *dag, const struct zcook_node *node,
                       const bool *mark)
{
    for (uint32_t i = 0; i < node->dep_count; ++i) {
        uint32_t d = zcook_dag_index(dag, dag->edges[node->first_dep + i]);
        if (d < dag->node_count && mark[d])
            return true;
    }
    return false;
}

enum zcook_status zcook_dag_invalidate(struct zcook_dag *dag, uint32_t id, uint32_t *dirtied)
{
    if (dirtied)
        *dirtied = 0;
    if (!dag)
        return ZCOOK_ERR_ARG;
    uint32_t root = zcook_dag_index(dag, id);
    if (root == dag->node_count)
        return ZCOOK_ERR_NOT_FOUND;
    bool mark[ZCOOK_MAX_NODES] = {false};
    mark[root] = true;
    uint32_t total = 1;
    for (bool grew = true; grew;) {
        grew = false;
        for (uint32_t i = 0; i < dag->node_count; ++i) {
            if (mark[i] || !any_marked(dag, &dag->nodes[i], mark))
                continue;
            mark[i] = grew = true;
            ++total;
        }
    }
    for (uint32_t i = 0; i < dag->node_count; ++i)
        dag->nodes[i].dirty = dag->nodes[i].dirty || mark[i];
    if (dirtied)
        *dirtied = total;
    return ZCOOK_OK;
}

enum zcook_status zcook_dag_set_source(struct zcook_dag *dag, uint32_t id,
                                       const struct zcook_hash *source_hash,
                                       uint32_t *dirtied)
{
    if (dirtied)
        *dirtied = 0;
    if (!dag || !source_hash)
        return ZCOOK_ERR_ARG;
    uint32_t i = zcook_dag_index(dag, id);
    if (i == dag->node_count)
        return ZCOOK_ERR_NOT_FOUND;
    if (!memcmp(dag->nodes[i].source_hash.b, source_hash->b, ZCOOK_HASH_BYTES))
        return ZCOOK_OK;
    dag->nodes[i].source_hash = *source_hash;
    return zcook_dag_invalidate(dag, id, dirtied);
}

static bool targets_exist(const struct zcook_dag *dag)
{
    for (uint32_t i = 0; i < dag->edge_count; ++i)
        if (zcook_dag_index(dag, dag->edges[i]) == dag->node_count)
            return false;
    return true;
}

/* Every dependency was placed in an earlier wave. */
static bool ready(const struct zcook_dag *dag, const struct zcook_node *node,
                  const uint16_t *placed, uint32_t wave)
{
    for (uint32_t i = 0; i < node->dep_count; ++i) {
        uint32_t d = zcook_dag_index(dag, dag->edges[node->first_dep + i]);
        if (!placed[d] || placed[d] > wave)
            return false;
    }
    return true;
}

/* placed[i] is zero while pending, else the wave number plus one. */
static uint32_t take_wave(const struct zcook_dag *dag, uint16_t *placed,
                          struct zcook_plan *plan)
{
    uint32_t wave = plan->wave_count, before = plan->count;
    for (uint32_t i = 0; i < dag->node_count; ++i) {
        if (placed[i] || !ready(dag, &dag->nodes[i], placed, wave))
            continue;
        placed[i] = (uint16_t)(wave + 1);
        plan->id[plan->count] = dag->nodes[i].id;
        plan->wave[plan->count] = (uint16_t)wave;
        ++plan->count;
    }
    return plan->count - before;
}

enum zcook_status zcook_dag_plan(const struct zcook_dag *dag, struct zcook_plan *plan)
{
    if (plan)
        memset(plan, 0, sizeof *plan);
    if (!dag || !plan)
        return ZCOOK_ERR_ARG;
    if (!targets_exist(dag))
        return ZCOOK_ERR_MISSING_DEP;
    uint16_t placed[ZCOOK_MAX_NODES] = {0};
    while (plan->count < dag->node_count) {
        if (!take_wave(dag, placed, plan)) {
            memset(plan, 0, sizeof *plan);
            return ZCOOK_ERR_CYCLE;
        }
        ++plan->wave_count;
    }
    return ZCOOK_OK;
}
