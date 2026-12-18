/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Prefab dependency graph: Kahn's topological sort with a smallest-id ready
 * set for a deterministic instantiation order, and the FNV-1a-64 state digest.
 */
#include <string.h>

#include "zprefab/zprefab.h"

/* indeg[] marker for an emitted slot; it is never zero again. */
#define EMITTED UINT32_MAX

static int slot_of(const zpfb_registry *reg, uint32_t prefab_id)
{
    const zpfb_prefab *p = zpfb_reg_find(reg, prefab_id);
    return p == NULL ? -1 : (int)(p - reg->prefabs);
}

/* indeg[i] counts the unresolved dependencies of slot i: its parent link
 * plus every caller edge whose `after` is that prefab. */
static int count_deps(const zpfb_registry *reg, const zpfb_edge *edges,
                      uint32_t edge_count, uint32_t *indeg)
{
    if (reg->count == 0) return edge_count > 0 ? ZPFB_ERR_MISSING : ZPFB_OK;
    memset(indeg, 0, (size_t)reg->count * sizeof *indeg);
    for (uint32_t i = 0; i < reg->count; i++) {
        const zpfb_prefab *p = &reg->prefabs[i];
        if (!p->has_parent) continue;
        if (slot_of(reg, p->parent_prefab_id) < 0) return ZPFB_ERR_MISSING;
        indeg[i] = 1;
    }
    for (uint32_t e = 0; e < edge_count; e++) {
        int after;
        if (slot_of(reg, edges[e].before) < 0) return ZPFB_ERR_MISSING;
        after = slot_of(reg, edges[e].after);
        if (after < 0) return ZPFB_ERR_MISSING;
        indeg[after]++;
    }
    return ZPFB_OK;
}

/* Ready slot (every dependency met) with the smallest prefab id, or -1. */
static int ready_slot(const zpfb_registry *reg, const uint32_t *indeg)
{
    int best = -1;
    for (uint32_t i = 0; i < reg->count; i++) {
        if (indeg[i] != 0) continue;
        if (best < 0 || reg->prefabs[i].prefab_id < reg->prefabs[best].prefab_id)
            best = (int)i;
    }
    return best;
}

/* Marks slot emitted and releases its dependents: children and edges. */
static void release(const zpfb_registry *reg, const zpfb_edge *edges,
                    uint32_t edge_count, uint32_t slot, uint32_t *indeg)
{
    uint32_t id = reg->prefabs[slot].prefab_id;
    indeg[slot] = EMITTED;
    for (uint32_t i = 0; i < reg->count; i++) {
        const zpfb_prefab *p = &reg->prefabs[i];
        if (indeg[i] != EMITTED && p->has_parent && p->parent_prefab_id == id) indeg[i]--;
    }
    for (uint32_t e = 0; e < edge_count; e++) {
        int after;
        if (edges[e].before != id) continue;
        after = slot_of(reg, edges[e].after);
        if (after >= 0 && indeg[after] != EMITTED) indeg[after]--;
    }
}

int zpfb_graph_toposort(const zpfb_registry *reg, const zpfb_edge *edges,
                        uint32_t edge_count, uint32_t *work, uint32_t work_cap,
                        uint32_t *out, uint32_t cap, uint32_t *out_n)
{
    uint32_t emitted = 0;
    int s;
    int slot;
    if (reg == NULL || out == NULL || out_n == NULL) return ZPFB_ERR_ARGS;
    if (edges == NULL && edge_count != 0) return ZPFB_ERR_ARGS;
    if (work == NULL && reg->count != 0) return ZPFB_ERR_ARGS;
    if (work_cap < reg->count || cap < reg->count) return ZPFB_ERR_BOUNDS;
    s = count_deps(reg, edges, edge_count, work);
    if (s != ZPFB_OK) return s;
    while ((slot = ready_slot(reg, work)) >= 0) {
        out[emitted++] = reg->prefabs[slot].prefab_id;
        release(reg, edges, edge_count, (uint32_t)slot, work);
    }
    if (emitted != reg->count) return ZPFB_ERR_CYCLE;
    *out_n = emitted;
    return ZPFB_OK;
}

static uint64_t fold_u32(uint64_t h, uint32_t v)
{
    uint8_t b[4];
    for (unsigned i = 0; i < 4; i++) b[i] = (uint8_t)(v >> (8u * i));
    return zpfb_fnv1a64_update(h, b, sizeof b);
}

/* Canonical per-prefab byte stream: id, parent flag, parent id, asset
 * hash, component count, then type, length and bytes of every component. */
static uint64_t fold_prefab(uint64_t h, const zpfb_prefab *p)
{
    h = fold_u32(h, p->prefab_id);
    h = zpfb_fnv1a64_update(h, &p->has_parent, 1);
    h = fold_u32(h, p->parent_prefab_id);
    h = zpfb_fnv1a64_update(h, p->asset_hash, ZPFB_ASSET_HASH_LEN);
    h = fold_u32(h, p->comp_count);
    for (uint32_t i = 0; i < p->comp_count; i++) {
        h = fold_u32(h, p->comps[i].type_id);
        h = fold_u32(h, p->comps[i].len);
        h = zpfb_fnv1a64_update(h, p->comps[i].data, p->comps[i].len);
    }
    return h;
}

/* Slot with the smallest prefab id above prev (any slot when !have), -1
 * when every prefab has been visited. */
static int next_slot(const zpfb_registry *reg, uint32_t prev, int have)
{
    int best = -1;
    for (uint32_t i = 0; i < reg->count; i++) {
        uint32_t id = reg->prefabs[i].prefab_id;
        if (have && id <= prev) continue;
        if (best < 0 || id < reg->prefabs[best].prefab_id) best = (int)i;
    }
    return best;
}

uint64_t zpfb_digest(const zpfb_registry *reg)
{
    uint64_t h = ZPFB_FNV_BASIS;
    uint32_t prev = 0;
    int have = 0;
    int slot;
    if (reg == NULL) return h;
    while ((slot = next_slot(reg, prev, have)) >= 0) {
        h = fold_prefab(h, &reg->prefabs[slot]);
        prev = reg->prefabs[slot].prefab_id;
        have = 1;
    }
    return h;
}
