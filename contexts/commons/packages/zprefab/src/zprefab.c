/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Bounded prefab registry over caller-owned slots: parent -> child
 * component override resolution with strict inheritance chain checks.
 */
#include <string.h>

#include "zprefab/zprefab.h"

/* Longest legal chain: a prefab plus ZPFB_MAX_DEPTH ancestors. */
#define CHAIN_MAX (ZPFB_MAX_DEPTH + 1u)

static int slot_index(const zpfb_registry *reg, uint32_t prefab_id)
{
    for (uint32_t i = 0; i < reg->count; i++)
        if (reg->prefabs[i].prefab_id == prefab_id) return (int)i;
    return -1;
}

int zpfb_reg_init(zpfb_registry *reg, zpfb_prefab *slots, uint32_t cap)
{
    if (reg == NULL || (slots == NULL && cap != 0)) return ZPFB_ERR_ARGS;
    reg->prefabs = slots;
    reg->cap = cap;
    reg->count = 0;
    return ZPFB_OK;
}

const zpfb_prefab *zpfb_reg_find(const zpfb_registry *reg, uint32_t prefab_id)
{
    int i;
    if (reg == NULL) return NULL;
    i = slot_index(reg, prefab_id);
    return i < 0 ? NULL : &reg->prefabs[i];
}

/* Structural validation of a component list; nothing is stored on failure. */
static int comps_valid(const zpfb_component *comps, uint32_t comp_count)
{
    if (comp_count > ZPFB_COMPONENTS_MAX) return ZPFB_ERR_BOUNDS;
    if (comps == NULL && comp_count != 0) return ZPFB_ERR_ARGS;
    for (uint32_t i = 0; i < comp_count; i++) {
        if (comps[i].len > ZPFB_BLOB_MAX) return ZPFB_ERR_BOUNDS;
        if (comps[i].data == NULL && comps[i].len != 0) return ZPFB_ERR_ARGS;
        for (uint32_t j = 0; j < i; j++)
            if (comps[j].type_id == comps[i].type_id) return ZPFB_ERR_EXISTS;
    }
    return ZPFB_OK;
}

int zpfb_reg_add(zpfb_registry *reg, uint32_t prefab_id,
                 const uint32_t *parent_prefab_id,
                 const uint8_t asset_hash[ZPFB_ASSET_HASH_LEN],
                 const zpfb_component *comps, uint32_t comp_count)
{
    zpfb_prefab *slot;
    int s;
    if (reg == NULL || asset_hash == NULL) return ZPFB_ERR_ARGS;
    if (reg->prefabs == NULL && reg->cap != 0) return ZPFB_ERR_ARGS;
    s = comps_valid(comps, comp_count);
    if (s != ZPFB_OK) return s;
    if (reg->count >= reg->cap) return ZPFB_ERR_FULL;
    if (slot_index(reg, prefab_id) >= 0) return ZPFB_ERR_EXISTS;
    slot = &reg->prefabs[reg->count];
    slot->prefab_id = prefab_id;
    slot->has_parent = parent_prefab_id != NULL;
    slot->parent_prefab_id = parent_prefab_id ? *parent_prefab_id : 0u;
    memcpy(slot->asset_hash, asset_hash, ZPFB_ASSET_HASH_LEN);
    slot->comp_count = comp_count;
    for (uint32_t i = 0; i < comp_count; i++) slot->comps[i] = comps[i];
    reg->count++;
    return ZPFB_OK;
}

/* Walks prefab -> parent, collecting ids leaf-first into chain (at most
 * CHAIN_MAX). Fails closed on a revisit (cycle), an unregistered ancestor
 * or a chain deeper than ZPFB_MAX_DEPTH. */
static int walk_chain(const zpfb_registry *reg, uint32_t prefab_id,
                      uint32_t *chain, uint32_t *out_n)
{
    const zpfb_prefab *p;
    uint32_t id = prefab_id;
    uint32_t n = 0;
    for (;;) {
        for (uint32_t i = 0; i < n; i++)
            if (chain[i] == id) return ZPFB_ERR_CYCLE;
        p = zpfb_reg_find(reg, id);
        if (p == NULL) return ZPFB_ERR_MISSING;
        if (n >= CHAIN_MAX) return ZPFB_ERR_DEPTH;
        chain[n++] = id;
        if (!p->has_parent) break;
        id = p->parent_prefab_id;
    }
    *out_n = n;
    return ZPFB_OK;
}

int zpfb_reg_resolve_chain(const zpfb_registry *reg, uint32_t prefab_id,
                           uint32_t *out_chain, uint32_t cap, uint32_t *out_len)
{
    uint32_t chain[CHAIN_MAX];
    uint32_t n = 0;
    int s;
    if (reg == NULL || out_len == NULL) return ZPFB_ERR_ARGS;
    if (out_chain == NULL && cap != 0) return ZPFB_ERR_ARGS;
    s = walk_chain(reg, prefab_id, chain, &n);
    if (s != ZPFB_OK) return s;
    if (cap < n) return ZPFB_ERR_BOUNDS;
    for (uint32_t i = 0; i < n; i++) out_chain[i] = chain[n - 1u - i];
    *out_len = n;
    return ZPFB_OK;
}

/* Distinct component types along the chain: the size of the flat result. */
static uint32_t count_types(const zpfb_registry *reg, const uint32_t *chain, uint32_t n)
{
    uint32_t types[CHAIN_MAX * ZPFB_COMPONENTS_MAX];
    uint32_t count = 0;
    for (uint32_t k = 0; k < n; k++) {
        const zpfb_prefab *p = zpfb_reg_find(reg, chain[k]);
        for (uint32_t i = 0; i < p->comp_count; i++) {
            uint32_t t = p->comps[i].type_id;
            uint32_t j = 0;
            while (j < count && types[j] != t) j++;
            if (j == count) types[count++] = t;
        }
    }
    return count;
}

/* Keeps out sorted by type_id; a more derived component replaces its
 * inherited counterpart in place. */
static void upsert(zpfb_component *out, uint32_t *count, const zpfb_component *c)
{
    uint32_t i = 0;
    while (i < *count && out[i].type_id < c->type_id) i++;
    if (i < *count && out[i].type_id == c->type_id) { out[i] = *c; return; }
    for (uint32_t j = *count; j > i; j--) out[j] = out[j - 1u];
    out[i] = *c;
    (*count)++;
}

int zpfb_reg_resolve(const zpfb_registry *reg, uint32_t prefab_id,
                     zpfb_component *out, uint32_t cap, uint32_t *out_count)
{
    uint32_t chain[CHAIN_MAX];
    uint32_t n = 0;
    uint32_t count = 0;
    int s;
    if (reg == NULL || out == NULL || out_count == NULL) return ZPFB_ERR_ARGS;
    s = walk_chain(reg, prefab_id, chain, &n);
    if (s != ZPFB_OK) return s;
    if (cap < count_types(reg, chain, n)) return ZPFB_ERR_BOUNDS;
    for (uint32_t k = 0; k < n; k++) { /* root first: every child overrides its parent */
        const zpfb_prefab *p = zpfb_reg_find(reg, chain[n - 1u - k]);
        for (uint32_t i = 0; i < p->comp_count; i++) upsert(out, &count, &p->comps[i]);
    }
    *out_count = count;
    return ZPFB_OK;
}
