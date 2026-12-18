/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

bool zpe_position_key(uint32_t key)
{
    return key >= ZPE_POSITION_X && key <= ZPE_POSITION_Z;
}

bool zpe_field_get(const zpe_fields *fields, uint32_t key, double *value)
{
    for (uint32_t i = 0; i < fields->count; ++i) {
        if (fields->items[i].key == key) {
            *value = fields->items[i].value;
            return true;
        }
    }
    return false;
}

static uint32_t field_slot(const zpe_fields *fields, uint32_t key)
{
    uint32_t i = 0;
    while (i < fields->count && fields->items[i].key < key)
        ++i;
    return i;
}

zpe_status zpe_field_set(zpe_fields *fields, uint32_t key, double value)
{
    uint32_t i = field_slot(fields, key);
    if (i == fields->count || fields->items[i].key != key) {
        if (fields->count == ZPE_MAX_FIELDS)
            return ZCONTRACT_CAPACITY;
        memmove(&fields->items[i + 1], &fields->items[i],
                (size_t)(fields->count - i) * sizeof fields->items[0]);
        ++fields->count;
    }
    fields->items[i] = (zpe_field){key, value == 0.0 ? 0.0 : value};
    return ZCONTRACT_OK;
}

void zpe_field_clear(zpe_fields *fields, uint32_t key)
{
    uint32_t i = field_slot(fields, key);
    if (i == fields->count || fields->items[i].key != key)
        return;
    --fields->count;
    memmove(&fields->items[i], &fields->items[i + 1],
            (size_t)(fields->count - i) * sizeof fields->items[0]);
}

static int register_prefab(zpfb_registry *reg, const zpe_prefab *prefab, uint32_t id)
{
    const uint8_t asset[ZPFB_ASSET_HASH_LEN] = {0};
    zpfb_component comps[ZPE_MAX_FIELDS];
    for (uint32_t i = 0; i < prefab->local.count; ++i) {
        const zpe_field *field = &prefab->local.items[i];
        comps[i] = (zpfb_component){field->key, sizeof field->value,
                                   (const uint8_t *)&field->value};
    }
    const uint32_t *parent = prefab->parent == ZPE_NONE ? nullptr : &prefab->parent;
    return zpfb_reg_add(reg, id, parent, asset, comps, prefab->local.count);
}

static zpe_status graph_depth(const zpe_state *state, const uint32_t *order)
{
    uint32_t depth[ZPE_MAX_PREFABS] = {0};
    for (uint32_t i = 0; i < state->prefab_count; ++i) {
        uint32_t id = order[i];
        const zpe_prefab *p = &state->prefabs[id];
        uint32_t d = p->parent == ZPE_NONE ? 0 : depth[p->parent] + 1;
        for (uint32_t j = 0; j < p->child_count; ++j) {
            uint32_t nested = depth[p->children[j].target] + 1;
            if (nested > d)
                d = nested;
        }
        if (d > ZPE_MAX_DEPTH)
            return ZPE_DEPTH;
        depth[id] = d;
    }
    return ZCONTRACT_OK;
}

static zpe_status resolve_fields(zpe_state *state, const zpfb_registry *reg)
{
    for (uint32_t i = 0; i < state->prefab_count; ++i) {
        zpfb_component flat[ZPE_MAX_FIELDS];
        zpe_fields fields = {0};
        int status = zpfb_reg_resolve(reg, i, flat, ZPE_MAX_FIELDS, &fields.count);
        if (status != ZPFB_OK)
            return status == ZPFB_ERR_BOUNDS ? ZCONTRACT_CAPACITY : ZCONTRACT_CORRUPT;
        for (uint32_t j = 0; j < fields.count; ++j) {
            fields.items[j].key = flat[j].type_id;
            memcpy(&fields.items[j].value, flat[j].data, sizeof(double));
        }
        state->prefabs[i].effective = fields;
    }
    return ZCONTRACT_OK;
}

zpe_status zpe_graph(zpe_state *state, bool resolve)
{
    zpfb_prefab slots[ZPE_MAX_PREFABS];
    zpfb_edge edges[ZPE_MAX_PREFABS * ZPE_MAX_CHILDREN];
    uint32_t edge_count = 0;
    zpfb_registry reg;
    zpfb_reg_init(&reg, slots, ZPE_MAX_PREFABS);
    for (uint32_t i = 0; i < state->prefab_count; ++i) {
        const zpe_prefab *p = &state->prefabs[i];
        if (register_prefab(&reg, p, i) != ZPFB_OK)
            return ZCONTRACT_CORRUPT;
        for (uint32_t j = 0; j < p->child_count; ++j)
            edges[edge_count++] = (zpfb_edge){p->children[j].target, i};
    }
    uint32_t work[ZPE_MAX_PREFABS], order[ZPE_MAX_PREFABS], count;
    int sorted = zpfb_graph_toposort(&reg, edges, edge_count, work, ZPE_MAX_PREFABS,
                                    order, ZPE_MAX_PREFABS, &count);
    if (sorted == ZPFB_ERR_CYCLE)
        return ZPE_CYCLE;
    if (sorted != ZPFB_OK)
        return ZCONTRACT_CORRUPT;
    zpe_status status = graph_depth(state, order);
    if (status != ZCONTRACT_OK || !resolve)
        return status;
    return resolve_fields(state, &reg);
}
