/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

static bool storage_ok(const struct zwq_config *c)
{
    if (!c->entities || !c->links || !c->buckets || !c->handle_buckets)
        return false;
    return c->entity_capacity <= SIZE_MAX / sizeof *c->entities &&
           c->link_capacity <= SIZE_MAX / sizeof *c->links &&
           c->bucket_count <= SIZE_MAX / sizeof *c->buckets &&
           c->handle_bucket_count <= SIZE_MAX / sizeof *c->handle_buckets;
}

static bool capacities_ok(const struct zwq_config *c)
{
    if (!c->entity_capacity || !c->link_capacity || !c->bucket_count ||
        !c->handle_bucket_count || !isfinite(c->cell_size) || c->cell_size <= 0.0)
        return false;
    if (c->entity_capacity >= UINT32_MAX || c->link_capacity >= UINT32_MAX ||
        c->bucket_count > UINT32_MAX || c->handle_bucket_count > UINT32_MAX)
        return false;
    return storage_ok(c);
}

static bool arrays_disjoint(const struct zwq_config *c)
{
    size_t en = c->entity_capacity * sizeof *c->entities;
    size_t ln = c->link_capacity * sizeof *c->links;
    size_t bn = c->bucket_count * sizeof *c->buckets;
    size_t hn = c->handle_bucket_count * sizeof *c->handle_buckets;
    return zwq_disjoint(c->entities, en, c->links, ln) &&
           zwq_disjoint(c->entities, en, c->buckets, bn) &&
           zwq_disjoint(c->entities, en, c->handle_buckets, hn) &&
           zwq_disjoint(c->links, ln, c->buckets, bn) &&
           zwq_disjoint(c->links, ln, c->handle_buckets, hn) &&
           zwq_disjoint(c->buckets, bn, c->handle_buckets, hn);
}

static zwq_index make_index(const struct zwq_config *c)
{
    return (zwq_index){
        .entities = c->entities, .links = c->links, .buckets = c->buckets,
        .handle_buckets = c->handle_buckets,
        .entity_capacity = (uint32_t)c->entity_capacity,
        .link_capacity = (uint32_t)c->link_capacity,
        .bucket_count = (uint32_t)c->bucket_count,
        .handle_bucket_count = (uint32_t)c->handle_bucket_count,
        .open_entity = 0, .open_link = 0, .cell_size = c->cell_size,
        .magic = ZWQ_MAGIC
    };
}

static void clear_storage(zwq_index *index)
{
    memset(index->entities, 0, index->entity_capacity * sizeof *index->entities);
    memset(index->links, 0, index->link_capacity * sizeof *index->links);
    for (uint32_t i = 0; i < index->entity_capacity; ++i)
        index->entities[i].open_next = i + 1 < index->entity_capacity ? i + 1 : ZWQ_NIL;
    for (uint32_t i = 0; i < index->link_capacity; ++i)
        index->links[i].open_next = i + 1 < index->link_capacity ? i + 1 : ZWQ_NIL;
    for (uint32_t i = 0; i < index->bucket_count; ++i)
        index->buckets[i].head = ZWQ_NIL;
    for (uint32_t i = 0; i < index->handle_bucket_count; ++i)
        index->handle_buckets[i].head = ZWQ_NIL;
    for (unsigned bit = 0; bit < 64; ++bit)
        index->component_head[bit] = ZWQ_NIL;
}

enum zcontract_err zwq_init(zwq_index *index, const struct zwq_config *config)
{
    if (!index || !config)
        return ZCONTRACT_INVALID_ARG;
    struct zwq_config c = *config;
    if (!capacities_ok(&c) || !arrays_disjoint(&c))
        return ZCONTRACT_INVALID_ARG;
    zwq_index next = make_index(&c);
    if (!zwq_external(&next, index, sizeof *index) ||
        !zwq_external(&next, config, sizeof *config))
        return ZCONTRACT_INVALID_ARG;
    *index = next;
    clear_storage(index);
    return ZCONTRACT_OK;
}

uint32_t zwq_entity_count(const zwq_index *index)
{
    return zwq_ready(index) ? index->entity_count : 0;
}

bool zwq_contains(const zwq_index *index, zcontract_handle handle)
{
    return zwq_find_entity(index, handle) != ZWQ_NIL;
}

enum zcontract_err zwq_describe(const zwq_index *index, zcontract_handle handle,
                                struct zwq_entity_info *out)
{
    if (!zwq_ready(index) || !zcontract_handle_is_valid(handle) ||
        !zwq_external(index, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    uint32_t at = zwq_find_entity(index, handle);
    if (at == ZWQ_NIL)
        return ZCONTRACT_STALE_HANDLE;
    const struct zwq_entity *e = &index->entities[at];
    *out = (struct zwq_entity_info){
        .handle = e->handle, .bounds = e->bounds,
        .component_mask = e->component_mask, .layer_mask = e->layer_mask,
        .tag = e->tag
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zwq_register(zwq_index *index, zcontract_handle handle,
                                struct zcol_aabb bounds, uint64_t mask,
                                uint32_t layers, uint32_t tag)
{
    if (!zwq_ready(index) || !zcontract_handle_is_valid(handle) ||
        !zwq_aabb_valid(bounds))
        return ZCONTRACT_INVALID_ARG;
    if (zwq_find_entity(index, handle) != ZWQ_NIL)
        return ZCONTRACT_DENIED;
    if (index->open_entity == ZWQ_NIL)
        return ZCONTRACT_CAPACITY;
    zcell_coord lo, hi;
    uint64_t needed;
    enum zcontract_err status = zwq_range(index, bounds, &lo, &hi, &needed);
    if (status != ZCONTRACT_OK)
        return status;
    if (needed > index->link_capacity - index->link_count)
        return ZCONTRACT_CAPACITY;
    uint32_t slot = index->open_entity;
    index->open_entity = index->entities[slot].open_next;
    index->entities[slot] = (struct zwq_entity){
        .handle = handle, .bounds = bounds, .component_mask = mask,
        .cell_min = lo, .cell_max = hi, .layer_mask = layers, .tag = tag,
        .first_link = ZWQ_NIL, .active = true
    };
    zwq_handle_attach(index, slot);
    zwq_component_attach(index, slot, mask);
    zwq_links_attach(index, slot);
    ++index->entity_count;
    return ZCONTRACT_OK;
}

static bool same_cell(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

enum zcontract_err zwq_update(zwq_index *index, zcontract_handle handle,
                              struct zcol_aabb bounds, uint64_t mask,
                              uint32_t layers, uint32_t tag)
{
    if (!zwq_ready(index) || !zcontract_handle_is_valid(handle) ||
        !zwq_aabb_valid(bounds))
        return ZCONTRACT_INVALID_ARG;
    uint32_t slot = zwq_find_entity(index, handle);
    if (slot == ZWQ_NIL)
        return ZCONTRACT_STALE_HANDLE;
    zcell_coord lo, hi;
    uint64_t needed;
    enum zcontract_err status = zwq_range(index, bounds, &lo, &hi, &needed);
    if (status != ZCONTRACT_OK)
        return status;
    struct zwq_entity *e = &index->entities[slot];
    if (needed > (uint64_t)index->link_capacity - index->link_count + e->link_count)
        return ZCONTRACT_CAPACITY;
    bool moved = !same_cell(lo, e->cell_min) || !same_cell(hi, e->cell_max);
    if (moved)
        zwq_links_detach(index, slot);
    if (mask != e->component_mask) {
        zwq_component_detach(index, slot, e->component_mask);
        zwq_component_attach(index, slot, mask);
    }
    e->bounds = bounds;
    e->component_mask = mask;
    e->layer_mask = layers;
    e->tag = tag;
    e->cell_min = lo;
    e->cell_max = hi;
    if (moved)
        zwq_links_attach(index, slot);
    return ZCONTRACT_OK;
}

enum zcontract_err zwq_remove(zwq_index *index, zcontract_handle handle)
{
    if (!zwq_ready(index) || !zcontract_handle_is_valid(handle))
        return ZCONTRACT_INVALID_ARG;
    uint32_t slot = zwq_find_entity(index, handle);
    if (slot == ZWQ_NIL)
        return ZCONTRACT_STALE_HANDLE;
    struct zwq_entity *e = &index->entities[slot];
    zwq_links_detach(index, slot);
    zwq_component_detach(index, slot, e->component_mask);
    zwq_handle_detach(index, slot);
    e->active = false;
    e->handle = 0;
    e->open_next = index->open_entity;
    index->open_entity = slot;
    --index->entity_count;
    return ZCONTRACT_OK;
}
