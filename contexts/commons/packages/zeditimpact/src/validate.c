/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static enum zcontract_err span_status(zei_span span)
{
    if (!span.count) return ZCONTRACT_OK;
    if (!span.data) return ZCONTRACT_INVALID_ARG;
    if (span.count > SIZE_MAX / span.width) return ZCONTRACT_OVERFLOW;
    if (span.count * span.width - 1 > UINTPTR_MAX - (uintptr_t)span.data)
        return ZCONTRACT_OVERFLOW;
    return ZCONTRACT_OK;
}

static bool overlap(zei_span a, zei_span b)
{
    if (!a.count || !b.count) return false;
    uintptr_t ap = (uintptr_t)a.data, bp = (uintptr_t)b.data;
    return ap <= bp ? bp - ap < a.count * a.width : ap - bp < b.count * b.width;
}

enum zcontract_err zei_disjoint(const zei_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        enum zcontract_err status = span_status(spans[i]);
        if (status != ZCONTRACT_OK) return status;
        for (size_t j = 0; j < i; ++j)
            if (overlap(spans[i], spans[j])) return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err validate_storage(const zei_request *r, const zei_buffers *b,
                                           zei_plan *plan)
{
    const zwe_world *w = r->world;
    const zag_dag *g = r->graph;
    const zag_lightdep *l = r->lighting;
    const zei_span spans[] = {
        ZEI_OBJECT(r), ZEI_OBJECT(b), ZEI_OBJECT(plan),
        ZEI_OBJECT(w), ZEI_ARRAY(w->entities, w->entity_cap),
        ZEI_ARRAY(w->staging, w->entity_cap),
        ZEI_ARRAY(w->staged_changes, w->transaction_cap),
        ZEI_ARRAY(w->journal_changes, w->journal_change_cap),
        ZEI_ARRAY(w->journal, w->journal_cap),
        ZEI_OBJECT(g), ZEI_ARRAY(g->nodes, g->max_nodes),
        ZEI_ARRAY(g->arcs, g->max_arcs), ZEI_BYTES(g->work, g->work_bytes),
        ZEI_OBJECT(l), ZEI_ARRAY(l->tiles, l->max_tiles),
        ZEI_ARRAY(l->bindings, l->max_bindings), ZEI_ARRAY(l->links, l->max_links),
        ZEI_ARRAY(r->bindings, r->binding_count), ZEI_ARRAY(r->products, r->product_count),
        ZEI_ARRAY(r->edits, r->edit_count),
        ZEI_ARRAY(b->recook.data, b->recook.capacity), ZEI_ARRAY(b->cells.data, b->cells.capacity),
        ZEI_ARRAY(b->nav.data, b->nav.capacity), ZEI_ARRAY(b->lighting, b->light_capacity),
        ZEI_ARRAY(b->hotload, b->hotload_capacity), ZEI_ARRAY(b->roots.data, b->roots.capacity),
        ZEI_ARRAY(b->subjects.data, b->subjects.capacity), ZEI_ARRAY(b->deltas, b->delta_capacity),
        ZEI_BYTES(b->graph_work, b->graph_work_bytes),
    };
    return zei_disjoint(spans, sizeof spans / sizeof spans[0]);
}

bool zei_slice_valid(zei_slice s, size_t count)
{
    return s.first <= count && s.count <= count - s.first;
}

static enum zcontract_err validate_bindings(const zei_request *r)
{
    zwe_handle previous = ZWE_ROOT;
    for (size_t i = 0; i < r->binding_count; ++i) {
        const zei_binding *binding = &r->bindings[i];
        if (binding->entity <= previous || (unsigned)binding->kind > ZEI_ROAD)
            return ZCONTRACT_INVALID_ARG;
        if (!(binding->entity >> 32) || (uint32_t)binding->entity >= r->world->entity_cap)
            return ZCONTRACT_STALE_HANDLE;
        if (!zei_slice_valid(binding->before, r->product_count) ||
            !zei_slice_valid(binding->after, r->product_count))
            return ZCONTRACT_OUT_OF_RANGE;
        previous = binding->entity;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zei_graph_error(zag_status status)
{
    switch (status) {
    case ZAG_OK: return ZCONTRACT_OK;
    case ZAG_ERR_RANGE: return ZCONTRACT_OUT_OF_RANGE;
    case ZAG_ERR_NOT_FOUND: return ZCONTRACT_NOT_FOUND;
    case ZAG_ERR_FULL: return ZCONTRACT_CAPACITY;
    case ZAG_ERR_ARG: return ZCONTRACT_INVALID_ARG;
    default: return ZCONTRACT_CORRUPT;
    }
}

static enum zcontract_err validate_graphs(const zei_request *r)
{
    /* Zero-input queries verify the native owners without editing their work. */
    zag_asset asset;
    zag_status status = zag_find_node(r->graph, 0, &asset);
    if (status != ZAG_OK && status != ZAG_ERR_NOT_FOUND)
        return zei_graph_error(status);
    zag_invalid unused;
    uint32_t count;
    return zei_graph_error(zag_lightdep_invalidate(r->lighting, NULL, 0, 0,
                                                   &unused, 1, &count));
}

enum zcontract_err zei_validate(const zei_request *r, const zei_buffers *b,
                               zei_plan *plan)
{
    if (!r || !b || !plan || !r->world || !r->graph || !r->lighting)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)r->phase > ZEI_REDONE) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err status = validate_storage(r, b, plan);
    if (status != ZCONTRACT_OK) return status;
    status = validate_graphs(r);
    if (status != ZCONTRACT_OK) return status;
    if (b->delta_capacity < r->world->entity_cap) return ZCONTRACT_CAPACITY;
    return validate_bindings(r);
}
