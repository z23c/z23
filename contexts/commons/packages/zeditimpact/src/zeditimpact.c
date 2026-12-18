/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

enum {
    MESH = 1u << ZEI_MESH, SURFACE = 1u << ZEI_SURFACE,
    CELL = 1u << ZEI_CELL, NAV = 1u << ZEI_NAV_TILE,
    LIGHT = 1u << ZEI_LIGHT_SUBJECT, ARTIFACT = 1u << ZEI_ARTIFACT,
    STRUCTURAL = MESH | CELL | NAV | LIGHT, APPEARANCE = SURFACE | LIGHT | ARTIFACT
};

typedef struct {
    const zei_request *request;
    const zei_buffers *buffers;
    zei_plan plan;
    uint32_t roots, subjects;
} planner;

static const zei_binding *find_binding(const zei_request *r, zwe_handle entity)
{
    size_t first = 0, end = r->binding_count;
    while (first < end) {
        size_t mid = first + (end - first) / 2;
        zwe_handle key = r->bindings[mid].entity;
        if (key == entity) return &r->bindings[mid];
        if (key < entity) first = mid + 1;
        else end = mid;
    }
    return NULL;
}

static const zwe_entity *endpoint(const planner *p, zwe_handle handle, bool after)
{
    uint32_t slot = (uint32_t)handle;
    const zwe_world *world = p->request->world;
    if (slot >= world->entity_cap || !(handle >> 32)) return NULL;
    const zei_delta *d = &p->buffers->deltas[slot];
    const zwe_entity *e = after ? d->after : d->before;
    if (!e) e = &world->entities[slot];
    return e->live && e->generation == (handle >> 32) ? e : NULL;
}

static bool moved(const zwe_entity *a, const zwe_entity *b)
{
    if (a->parent != b->parent) return true;
    for (unsigned i = 0; i < 3; ++i)
        if (a->transform.position[i] != b->transform.position[i] ||
            a->transform.scale[i] != b->transform.scale[i]) return true;
    for (unsigned i = 0; i < 4; ++i)
        if (a->transform.quaternion[i] != b->transform.quaternion[i]) return true;
    return false;
}

static bool placement_changed(const planner *p, const zwe_entity *a, const zwe_entity *b)
{
    /* Follow unchanged parent links to catch a moved ancestor. */
    for (uint32_t depth = 0; depth < p->request->world->entity_cap; ++depth) {
        if (!a || !b || moved(a, b)) return true;
        if (a->parent == ZWE_ROOT) return false;
        zwe_handle parent = a->parent;
        a = endpoint(p, parent, false);
        b = endpoint(p, parent, true);
    }
    return true;
}

static enum zcontract_err insert_id(zei_ids ids, uint32_t *count, uint32_t id)
{
    uint32_t at = *count;
    while (at && ids.data[at - 1] > id) --at;
    if (at && ids.data[at - 1] == id) return ZCONTRACT_OK;
    if (*count == ids.capacity) return ZCONTRACT_CAPACITY;
    memmove(ids.data + at + 1, ids.data + at, (*count - at) * sizeof *ids.data);
    ids.data[at] = id;
    ++*count;
    return ZCONTRACT_OK;
}

static enum zcontract_err insert_artifact(planner *p, zcontract_handle id)
{
    uint32_t *count = &p->plan.hotload_count;
    zcontract_handle *ids = p->buffers->hotload;
    uint32_t at = *count;
    while (at && ids[at - 1] > id) --at;
    if (at && ids[at - 1] == id) return ZCONTRACT_OK;
    if (*count == p->buffers->hotload_capacity) return ZCONTRACT_CAPACITY;
    memmove(ids + at + 1, ids + at, (*count - at) * sizeof *ids);
    ids[at] = id;
    ++*count;
    return ZCONTRACT_OK;
}

static enum zcontract_err validate_product(const zei_request *r, zei_product product)
{
    if (product.kind == ZEI_ARTIFACT)
        return zcontract_handle_is_valid(product.id) ? ZCONTRACT_OK : ZCONTRACT_STALE_HANDLE;
    if (product.id > UINT32_MAX) return ZCONTRACT_OUT_OF_RANGE;
    uint32_t id = (uint32_t)product.id;
    switch (product.kind) {
    case ZEI_CELL:
        return id < r->cell_capacity ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
    case ZEI_NAV_TILE:
        return id < r->nav_capacity ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
    case ZEI_LIGHT_SUBJECT:
        return ZCONTRACT_OK;
    case ZEI_SURFACE:
    case ZEI_MESH: {
        if (id >= r->graph->max_nodes) return ZCONTRACT_OUT_OF_RANGE;
        const zag_node *node = &r->graph->nodes[id];
        return node->present ? ZCONTRACT_OK : ZCONTRACT_NOT_FOUND;
    }
    default:
        return ZCONTRACT_INVALID_ARG;
    }
}

static enum zcontract_err collect(planner *p, zei_product item)
{
    const zei_buffers *b = p->buffers;
    uint32_t id = (uint32_t)item.id;
    switch (item.kind) {
    case ZEI_MESH:
        p->plan.domains |= ZEI_GEOMETRY;
        [[fallthrough]];
    case ZEI_SURFACE:
        return insert_id(b->roots, &p->roots, id);
    case ZEI_CELL:
        return insert_id(b->cells, &p->plan.collision_tiles, id);
    case ZEI_NAV_TILE:
        return insert_id(b->nav, &p->plan.nav_tiles, id);
    case ZEI_LIGHT_SUBJECT:
        return insert_id(b->subjects, &p->subjects, id);
    case ZEI_ARTIFACT:
        return insert_artifact(p, item.id);
    }
    return ZCONTRACT_INVALID_ARG;
}

static enum zcontract_err collect_slice(planner *p, zei_slice slice, unsigned mask)
{
    for (size_t i = 0; i < slice.count; ++i) {
        zei_product item = p->request->products[slice.first + i];
        if (!(mask & (1u << (unsigned)item.kind))) continue;
        enum zcontract_err status = collect(p, item);
        if (status != ZCONTRACT_OK) return status;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err collect_binding(planner *p, const zei_binding *binding,
                                         unsigned mask)
{
    enum zcontract_err status = collect_slice(p, binding->before, mask);
    if (status != ZCONTRACT_OK) return status;
    return collect_slice(p, binding->after, mask);
}

static enum zcontract_err check_coverage(const planner *p, uint32_t slot,
                                        const zwe_entity *a, const zwe_entity *b)
{
    if (!a || !a->live) return ZCONTRACT_OK;
    zwe_handle handle = ((uint64_t)a->generation << 32) | slot;
    if (find_binding(p->request, handle)) return ZCONTRACT_OK;
    if (b->live && a->generation == b->generation && !placement_changed(p, a, b) &&
        !memcmp(a->asset.hash, b->asset.hash, sizeof a->asset.hash) && a->tags == b->tags)
        return ZCONTRACT_OK;
    return ZCONTRACT_NOT_FOUND;
}

static enum zcontract_err world_coverage(const planner *p)
{
    const zwe_world *world = p->request->world;
    for (uint32_t slot = 0; slot < world->entity_cap; ++slot) {
        zei_delta d = p->buffers->deltas[slot];
        if (!d.before) d = (zei_delta){&world->entities[slot], &world->entities[slot]};
        enum zcontract_err status = check_coverage(p, slot, d.before, d.after);
        if (status == ZCONTRACT_OK &&
            (d.before->generation != d.after->generation || d.before->live != d.after->live))
            status = check_coverage(p, slot, d.after, d.before);
        if (status != ZCONTRACT_OK) return status;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err collect_entity(planner *p, const zei_binding *binding)
{
    const unsigned placement[] = {CELL, STRUCTURAL, LIGHT, STRUCTURAL, STRUCTURAL};
    const zwe_entity *a = endpoint(p, binding->entity, false);
    const zwe_entity *b = endpoint(p, binding->entity, true);
    if (!a && !b) return ZCONTRACT_STALE_HANDLE;
    if ((!a && binding->before.count) || (!b && binding->after.count))
        return ZCONTRACT_INVALID_ARG;
    unsigned mask = placement_changed(p, a, b) ? placement[binding->kind] : 0;
    if (a && b && memcmp(a->asset.hash, b->asset.hash, sizeof a->asset.hash))
        mask |= APPEARANCE;
    if (a && b && binding->kind == ZEI_LIGHT && a->tags != b->tags)
        mask |= LIGHT | ARTIFACT;
    return collect_binding(p, binding, mask);
}

static enum zcontract_err collect_world(planner *p)
{
    const zei_request *r = p->request;
    for (size_t i = 0; i < r->binding_count; ++i) {
        enum zcontract_err status = collect_entity(p, &r->bindings[i]);
        if (status != ZCONTRACT_OK) return status;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err collect_edit(planner *p, const zei_edit *edit, unsigned mask)
{
    const zei_request *r = p->request;
    if (!zei_slice_valid(edit->before, r->product_count) ||
        !zei_slice_valid(edit->after, r->product_count)) return ZCONTRACT_OUT_OF_RANGE;
    if (edit->before_revision == edit->after_revision) return ZCONTRACT_OK;
    if (!p->buffers->deltas[(uint32_t)edit->entity].before) return ZCONTRACT_DENIED;
    if ((edit->before.count && !endpoint(p, edit->entity, false)) ||
        (edit->after.count && !endpoint(p, edit->entity, true))) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err status = collect_slice(p, edit->before, mask);
    if (status != ZCONTRACT_OK) return status;
    return collect_slice(p, edit->after, mask);
}

static enum zcontract_err collect_edits(planner *p)
{
    const zei_request *r = p->request;
    const unsigned masks[] = {APPEARANCE, APPEARANCE, LIGHT | ARTIFACT,
                              STRUCTURAL, STRUCTURAL};
    for (size_t i = 0; i < r->edit_count; ++i) {
        const zei_edit *edit = &r->edits[i];
        const zei_binding *binding = find_binding(r, edit->entity);
        if (!binding) return ZCONTRACT_STALE_HANDLE;
        if ((unsigned)edit->kind > ZEI_EDIT_ROAD) return ZCONTRACT_INVALID_ARG;
        if (edit->kind >= ZEI_TOGGLE_LIGHT && binding->kind != (zei_entity_kind)edit->kind)
            return ZCONTRACT_INVALID_ARG;
        enum zcontract_err status = collect_edit(p, edit, masks[edit->kind]);
        if (status != ZCONTRACT_OK) return status;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err recook(planner *p)
{
    zag_dag graph = *p->request->graph;
    const zei_buffers *b = p->buffers;
    size_t needed = zag_work_bytes(graph.max_nodes);
    if (!b->recook.capacity || b->graph_work_bytes < needed) return ZCONTRACT_CAPACITY;
    if ((uintptr_t)b->graph_work % alignof(uint32_t)) return ZCONTRACT_INVALID_ARG;
    graph.work = b->graph_work;
    graph.work_bytes = b->graph_work_bytes;
    return zei_graph_error(zag_dirty_recook(&graph, b->roots.data, p->roots,
                                           b->recook.data, b->recook.capacity,
                                           &p->plan.recook_count));
}

static enum zcontract_err finish(planner *p)
{
    const zei_buffers *b = p->buffers;
    zei_plan *plan = &p->plan;
    if (p->roots) {
        enum zcontract_err status = recook(p);
        if (status != ZCONTRACT_OK) return status;
    }
    if (p->subjects) {
        zag_invalid unused;
        /* Probe a zero-capacity output to allow subjects with no bound tiles. */
        zag_status status = zag_lightdep_invalidate(p->request->lighting,
            b->subjects.data, p->subjects, p->request->indirect_lighting,
            b->light_capacity ? b->lighting : &unused,
            b->light_capacity ? b->light_capacity : 1, &plan->light_tiles);
        if (status != ZAG_OK) return zei_graph_error(status);
        if (plan->light_tiles > b->light_capacity) return ZCONTRACT_CAPACITY;
    }
    if (plan->collision_tiles) plan->domains |= ZEI_COLLISION;
    if (plan->nav_tiles) plan->domains |= ZEI_NAVIGATION;
    if (plan->light_tiles) plan->domains |= ZEI_LIGHTING;
    if (plan->hotload_count) plan->domains |= ZEI_HOTLOAD;
    plan->rebuild_cost = UINT64_C(8) * plan->recook_count + UINT64_C(3) * plan->collision_tiles +
        UINT64_C(5) * plan->nav_tiles + UINT64_C(13) * plan->light_tiles + plan->hotload_count;
    plan->digest = zei_digest(b, plan);
    return ZCONTRACT_OK;
}

enum zcontract_err zei_plan_build(const zei_request *r, const zei_buffers *b, zei_plan *out)
{
    enum zcontract_err status = zei_validate(r, b, out);
    if (status != ZCONTRACT_OK) return status;
    for (size_t i = 0; i < r->product_count; ++i) {
        status = validate_product(r, r->products[i]);
        if (status != ZCONTRACT_OK) return status;
    }
    planner p = {.request = r, .buffers = b};
    status = zei_capture(r, b);
    if (status == ZCONTRACT_OK) status = world_coverage(&p);
    if (status == ZCONTRACT_OK) status = collect_world(&p);
    if (status == ZCONTRACT_OK) status = collect_edits(&p);
    if (status == ZCONTRACT_OK) status = finish(&p);
    if (status == ZCONTRACT_OK) *out = p.plan;
    return status;
}
