/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellpack_internal.h"

#include <string.h>

size_t zcp_cell_index(const zcp_manager *manager, zcell_coord cell)
{
    if (!manager)
        return ZCP_INDEX_NONE;
    for (size_t i = 0; i < manager->cell_count; ++i) {
        zcell_coord c = manager->cells[i].package.cell;
        if (manager->cells[i].registered && c.x == cell.x && c.y == cell.y &&
            c.z == cell.z)
            return i;
    }
    return ZCP_INDEX_NONE;
}

zcp_cell *zcp_cell_at(zcp_manager *manager, zcell_coord cell)
{
    size_t index = zcp_cell_index(manager, cell);
    return index == ZCP_INDEX_NONE ? NULL : manager->cells + index;
}

size_t zcp_request_index(const zcp_manager *manager, uint64_t operation)
{
    if (!manager || !operation)
        return ZCP_INDEX_NONE;
    for (size_t i = 0; i < manager->request_count; ++i)
        if (manager->requests[i].operation == operation)
            return i;
    return ZCP_INDEX_NONE;
}

void zcp_remove_request(zcp_manager *manager, size_t index)
{
    --manager->request_count;
    if (index != manager->request_count)
        manager->requests[index] = manager->requests[manager->request_count];
    manager->requests[manager->request_count] = (zcp_request){0};
}

unsigned zcp_cell_readiness(const zcp_cell *cell)
{
    if (!cell || !cell->registered)
        return ZCP_NOT_READY;
    unsigned ready = ZCP_NOT_READY;
    if (cell->loaded[ZCP_PHYSICS_COLLISION] ==
        cell->package.sections[ZCP_PHYSICS_COLLISION].size)
        ready |= ZCP_COLLISION_READY;
    if (cell->loaded[ZCP_GEOMETRY] >= cell->package.hlod_size)
        ready |= ZCP_HLOD_READY;
    bool full = true;
    for (size_t i = 0; i < ZCP_SECTION_COUNT; ++i)
        if (cell->loaded[i] != cell->package.sections[i].size)
            full = false;
    return full ? ready | ZCP_FULL_READY : ready;
}

void zcp_recount_bytes(zcp_manager *manager)
{
    uint64_t total = 0;
    for (size_t i = 0; i < manager->cell_count; ++i)
        for (size_t s = 0; s < ZCP_SECTION_COUNT; ++s)
            total += manager->cells[i].loaded[s];
    manager->resident_bytes = total;
}

static int storage_valid(const zcp_storage *s)
{
    if (!s || !s->cells || !s->records || !s->requests || !s->cache_slab ||
        !s->cache_slots || !s->cell_capacity || !s->request_capacity ||
        s->record_capacity != s->cell_capacity || !s->cache_slot_count ||
        s->cache_slot_count > ZCC_MAX_SLOTS || !s->cache_stride)
        return 0;
    return s->cache_stride <= s->cache_slab_bytes / s->cache_slot_count;
}

static int config_valid(const zcp_manager_config *c)
{
    if (!c || zcell_config_check(&c->cells) != ZCELL_OK ||
        !c->stream.max_resident_bytes || !c->stream.max_upload_bytes_per_frame ||
        !c->stream.max_ops_per_frame || !c->textures.vram_budget_bytes ||
        !c->textures.staging_ring_bytes || !c->textures.max_upload_bytes_per_frame)
        return 0;
    return c->stream.max_resident_bytes == c->cells.max_budget_bytes;
}

int zcp_manager_init(zcp_manager *manager, const zcp_manager_config *config,
                     const zcp_storage *storage)
{
    if (manager)
        *manager = (zcp_manager){0};
    if (!manager || !config_valid(config) || !storage_valid(storage))
        return ZCP_ERR_ARGUMENT;
    if (zcell_world_init(&manager->world, &config->cells, storage->records,
                         storage->record_capacity) != ZCELL_OK)
        return ZCP_ERR_ARGUMENT;
    if (zcc_init(&manager->cache, storage->cache_slab, storage->cache_slab_bytes,
                 storage->cache_slots, storage->cache_slot_count,
                 storage->cache_stride) != ZCC_OK)
        return ZCP_ERR_ARGUMENT;
    memset(storage->cells, 0, storage->cell_capacity * sizeof *storage->cells);
    memset(storage->requests, 0,
           storage->request_capacity * sizeof *storage->requests);
    manager->cells = storage->cells;
    manager->cell_capacity = storage->cell_capacity;
    manager->requests = storage->requests;
    manager->request_capacity = storage->request_capacity;
    manager->stream = config->stream;
    manager->textures = config->textures;
    return ZCP_OK;
}

int zcp_manager_add(zcp_manager *manager, const void *blob, size_t size)
{
    if (!manager || !manager->cells || !blob)
        return ZCP_ERR_ARGUMENT;
    zcp_view view;
    int status = zcp_validate(blob, size, &view);
    if (status != ZCP_OK)
        return status;
    if (zcp_cell_index(manager, view.cell) != ZCP_INDEX_NONE)
        return ZCP_ERR_STATE;
    if (manager->cell_count == manager->cell_capacity)
        return ZCP_ERR_CAPACITY;
    if (size > manager->world.config.max_budget_bytes)
        return ZCP_ERR_BUDGET;
    for (size_t i = 0; i < ZCP_SECTION_COUNT; ++i)
        if (view.sections[i].size > manager->cache.stride)
            return ZCP_ERR_CAPACITY;
    zcp_cell *cell = manager->cells + manager->cell_count++;
    *cell = (zcp_cell){.package = view, .registered = true,
                       .hlod_state = ZHLOD_RES_ABSENT};
    for (size_t i = 0; i < ZCP_SECTION_COUNT; ++i)
        zcp_chunk_id(&view, (unsigned)i, cell->chunk_ids[i]);
    return ZCP_OK;
}

const zcp_cell *zcp_manager_cell(const zcp_manager *manager, zcell_coord cell)
{
    size_t index = zcp_cell_index(manager, cell);
    return index == ZCP_INDEX_NONE ? NULL : manager->cells + index;
}

zcell_state zcp_manager_state(const zcp_manager *manager, zcell_coord cell)
{
    if (!manager)
        return ZCELL_UNLOADED;
    const zcell_record *record = zcell_find(&manager->world, cell);
    return record ? (zcell_state)record->state : ZCELL_UNLOADED;
}

unsigned zcp_manager_residency(const zcp_manager *manager, zcell_coord cell)
{
    return zcp_cell_readiness(zcp_manager_cell(manager, cell));
}

bool zcp_hlod_active(const zcp_manager *manager, zcell_coord cell)
{
    const zcp_cell *found = zcp_manager_cell(manager, cell);
    if (!found || !found->wanted)
        return false;
    unsigned ready = zcp_cell_readiness(found);
    return (ready & ZCP_HLOD_READY) && !(ready & ZCP_FULL_READY);
}

int zcp_cancel_request(zcp_manager *manager, size_t index, uint64_t *operation)
{
    zcp_request request = manager->requests[index];
    zcp_cell *cell = zcp_cell_at(manager, request.cell);
    if (!cell || request.section >= ZCP_SECTION_COUNT ||
        cell->inflight[request.section] != request.operation)
        return ZCP_ERR_STATE;
    cell->inflight[request.section] = 0;
    if (request.section == ZCP_GEOMETRY &&
        cell->loaded[ZCP_GEOMETRY] < cell->package.hlod_size)
        cell->hlod_state = ZHLOD_RES_ABSENT;
    if (operation)
        *operation = request.operation;
    zcp_remove_request(manager, index);
    ++manager->cancelled_total;
    return ZCP_OK;
}

int zcp_manager_cancel(zcp_manager *manager, uint64_t operation)
{
    if (!manager)
        return ZCP_ERR_ARGUMENT;
    size_t index = zcp_request_index(manager, operation);
    if (index == ZCP_INDEX_NONE)
        return ZCP_ERR_NOT_FOUND;
    return zcp_cancel_request(manager, index, NULL);
}

static int cache_completed(zcp_manager *manager, zcp_cell *cell,
                           const zcp_request *request)
{
    unsigned s = request->section;
    size_t size = cell->package.sections[s].size;
    if (cell->loaded[s] + request->bytes != size || !size ||
        (cell->cached & (1u << s)))
        return ZCP_OK;
    enum zcc_status status = zcc_put(&manager->cache, cell->chunk_ids[s],
        cell->package.sections[s].data, size, manager->completed_total + 1,
        true, false);
    if (status != ZCC_OK)
        return ZCP_ERR_CACHE;
    cell->cached |= (uint8_t)(1u << s);
    return ZCP_OK;
}

static bool completion_valid(const zcp_cell *cell, const zcp_request *request)
{
    unsigned s = request->section;
    if (s >= ZCP_SECTION_COUNT || cell->inflight[s] != request->operation)
        return false;
    size_t size = cell->package.sections[s].size;
    return request->bytes && request->offset == cell->loaded[s] &&
           request->bytes <= size - cell->loaded[s] &&
           request->source == cell->package.sections[s].data + request->offset;
}

static int settle_state(zcp_manager *manager, zcp_cell *cell)
{
    zcell_coord coord = cell->package.cell;
    if (!(zcp_cell_readiness(cell) & ZCP_FULL_READY) ||
        zcp_manager_state(manager, coord) != ZCELL_PREFETCHING)
        return ZCP_OK;
    return zcell_transition(&manager->world, coord, ZCELL_RESIDENT) == ZCELL_OK ?
           ZCP_OK : ZCP_ERR_STATE;
}

int zcp_manager_complete(zcp_manager *manager, uint64_t operation, bool success)
{
    if (!manager)
        return ZCP_ERR_ARGUMENT;
    size_t index = zcp_request_index(manager, operation);
    if (index == ZCP_INDEX_NONE)
        return ZCP_ERR_NOT_FOUND;
    zcp_request request = manager->requests[index];
    zcp_cell *cell = zcp_cell_at(manager, request.cell);
    if (!cell)
        return ZCP_ERR_STATE;
    if (!success)
        return zcp_cancel_request(manager, index, NULL);
    if (!completion_valid(cell, &request))
        return ZCP_ERR_STATE;
    int status = cache_completed(manager, cell, &request);
    if (status != ZCP_OK)
        return status;
    unsigned s = request.section;
    cell->loaded[s] += request.bytes;
    cell->inflight[s] = 0;
    cell->last_used = ++manager->last_used;
    if (s == ZCP_GEOMETRY && cell->loaded[s] >= cell->package.hlod_size)
        cell->hlod_state = ZHLOD_RES_RESIDENT;
    zcp_remove_request(manager, index);
    ++manager->completed_total;
    zcp_recount_bytes(manager);
    return settle_state(manager, cell);
}
