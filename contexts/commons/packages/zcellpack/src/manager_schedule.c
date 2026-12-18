/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellpack_internal.h"

#include <math.h>

struct candidate {
    size_t cell;
    unsigned section;
    uint64_t target;
    uint8_t kind;
};

static bool same_coord(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static double point_distance(const zcell_config *config, zcell_coord coord,
                             zcell_vec3 point)
{
    zcell_vec3 center;
    (void)zcell_center_of(config, coord, &center);
    double x = center.x - point.x;
    double y = center.y - point.y;
    double z = center.z - point.z;
    return sqrt(x * x + y * y + z * z);
}

static unsigned pending_class(const zcp_manager *manager)
{
    unsigned result = ZCP_REQUEST_FULL;
    for (size_t i = 0; i < manager->cell_count; ++i) {
        const zcp_cell *cell = manager->cells + i;
        zcell_state state = zcp_manager_state(manager, cell->package.cell);
        if (!cell->wanted || state == ZCELL_UNLOADED || state == ZCELL_EVICTING)
            continue;
        unsigned ready = zcp_cell_readiness(cell);
        unsigned kind = ZCP_REQUEST_FULL;
        if (!(ready & ZCP_COLLISION_READY))
            kind = ZCP_REQUEST_COLLISION;
        else if (!(ready & ZCP_HLOD_READY))
            kind = ZCP_REQUEST_HLOD;
        else if (ready & ZCP_FULL_READY)
            continue;
        if (kind < result)
            result = kind;
    }
    return result;
}

static int coord_compare(zcell_coord a, zcell_coord b)
{
    if (a.x != b.x)
        return a.x < b.x ? -1 : 1;
    if (a.y != b.y)
        return a.y < b.y ? -1 : 1;
    if (a.z != b.z)
        return a.z < b.z ? -1 : 1;
    return 0;
}

static bool better_candidate(const zcp_manager *manager, const struct path *path,
                             struct candidate candidate, struct candidate best)
{
    if (best.cell == ZCP_INDEX_NONE)
        return true;
    zcell_coord a = manager->cells[candidate.cell].package.cell;
    zcell_coord b = manager->cells[best.cell].package.cell;
    bool a_home = same_coord(a, path->home);
    if (a_home != same_coord(b, path->home))
        return a_home;
    double da = point_distance(&manager->world.config, a, path->start);
    double db = point_distance(&manager->world.config, b, path->start);
    if (da != db)
        return da < db;
    int compare = coord_compare(a, b);
    return compare != 0 ? compare < 0 : candidate.section < best.section;
}

static unsigned readiness_kind(unsigned ready)
{
    if (!(ready & ZCP_COLLISION_READY))
        return ZCP_REQUEST_COLLISION;
    return !(ready & ZCP_HLOD_READY) ? ZCP_REQUEST_HLOD : ZCP_REQUEST_FULL;
}

static struct candidate section_candidate(const zcp_cell *cell, size_t index,
                                          unsigned section, uint64_t target,
                                          unsigned kind)
{
    if (cell->loaded[section] >= target || cell->inflight[section])
        return (struct candidate){.cell = ZCP_INDEX_NONE};
    return (struct candidate){index, section, target, (uint8_t)kind};
}

static struct candidate cell_candidate(const zcp_manager *manager, size_t index,
                                       unsigned kind)
{
    const zcp_cell *cell = manager->cells + index;
    zcell_state state = zcp_manager_state(manager, cell->package.cell);
    if (!cell->wanted || state == ZCELL_UNLOADED || state == ZCELL_EVICTING ||
        readiness_kind(zcp_cell_readiness(cell)) != kind)
        return (struct candidate){.cell = ZCP_INDEX_NONE};
    if (kind != ZCP_REQUEST_FULL) {
        unsigned s = kind == ZCP_REQUEST_COLLISION ? ZCP_PHYSICS_COLLISION : 0;
        uint64_t target = kind == ZCP_REQUEST_HLOD ? cell->package.hlod_size :
                          cell->package.sections[s].size;
        return section_candidate(cell, index, s, target, kind);
    }
    for (unsigned s = 0; s < ZCP_SECTION_COUNT; ++s) {
        struct candidate candidate = section_candidate(cell, index, s,
            cell->package.sections[s].size, kind);
        if (candidate.cell != ZCP_INDEX_NONE)
            return candidate;
    }
    return (struct candidate){.cell = ZCP_INDEX_NONE};
}

static struct candidate select_candidate(const zcp_manager *manager,
                                         const struct path *path, unsigned kind)
{
    struct candidate best = {.cell = ZCP_INDEX_NONE};
    for (size_t i = 0; i < manager->cell_count; ++i) {
        struct candidate candidate = cell_candidate(manager, i, kind);
        if (candidate.cell != ZCP_INDEX_NONE &&
            better_candidate(manager, path, candidate, best))
            best = candidate;
    }
    return best;
}

static uint64_t transfer_left(const zcp_manager *manager,
                              const zcp_frame *frame)
{
    uint64_t budget = manager->stream.max_upload_bytes_per_frame;
    if (manager->textures.max_upload_bytes_per_frame < budget)
        budget = manager->textures.max_upload_bytes_per_frame;
    return frame->bytes_issued < budget ? budget - frame->bytes_issued : 0;
}

static int issue_one(zcp_manager *manager, struct candidate candidate,
                     zcp_frame *frame)
{
    if (manager->next_operation == UINT64_MAX)
        return ZCP_ERR_OVERFLOW;
    zcp_cell *cell = manager->cells + candidate.cell;
    unsigned s = candidate.section;
    uint64_t bytes = candidate.target - cell->loaded[s];
    uint64_t left = transfer_left(manager, frame);
    if (bytes > left)
        bytes = left;
    if (s == ZCP_MATERIALS && bytes > manager->textures.staging_ring_bytes)
        bytes = manager->textures.staging_ring_bytes;
    if (!bytes || bytes > UINT32_MAX)
        return bytes ? ZCP_ERR_OVERFLOW : ZCP_ERR_STATE;
    const zcp_section *section = cell->package.sections + s;
    uint64_t operation = ++manager->next_operation;
    zcp_request request = {.operation = operation, .cell = cell->package.cell,
        .offset = cell->loaded[s], .source = section->data + cell->loaded[s],
        .bytes = (uint32_t)bytes, .section = (uint8_t)s, .kind = candidate.kind};
    manager->requests[manager->request_count++] = request;
    cell->inflight[s] = operation;
    if (candidate.kind == ZCP_REQUEST_HLOD)
        cell->hlod_state = ZHLOD_RES_LOADING;
    frame->issued[frame->issued_count++] = request;
    frame->bytes_issued += bytes;
    ++manager->issued_total;
    return ZCP_OK;
}

int zcp_schedule(zcp_manager *manager, const struct path *path, zcp_frame *frame)
{
    unsigned kind = pending_class(manager);
    while (frame->issued_count < frame->issued_capacity &&
           frame->issued_count < manager->stream.max_ops_per_frame &&
           manager->request_count < manager->request_capacity &&
           transfer_left(manager, frame) > 0) {
        struct candidate candidate = select_candidate(manager, path, kind);
        if (candidate.cell == ZCP_INDEX_NONE)
            break;
        int status = issue_one(manager, candidate, frame);
        if (status != ZCP_OK)
            return status;
    }
    return ZCP_OK;
}
