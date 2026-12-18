/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellpack_internal.h"

#include <math.h>

static int make_path(const zcp_manager *manager, const struct zgs_view *view,
                     struct path *path)
{
    if (!view)
        return ZCP_ERR_ARGUMENT;
    *path = (struct path){.start = {view->position[0], view->position[1],
                                    view->position[2]},
                          .velocity = {view->velocity[0], view->velocity[1],
                                       view->velocity[2]}};
    path->end = path->start;
    path->speed = sqrt(path->velocity.x * path->velocity.x +
                       path->velocity.y * path->velocity.y +
                       path->velocity.z * path->velocity.z);
    if (!isfinite(path->speed))
        return ZCP_ERR_ARGUMENT;
    if (zcell_coord_of(&manager->world.config, path->start, &path->home) !=
        ZCELL_OK)
        return ZCP_ERR_ARGUMENT;
    if (path->speed > 0.0) {
        const zcell_config *config = &manager->world.config;
        double lead = fmin(path->speed * config->lookahead_seconds,
                           config->prefetch_lead);
        path->end.x += path->velocity.x / path->speed * lead;
        path->end.y += path->velocity.y / path->speed * lead;
        path->end.z += path->velocity.z / path->speed * lead;
    }
    zcell_coord ignored;
    return zcell_coord_of(&manager->world.config, path->end, &ignored) ==
                   ZCELL_OK ? ZCP_OK : ZCP_ERR_ARGUMENT;
}

static double path_distance(const zcell_config *config, zcell_coord coord,
                            const struct path *path)
{
    zcell_vec3 center;
    (void)zcell_center_of(config, coord, &center);
    double dx = path->end.x - path->start.x;
    double dy = path->end.y - path->start.y;
    double dz = path->end.z - path->start.z;
    double rx = center.x - path->start.x;
    double ry = center.y - path->start.y;
    double rz = center.z - path->start.z;
    double length2 = dx * dx + dy * dy + dz * dz;
    double t = length2 > 0.0 ? (rx * dx + ry * dy + rz * dz) / length2 : 0.0;
    t = fmin(1.0, fmax(0.0, t));
    double x = rx - t * dx;
    double y = ry - t * dy;
    double z = rz - t * dz;
    return sqrt(x * x + y * y + z * z);
}

static bool same_coord(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static bool wants_cell(const zcp_manager *manager, const zcp_cell *cell,
                       const struct path *path)
{
    zcell_coord coord = cell->package.cell;
    if (same_coord(coord, path->home))
        return true;
    zcell_vec3 center;
    (void)zcell_center_of(&manager->world.config, coord, &center);
    double along = (center.x - path->start.x) * path->velocity.x +
                   (center.y - path->start.y) * path->velocity.y +
                   (center.z - path->start.z) * path->velocity.z;
    if (path->speed > 0.0 && along < 0.0)
        return false;
    return path_distance(&manager->world.config, coord, path) <=
           manager->world.config.load_radius;
}

static void mark_wanted(zcp_manager *manager, const struct path *path)
{
    for (size_t i = 0; i < manager->cell_count; ++i) {
        zcp_cell *cell = manager->cells + i;
        cell->wanted = wants_cell(manager, cell, path);
        if (zcp_manager_state(manager, cell->package.cell) == ZCELL_EVICTING)
            cell->wanted = 0;
    }
}

static size_t unwanted_requests(zcp_manager *manager)
{
    size_t count = 0;
    for (size_t i = 0; i < manager->request_count; ++i) {
        zcp_cell *cell = zcp_cell_at(manager, manager->requests[i].cell);
        if (!cell || !cell->wanted)
            ++count;
    }
    return count;
}

static int cancel_unwanted(zcp_manager *manager, zcp_frame *frame)
{
    size_t count = unwanted_requests(manager);
    if (count > frame->cancelled_capacity)
        return ZCP_ERR_CAPACITY;
    size_t i = 0;
    while (i < manager->request_count) {
        zcp_cell *cell = zcp_cell_at(manager, manager->requests[i].cell);
        if (cell && cell->wanted) {
            ++i;
            continue;
        }
        uint64_t operation;
        int status = zcp_cancel_request(manager, i, &operation);
        if (status != ZCP_OK)
            return status;
        frame->cancelled[frame->cancelled_count++] = operation;
    }
    return ZCP_OK;
}

static int sync_pin(zcp_manager *manager, zcp_cell *cell)
{
    zcell_coord coord = cell->package.cell;
    const zcell_record *record = zcell_find(&manager->world, coord);
    if (!record)
        return ZCP_OK;
    int status = ZCELL_OK;
    if (cell->wanted && !record->pin_count)
        status = zcell_pin(&manager->world, coord);
    else if (!cell->wanted && record->pin_count)
        status = zcell_unpin(&manager->world, coord);
    return status == ZCELL_OK ? ZCP_OK : ZCP_ERR_STATE;
}

static int admit(zcp_manager *manager, zcp_cell *cell, const struct path *path)
{
    zcell_coord coord = cell->package.cell;
    if (!cell->wanted || zcp_manager_state(manager, coord) != ZCELL_UNLOADED)
        return ZCP_OK;
    uint64_t bytes = cell->package.size;
    int status = zcell_admit(&manager->world, coord, bytes);
    if (status == ZCELL_ERR_BUDGET) {
        size_t evicting;
        if (zcell_make_room(&manager->world, path->start, bytes, 0.0,
                            &evicting) != ZCELL_OK)
            return ZCP_ERR_BUDGET;
        int finished = zcp_finish_evictions(manager);
        if (finished != ZCP_OK)
            return finished;
        status = zcell_admit(&manager->world, coord, bytes);
    }
    if (status == ZCELL_ERR_FULL)
        return ZCP_ERR_CAPACITY;
    if (status == ZCELL_ERR_BUDGET)
        return ZCP_ERR_BUDGET;
    if (status != ZCELL_OK)
        return ZCP_ERR_STATE;
    return zcell_pin(&manager->world, coord) == ZCELL_OK ? ZCP_OK : ZCP_ERR_STATE;
}

static int admit_cells(zcp_manager *manager, const struct path *path)
{
    for (size_t i = 0; i < manager->cell_count; ++i) {
        int status = sync_pin(manager, manager->cells + i);
        if (status != ZCP_OK)
            return status;
    }
    for (size_t i = 0; i < manager->cell_count; ++i) {
        int status = admit(manager, manager->cells + i, path);
        if (status == ZCP_ERR_BUDGET) {
            ++manager->admission_skipped;
            continue;
        }
        if (status != ZCP_OK)
            return status;
    }
    return ZCP_OK;
}

static int prepare_frame(zcp_manager *manager, zcp_frame *frame)
{
    if (!manager || !manager->cells || !frame)
        return ZCP_ERR_ARGUMENT;
    frame->issued_count = frame->cancelled_count = 0;
    frame->bytes_issued = 0;
    if ((!frame->issued && frame->issued_capacity) ||
        (!frame->cancelled && frame->cancelled_capacity))
        return ZCP_ERR_ARGUMENT;
    return ZCP_OK;
}

int zcp_manager_tick(zcp_manager *manager, const struct zgs_view *view,
                     zcp_frame *frame)
{
    int status = prepare_frame(manager, frame);
    if (status != ZCP_OK)
        return status;
    struct path path;
    status = make_path(manager, view, &path);
    if (status != ZCP_OK)
        return status;
    mark_wanted(manager, &path);
    status = cancel_unwanted(manager, frame);
    if (status == ZCP_OK)
        status = zcp_finish_evictions(manager);
    if (status == ZCP_OK)
        status = admit_cells(manager, &path);
    if (status != ZCP_OK)
        return status;
    zcell_update_stats stats;
    if (zcell_update(&manager->world, path.start, path.velocity, &stats) !=
        ZCELL_OK)
        return ZCP_ERR_STATE;
    status = zcp_schedule(manager, &path, frame);
    if (status == ZCP_OK) {
        manager->velocity = path.velocity;
        manager->have_velocity = true;
    }
    return status;
}
