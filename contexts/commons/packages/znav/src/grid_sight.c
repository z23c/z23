/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znav/znav.h"
#include "znav_internal.h"

#include <math.h>

static int znav_grid_cell_valid(const struct znav_grid *grid, size_t count,
                                uint32_t cell)
{
    return cell < count && znav_weight(grid, cell) > 0.0;
}

static int znav_grid_visibility_valid(const struct znav_grid *grid,
                                      size_t *count, uint32_t from, uint32_t to)
{
    return znavi_grid_valid(grid, count) &&
           znav_grid_cell_valid(grid, *count, from) &&
           znav_grid_cell_valid(grid, *count, to);
}

bool znav_grid_line_of_sight(const struct znav_grid *grid,
                             uint32_t from, uint32_t to)
{
    size_t count;
    uint32_t x;
    uint32_t y;
    uint32_t tx;
    uint32_t ty;
    uint64_t dx;
    uint64_t dy;
    uint64_t ix = 0;
    uint64_t iy = 0;
    int sx;
    int sy;
    if (!znav_grid_visibility_valid(grid, &count, from, to))
        return false;
    x = from % grid->width;
    y = from / grid->width;
    tx = to % grid->width;
    ty = to / grid->width;
    dx = tx > x ? (uint64_t)tx - x : (uint64_t)x - tx;
    dy = ty > y ? (uint64_t)ty - y : (uint64_t)y - ty;
    sx = tx > x ? 1 : -1;
    sy = ty > y ? 1 : -1;
    while (ix < dx || iy < dy) {
        if (ix == dx) {
            y = (uint32_t)((int64_t)y + sy);
            iy++;
        } else if (iy == dy) {
            x = (uint32_t)((int64_t)x + sx);
            ix++;
        } else {
            unsigned _BitInt(128) cross_x =
                (unsigned _BitInt(128))(2 * ix + 1) * dy;
            unsigned _BitInt(128) cross_y =
                (unsigned _BitInt(128))(2 * iy + 1) * dx;
            if (cross_x < cross_y) {
                x = (uint32_t)((int64_t)x + sx);
                ix++;
            } else if (cross_y < cross_x) {
                y = (uint32_t)((int64_t)y + sy);
                iy++;
            } else {
                uint32_t nx = (uint32_t)((int64_t)x + sx);
                uint32_t ny = (uint32_t)((int64_t)y + sy);
                if (!znav_grid_cell_valid(grid, count,
                                          y * grid->width + nx) ||
                    !znav_grid_cell_valid(grid, count,
                                          ny * grid->width + x))
                    return false;
                x = nx;
                y = ny;
                ix++;
                iy++;
            }
        }
        if (!znav_grid_cell_valid(grid, count, y * grid->width + x))
            return false;
    }
    return true;
}

enum znav_status znav_smooth_grid_path(const struct znav_grid *grid,
                                       const uint32_t *path,
                                       size_t path_count,
                                       uint32_t *output,
                                       size_t output_capacity,
                                       size_t *output_count)
{
    size_t count;
    size_t anchor = 0;
    size_t written = 0;
    if (!output_count)
        return ZNAV_INVALID;
    *output_count = 0;
    if (!znavi_grid_valid(grid, &count) || (path_count > 0 && !path))
        return ZNAV_INVALID;
    if (path_count == 0)
        return ZNAV_OK;
    if (!output)
        return ZNAV_NO_SPACE;
    while (anchor < path_count) {
        size_t candidate;
        size_t furthest = anchor;
        if (!znav_grid_cell_valid(grid, count, path[anchor]))
            return ZNAV_INVALID;
        if (written >= output_capacity) {
            *output_count = written;
            return ZNAV_NO_SPACE;
        }
        output[written++] = path[anchor];
        if (anchor + 1 == path_count)
            break;
        for (candidate = anchor + 1; candidate < path_count; candidate++) {
            if (znav_grid_line_of_sight(grid, path[anchor], path[candidate]))
                furthest = candidate;
        }
        if (furthest == anchor)
            return ZNAV_INVALID;
        anchor = furthest;
    }
    *output_count = written;
    return ZNAV_OK;
}
