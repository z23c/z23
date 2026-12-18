/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbakeorch/zbakeorch.h"

static bool grid_is_valid(const struct zbakeorch_cell_grid *grid)
{
    if (!grid || !grid->cells)
        return false;
    size_t count = 1u;
    for (size_t axis = 0u; axis < 3u; ++axis) {
        uint32_t extent = grid->extent[axis];
        if (extent == 0u || count > SIZE_MAX / (size_t)extent)
            return false;
        count *= (size_t)extent;
    }
    return count == grid->cell_count;
}

static bool dirty_is_valid(const struct zbakeorch_cell_grid *grid,
                           const struct zbakeorch_aabb *dirty)
{
    if (!dirty)
        return false;
    for (size_t axis = 0u; axis < 3u; ++axis) {
        if (dirty->min[axis] < 0 || dirty->min[axis] >= dirty->max[axis] ||
            dirty->max[axis] > (int64_t)grid->extent[axis])
            return false;
    }
    return true;
}

static int64_t expanded_min(int64_t value, uint64_t radius)
{
    if (radius > (uint64_t)value)
        return 0;
    return value - (int64_t)radius;
}

static int64_t expanded_max(int64_t value, uint64_t radius, uint32_t extent)
{
    uint64_t room = (uint64_t)((int64_t)extent - value);
    if (radius >= room)
        return (int64_t)extent;
    return value + (int64_t)radius;
}

static struct zbakeorch_aabb invalidation_bounds(
    const struct zbakeorch_cell_grid *grid, const struct zbakeorch_aabb *dirty,
    uint64_t radius, enum zbakeorch_dependency_coverage coverage)
{
    struct zbakeorch_aabb bounds = *dirty;
    if (coverage == ZBAKEORCH_COVERAGE_UNCERTAIN) {
        for (size_t axis = 0u; axis < 3u; ++axis) {
            bounds.min[axis] = expanded_min(dirty->min[axis], radius);
            bounds.max[axis] = expanded_max(dirty->max[axis], radius,
                                            grid->extent[axis]);
        }
    }
    return bounds;
}

static void mark_cells(const struct zbakeorch_cell_grid *grid,
                       const struct zbakeorch_aabb *bounds)
{
    size_t stride_x = 1u;
    size_t stride_y = (size_t)grid->extent[0];
    size_t stride_z = stride_y * (size_t)grid->extent[1];
    for (int64_t z = bounds->min[2]; z < bounds->max[2]; ++z) {
        for (int64_t y = bounds->min[1]; y < bounds->max[1]; ++y) {
            size_t base = (size_t)z * stride_z + (size_t)y * stride_y;
            for (int64_t x = bounds->min[0]; x < bounds->max[0]; ++x)
                grid->cells[base + (size_t)x * stride_x] = 1u;
        }
    }
}

bool zbakeorch_invalidate_cells(const struct zbakeorch_cell_grid *grid,
                                const struct zbakeorch_aabb *dirty,
                                uint64_t indirect_bounce_radius_cells,
                                enum zbakeorch_dependency_coverage coverage,
                                struct zbakeorch_aabb *out_invalidated)
{
    if (!out_invalidated || !grid_is_valid(grid) ||
        !dirty_is_valid(grid, dirty) ||
        (coverage != ZBAKEORCH_COVERAGE_COMPLETE &&
         coverage != ZBAKEORCH_COVERAGE_UNCERTAIN))
        return false;
    struct zbakeorch_aabb bounds = invalidation_bounds(
        grid, dirty, indirect_bounce_radius_cells, coverage);
    mark_cells(grid, &bounds);
    *out_invalidated = bounds;
    return true;
}
