/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zch_internal.h"

#include <math.h>

bool zch_same_cell(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static double axis_depth(int64_t source, int64_t target, double pos, double size)
{
    if (source == target)
        return INFINITY;
    if (source < target)
        return pos - (double)target * size;
    return ((double)target + 1.0) * size - pos;
}

bool zch_border_crossed(const zch_island *island, const zch_region *target,
                        uint32_t *penetration)
{
    if (!island || !island->source || !target || !target->id || !target->peer)
        return false;
    const zch_region *source = island->source;
    if (source->id == target->id || source->peer == target->peer ||
        zch_same_cell(source->cell, target->cell))
        return false;

    zrep_vec pos = island->members[0].motion.position;
    zcell_coord actual;
    const zcell_config *grid = &island->config.grid;
    if (zcell_coord_of(grid, (zcell_vec3){pos.v[0], pos.v[1], pos.v[2]}, &actual) ||
        !zch_same_cell(actual, target->cell))
        return false;

    double size = grid->cell_size;
    double x = axis_depth(source->cell.x, actual.x, pos.v[0], size);
    double y = axis_depth(source->cell.y, actual.y, pos.v[1], size);
    double z = axis_depth(source->cell.z, actual.z, pos.v[2], size);
    double depth = fmin(x, fmin(y, z));
    if (!(depth > island->config.border_margin_m))
        return false;
    *penetration = (uint32_t)fmin(depth, UINT32_MAX);
    return true;
}

bool zch_can_offer(const zch_island *island, const zch_region *target)
{
    uint32_t penetration;
    if (!island || island->phase != ZCH_IDLE ||
        !zch_border_crossed(island, target, &penetration))
        return false;
    for (size_t i = 0; i < island->member_count; ++i)
        if (penetration < island->members[i].authority.margin)
            return false;
    return true;
}
