/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zimpostor_internal.h"

static bool mapping_valid(zimp_mapping mapping)
{
    return mapping == HEMI_OCTAHEDRON || mapping == FULL_OCTAHEDRON;
}

static bool grid_valid(zimp_grid grid)
{
    return mapping_valid(grid.mapping) && grid.grid >= 2 && grid.grid <= ZIMP_MAX_GRID;
}

size_t zimp_texel_count(zimp_atlas_layout layout)
{
    if (!grid_valid(layout.views) || layout.tile_side == 0 ||
        layout.tile_side > ZIMP_MAX_TILE_SIDE)
        return 0;
    size_t side = (size_t)layout.views.grid * layout.tile_side;
    if (side > SIZE_MAX / sizeof(zimp_texel) / side)
        return 0;
    return side * side;
}

static double oct_sign(double x)
{
    return x < 0 ? -1 : 1;
}

enum zcontract_err zimp_dir_to_oct(zimp_mapping mapping, zimp_vec dir, zimp_oct *out)
{
    zimp_vec n;
    if (!out || !mapping_valid(mapping) ||
        (mapping == HEMI_OCTAHEDRON && dir.y < 0) || !zimp_unit(dir, &n))
        return ZCONTRACT_INVALID_ARG;

    double norm = fabs(n.x) + fabs(n.y) + fabs(n.z);
    double x = n.x/norm, z = n.z/norm;
    zimp_oct oct = {x, z};
    if (mapping == HEMI_OCTAHEDRON)
        oct = (zimp_oct){x + z, x - z};
    else if (n.y < 0)
        oct = (zimp_oct){(1 - fabs(z))*oct_sign(x), (1 - fabs(x))*oct_sign(z)};
    *out = (zimp_oct){zimp_clamp(oct.u, -1, 1), zimp_clamp(oct.v, -1, 1)};
    return ZCONTRACT_OK;
}

enum zcontract_err zimp_oct_to_dir(zimp_mapping mapping, zimp_oct oct, zimp_vec *out)
{
    if (!out || !mapping_valid(mapping) || !isfinite(oct.u) || !isfinite(oct.v) ||
        fabs(oct.u) > 1 || fabs(oct.v) > 1)
        return ZCONTRACT_INVALID_ARG;

    zimp_vec dir;
    if (mapping == HEMI_OCTAHEDRON) {
        dir = (zimp_vec){(oct.u + oct.v)*0.5, 1 - fmax(fabs(oct.u), fabs(oct.v)),
                         (oct.u - oct.v)*0.5};
    } else {
        dir = (zimp_vec){oct.u, 1 - (fabs(oct.u) + fabs(oct.v)), oct.v};
        if (dir.y < 0) {
            dir.x = (1 - fabs(oct.v))*oct_sign(oct.u);
            dir.z = (1 - fabs(oct.u))*oct_sign(oct.v);
        }
    }
    return zimp_unit(dir, out) ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

/* Along each edge, folding identifies the two mirrored halves. At the
 * corners all four copies represent the south pole. */
static unsigned frame_id(zimp_grid grid, unsigned x, unsigned y)
{
    unsigned last = grid.grid - 1;
    if (grid.mapping == FULL_OCTAHEDRON) {
        bool x_edge = x == 0 || x == last;
        bool y_edge = y == 0 || y == last;
        if (x_edge && y_edge)
            return last*grid.grid + last;
        if (x_edge && y < last - y)
            y = last - y;
        if (y_edge && x < last - x)
            x = last - x;
    }
    return y*grid.grid + x;
}

zimp_basis zimp_frame_basis(zimp_grid grid, unsigned frame)
{
    unsigned last = grid.grid - 1;
    frame = frame_id(grid, frame % grid.grid, frame / grid.grid);
    zimp_oct oct = {2.0*(frame % grid.grid)/last - 1, 2.0*(frame / grid.grid)/last - 1};
    zimp_vec dir;
    zimp_oct_to_dir(grid.mapping, oct, &dir);
    return zimp_basis_from_dir(dir);
}

enum zcontract_err zimp_select_views(zimp_grid grid, zimp_vec dir, zimp_views *out)
{
    zimp_oct oct;
    if (!out || !grid_valid(grid) || zimp_dir_to_oct(grid.mapping, dir, &oct) != ZCONTRACT_OK)
        return ZCONTRACT_INVALID_ARG;

    unsigned last = grid.grid - 1;
    double gx = (oct.u + 1)*0.5*last, gy = (oct.v + 1)*0.5*last;
    unsigned x = (unsigned)fmin(gx, last - 1), y = (unsigned)fmin(gy, last - 1);
    double u = gx - x, v = gy - y;
    zimp_views result;
    if (u + v <= 1) {
        result = (zimp_views){{frame_id(grid, x+1, y), frame_id(grid, x, y+1),
                              frame_id(grid, x, y)}, {u, v, 0}};
    } else {
        result = (zimp_views){{frame_id(grid, x+1, y), frame_id(grid, x, y+1),
                              frame_id(grid, x+1, y+1)}, {1-v, 1-u, 0}};
    }
    double sum = result.weight[0] + result.weight[1];
    result.weight[2] = 1 - sum;
    *out = result;
    return ZCONTRACT_OK;
}
