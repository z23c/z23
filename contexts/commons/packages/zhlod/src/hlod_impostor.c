/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/*
 * Hemi-octahedral impostor atlas.  Baked views sit on the vertices of an
 * N x N grid; each grid square is two triangles, so the barycentric blend is
 * continuous across every edge.
 */
#include "zhlod/zhlod.h"
#include "hlod_math.h"

static double magnitude(double v)
{
    return v < 0.0 ? -v : v;
}

static int grid_ok(uint32_t grid)
{
    return grid >= ZHLOD_IMPOSTOR_MIN_GRID && grid <= ZHLOD_IMPOSTOR_MAX_GRID;
}

/* Direction to grid coordinates in [0, grid - 1].  Mirroring z keeps the map
 * continuous everywhere; clamping it would tear at the nadir. */
static void encode(uint32_t grid, const float dir[3], double g[2])
{
    const double x = dir[0], y = dir[1], z = magnitude(dir[2]);
    const double sum = magnitude(x) + magnitude(y) + z;
    const double px = sum > 0.0 ? x / sum : 0.0;
    const double py = sum > 0.0 ? y / sum : 0.0;
    const double uv[2] = { px + py, px - py };
    for (int k = 0; k < 2; ++k) {
        double v = (uv[k] * 0.5 + 0.5) * (double)(grid - 1u);
        if (v < 0.0) v = 0.0;
        if (v > (double)(grid - 1u)) v = (double)(grid - 1u);
        g[k] = v;
    }
}

static float unit_clamp(double v)
{
    return v < 0.0 ? 0.0f : v > 1.0 ? 1.0f : (float)v;
}

/* Finite and nonzero. */
static int dir_ok(const float dir[3])
{
    if (!zhlod_finite(dir[0]) || !zhlod_finite(dir[1]) || !zhlod_finite(dir[2]))
        return 0;
    return dir[0] != 0.0f || dir[1] != 0.0f || dir[2] != 0.0f;
}

int zhlod_impostor_blend(uint32_t grid, const float dir[3],
                         zhlod_impostor *out)
{
    double g[2];
    uint32_t cell[2];

    if (!dir || !out || !grid_ok(grid) || !dir_ok(dir)) return ZHLOD_E_ARGS;
    encode(grid, dir, g);
    for (int k = 0; k < 2; ++k) {
        cell[k] = (uint32_t)g[k];
        if (cell[k] > grid - 2u) cell[k] = grid - 2u;
    }
    const double fx = g[0] - cell[0], fy = g[1] - cell[1];
    const uint32_t base = cell[1] * grid + cell[0];
    const int upper = fx + fy > 1.0;
    out->idx[0] = upper ? base + grid + 1u : base;
    out->idx[1] = upper ? base + grid : base + 1u;
    out->idx[2] = upper ? base + 1u : base + grid;
    out->weight[0] = unit_clamp(upper ? fx + fy - 1.0 : 1.0 - fx - fy);
    out->weight[1] = unit_clamp(upper ? 1.0 - fx : fx);
    out->weight[2] = unit_clamp(1.0 - (double)out->weight[0] - out->weight[1]);
    return ZHLOD_OK;
}

int zhlod_impostor_tile_dir(uint32_t grid, uint32_t tile, float dir[3])
{
    if (!dir || !grid_ok(grid) || tile >= grid * grid) return ZHLOD_E_ARGS;
    const double u = 2.0 * (tile % grid) / (double)(grid - 1u) - 1.0;
    const double v = 2.0 * (tile / grid) / (double)(grid - 1u) - 1.0;
    const double x = 0.5 * (u + v), y = 0.5 * (u - v);
    double z = 1.0 - magnitude(x) - magnitude(y);
    if (z < 0.0) z = 0.0;
    const double len = zhlod_sqrt_pos(x * x + y * y + z * z);
    dir[0] = (float)(x / len);
    dir[1] = (float)(y / len);
    dir[2] = (float)(z / len);
    return ZHLOD_OK;
}
