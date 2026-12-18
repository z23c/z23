/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "clip_mesh.h"

#include <float.h>

static bool grid_coordinate(double world, int64_t origin, double spacing, unsigned end,
                            double *grid)
{
    const double lo = (double)origin * spacing;
    const double hi = (double)(origin + end) * spacing;
    if (world < lo || world > hi)
        return false;
    if (world == lo)
        *grid = 0;
    else if (world == hi)
        *grid = end;
    else
        *grid = fmax(0, fmin(end, fma(-(double)origin, spacing, world) / spacing));
    return true;
}

static double edge(struct ztc_point a, struct ztc_point b, double x, double z)
{
    return ((double)b.z - a.z) * (x - a.x) - ((double)b.x - a.x) * (z - a.z);
}

static bool triangle_weights(struct ztc_triangle t, double x, double z, double weights[3])
{
    const int area = ztc_triangle_area(t);
    if (area == 0)
        return false;

    /* Neighboring cells include triangles shifted by stitching. The tolerance
     * covers arithmetic on the bounded grid at their shared edges. */
    const double tolerance = 16 * DBL_EPSILON;
    double sum = 0;
    for (unsigned i = 0; i < 3; ++i) {
        const double numerator = edge(t.point[(i + 1) % 3], t.point[(i + 2) % 3], x, z);
        if (numerator < -tolerance)
            return false;
        weights[i] = fmax(0, numerator);
        sum += weights[i];
    }
    for (unsigned i = 0; i < 3; ++i)
        weights[i] /= sum;
    return true;
}

static struct zterrainclip_surface interpolate(const struct zterrainclip *clip, unsigned level,
                                               struct ztc_triangle triangle,
                                               const double weights[3])
{
    struct zterrainclip_surface result = {.level = level};
    for (unsigned i = 0; i < 3; ++i) {
        const struct ztc_point p = triangle.point[i];
        const struct zterrainclip_surface s = ztc_morph(clip, level, p.x, p.z);
        result.height += weights[i] * s.height;
        result.alpha += weights[i] * s.alpha;
        result.normal.x += weights[i] * s.normal.x;
        result.normal.y += weights[i] * s.normal.y;
        result.normal.z += weights[i] * s.normal.z;
    }
    result.alpha = fmax(0, fmin(1, result.alpha));
    result.normal = ztc_normal(result.normal.x, result.normal.y, result.normal.z);
    return result;
}

static bool sample_level(const struct zterrainclip *clip, unsigned level, double x, double z,
                         struct zterrainclip_surface *out)
{
    const unsigned end = clip->config.grid_size - 1;
    const bool stitched = level + 1 < clip->config.level_count;
    const unsigned cell_x = (unsigned)x, cell_z = (unsigned)z;
    const unsigned lo_x = cell_x == 0 ? 0 : cell_x - 1;
    const unsigned lo_z = cell_z == 0 ? 0 : cell_z - 1;
    for (unsigned j = lo_z; j < end && j <= cell_z + 1; ++j) {
        for (unsigned i = lo_x; i < end && i <= cell_x + 1; ++i) {
            for (unsigned half = 0; half < 2; ++half) {
                const struct ztc_triangle t =
                    ztc_stitch_triangle(end, stitched, ztc_cell_triangle(i, j, half));
                double weights[3];
                if (triangle_weights(t, x, z, weights)) {
                    *out = interpolate(clip, level, t, weights);
                    return true;
                }
            }
        }
    }
    return false;
}

enum zcontract_err zterrainclip_sample_height(const struct zterrainclip *clip, double x, double z,
                                              struct zterrainclip_surface *out)
{
    if (!ztc_ready(clip) || !isfinite(x) || !isfinite(z) || !ztc_output(clip, out, sizeof(*out)))
        return ZCONTRACT_INVALID_ARG;

    const unsigned end = clip->config.grid_size - 1;
    for (unsigned level = 0; level < clip->config.level_count; ++level) {
        const struct zterrainclip_level *l = &clip->levels[level];
        double gx, gz;
        if (!grid_coordinate(x, l->origin_x, l->spacing, end, &gx) ||
            !grid_coordinate(z, l->origin_z, l->spacing, end, &gz))
            continue;
        if (sample_level(clip, level, gx, gz, out))
            return ZCONTRACT_OK;
        return ZCONTRACT_CORRUPT;
    }
    return ZCONTRACT_NOT_FOUND;
}
