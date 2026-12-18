/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static bool bounded(double value)
{
    return fabs(value) <= ZRT_MAX_MAGNITUDE;
}

static bool options_valid(zrt_options o)
{
    return o.max_grade > 0.0 && bounded(o.max_grade) &&
           o.max_cut_m >= 0.0 && bounded(o.max_cut_m) &&
           o.max_fill_m >= 0.0 && bounded(o.max_fill_m) &&
           o.road_half_w > 0.0 && bounded(o.road_half_w) &&
           o.blend_w > 0.0 && bounded(o.blend_w) &&
           fabs(o.bank_rad) < 0x1.921fb54442d18p+0;
}

static bool grid_shape_valid(zrt_grid grid)
{
    return grid.height && grid.width && grid.height_count &&
           (double)grid.width <= 0x1p50 && (double)grid.height_count <= 0x1p50 &&
           grid.width <= SIZE_MAX / sizeof(double) / grid.height_count &&
           grid.cell_size_m >= ZRT_MIN_DISTANCE && bounded(grid.cell_size_m) &&
           (double)(grid.width - 1) * grid.cell_size_m <= ZRT_MAX_MAGNITUDE &&
           (double)(grid.height_count - 1) * grid.cell_size_m <= ZRT_MAX_MAGNITUDE;
}

static bool point_valid(zrt_grid grid, struct zcontract_vec3d p)
{
    return p.x >= 0.0 && p.x <= (double)(grid.width - 1) * grid.cell_size_m &&
           p.z >= 0.0 && p.z <= (double)(grid.height_count - 1) * grid.cell_size_m &&
           isfinite(p.y);
}

enum zcontract_err zrt_validate(zrt_grid grid, const struct zcontract_vec3d *points,
                                 size_t count, zrt_options options)
{
    if (!points || count < 2 || count > SIZE_MAX / sizeof(*points) ||
        count - 1 > SIZE_MAX / sizeof(zrt_segment) ||
        !grid_shape_valid(grid) || !options_valid(options))
        return ZCONTRACT_INVALID_ARG;
    size_t cells = grid.width * grid.height_count;
    if (grid.count < cells)
        return ZCONTRACT_CAPACITY;
    for (size_t i = 0; i < cells; ++i)
        if (!bounded(grid.height[i]))
            return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < count; ++i)
        if (!point_valid(grid, points[i]))
            return ZCONTRACT_INVALID_ARG;
    for (size_t i = 1; i < count; ++i)
        if (hypot(points[i].x - points[i - 1].x, points[i].z - points[i - 1].z) <
            ZRT_MIN_DISTANCE)
            return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

bool zrt_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t first = (uintptr_t)a, second = (uintptr_t)b;
    return first <= second ? second - first < a_size : first - second < b_size;
}

typedef struct {
    size_t index;
    double distance, lateral, fraction;
} road_hit;

static road_hit nearest(const struct zcontract_vec3d *points, size_t count,
                        const zrt_segment *segments, double x, double z)
{
    road_hit hit = {.distance = INFINITY};
    for (size_t i = 0; i + 1 < count; ++i) {
        double vx = points[i + 1].x - points[i].x;
        double vz = points[i + 1].z - points[i].z;
        double dx = x - points[i].x, dz = z - points[i].z;
        double fraction = (dx * vx + dz * vz) / (vx * vx + vz * vz);
        double lateral = (vx * dz - vz * dx) / segments[i].run_m;
        double distance = fabs(lateral);
        if (fraction <= 0.0)
            distance = hypot(dx, dz);
        if (fraction >= 1.0)
            distance = hypot(x - points[i + 1].x, z - points[i + 1].z);
        if (distance < hit.distance)
            hit = (road_hit){i, distance, lateral, fmin(1.0, fmax(0.0, fraction))};
    }
    return hit;
}

static double target_at(const zrt_segment *s, road_hit hit, zrt_options o,
                        double cross_slope, double original, uint8_t *surface)
{
    double distance = hit.distance;
    if (distance > o.road_half_w && distance - o.road_half_w > o.blend_w)
        return original;
    if (s->tag == ZRT_BRIDGE) {
        *surface = ZRT_BRIDGE_SHADOW;
        return original;
    }
    if (s->tag == ZRT_TUNNEL) {
        *surface = ZRT_TUNNEL_OVERBURDEN;
        return original;
    }
    double bed = zrt_segment_elevation(s, hit.fraction) + hit.lateral * cross_slope;
    if (distance <= o.road_half_w) {
        *surface = ZRT_ROADBED;
        return bed;
    }
    *surface = ZRT_SHOULDER;
    double t = (distance - o.road_half_w) / o.blend_w;
    double weight = (1.0 - t) * (1.0 - t) * (1.0 + 2.0 * t);
    return original + weight * (bed - original);
}

static void add_volume(zrt_earthwork *segment, zrt_earthwork *total, double volume)
{
    if (volume < 0.0) {
        segment->cut_m3 -= volume;
        total->cut_m3 -= volume;
    } else {
        segment->fill_m3 += volume;
        total->fill_m3 += volume;
    }
}

void zrt_raster(zrt_grid grid, const struct zcontract_vec3d *points, size_t count,
                zrt_options o, const zrt_segment *segments,
                double *destination, uint8_t *mask, zrt_segment *volumes,
                zrt_earthwork *total)
{
    size_t cells = grid.width * grid.height_count;
    double cross_slope = tan(o.bank_rad);
    double area = grid.cell_size_m * grid.cell_size_m;
    if (total)
        *total = (zrt_earthwork){0};
    if (destination)
        memcpy(destination, grid.height, cells * sizeof(*destination));
    for (size_t i = 0; i < cells; ++i) {
        double x = (double)(i % grid.width) * grid.cell_size_m;
        double z = (double)(i / grid.width) * grid.cell_size_m;
        road_hit hit = nearest(points, count, segments, x, z);
        uint8_t surface = ZRT_NATURAL;
        double original = grid.height[i];
        double target = target_at(&segments[hit.index], hit, o, cross_slope, original, &surface);
        if (mask)
            mask[i] = surface;
        if (surface != ZRT_ROADBED && surface != ZRT_SHOULDER)
            continue;
        if (destination)
            destination[i] = target;
        if (volumes)
            add_volume(&volumes[hit.index].earthwork, total, (target - original) * area);
    }
}

static bool segment_valid(const zrt_segment *s, struct zcontract_vec3d a,
                          struct zcontract_vec3d b)
{
    return s->run_m == hypot(b.x - a.x, b.z - a.z) &&
           bounded(s->start_m) && bounded(s->end_m) &&
           fabs(s->grade) <= ZRT_MAX_MAGNITUDE * 2.0 &&
           fabs(s->before_grade) <= ZRT_MAX_MAGNITUDE * 2.0 &&
           fabs(s->after_grade) <= ZRT_MAX_MAGNITUDE * 2.0 &&
           s->entry_half_m >= 0.0 && s->entry_half_m <= 0.5 * s->run_m &&
           s->exit_half_m >= 0.0 && s->exit_half_m <= 0.5 * s->run_m &&
           s->tag >= ZRT_GRADE && s->tag <= ZRT_TUNNEL;
}

static bool conform_alias(zrt_grid grid, const struct zcontract_vec3d *points, size_t count,
                          const zrt_segment *segments, double *destination, uint8_t *mask)
{
    size_t cells = grid.width * grid.height_count;
    size_t grid_bytes = cells * sizeof(*destination);
    size_t point_bytes = count * sizeof(*points);
    size_t segment_bytes = (count - 1) * sizeof(*segments);
    return zrt_overlap(destination, grid_bytes, grid.height, grid_bytes) ||
           zrt_overlap(destination, grid_bytes, points, point_bytes) ||
           zrt_overlap(destination, grid_bytes, segments, segment_bytes) ||
           zrt_overlap(destination, grid_bytes, mask, cells) ||
           zrt_overlap(mask, cells, grid.height, grid_bytes) ||
           zrt_overlap(mask, cells, points, point_bytes) ||
           zrt_overlap(mask, cells, segments, segment_bytes);
}

enum zcontract_err zrt_conform_terrain(zrt_grid grid, const struct zcontract_vec3d *points,
                                       size_t count, zrt_options options,
                                       const zrt_segment *segments, size_t segment_count,
                                       double *destination, size_t destination_count,
                                       uint8_t *surface_mask, size_t mask_count)
{
    enum zcontract_err error = zrt_validate(grid, points, count, options);
    if (error != ZCONTRACT_OK)
        return error;
    if (!destination || !surface_mask || !segments)
        return ZCONTRACT_INVALID_ARG;
    size_t cells = grid.width * grid.height_count;
    if (destination_count < cells || mask_count < cells || segment_count < count - 1)
        return ZCONTRACT_CAPACITY;
    if (conform_alias(grid, points, count, segments, destination, surface_mask))
        return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i + 1 < count; ++i)
        if (!segment_valid(&segments[i], points[i], points[i + 1]))
            return ZCONTRACT_INVALID_ARG;

    zrt_raster(grid, points, count, options, segments, destination, surface_mask, nullptr, nullptr);
    return ZCONTRACT_OK;
}
