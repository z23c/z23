/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double interpolate(double a, double b, double t)
{
    return t <= 0.5 ? a + t * (b - a) : b + (1.0 - t) * (a - b);
}

static double terrain_at(zrt_grid grid, double x, double z)
{
    x = fmin(fmax(0.0, x), (double)(grid.width - 1));
    z = fmin(fmax(0.0, z), (double)(grid.height_count - 1));
    size_t col = (size_t)x;
    size_t row = (size_t)z;
    size_t right = col + (col + 1 < grid.width);
    size_t down = row + (row + 1 < grid.height_count);
    double fx = x - (double)col;
    double fz = z - (double)row;
    const double *top = grid.height + row * grid.width;
    const double *bottom = grid.height + down * grid.width;
    double a = interpolate(top[col], top[right], fx);
    double b = interpolate(bottom[col], bottom[right], fx);
    return interpolate(a, b, fz);
}

static double station_height(zrt_grid grid, struct zcontract_vec3d p)
{
    return terrain_at(grid, p.x / grid.cell_size_m, p.z / grid.cell_size_m);
}

static double grade_bound(double target, double anchor, double run, double grade,
                          double direction)
{
    double reach = run * grade;
    if (reach / run > grade)
        reach = nextafter(reach, 0.0);
    double bound = anchor + direction * reach;
    if (fabs(bound - anchor) / run > grade)
        bound = nextafter(bound, anchor);
    return direction > 0.0 ? fmin(target, bound) : fmax(target, bound);
}

/* Propagate lower and upper grade-limited envelopes in both directions,
 * then fit the tangents midway between them. */
static void fit_tangents(zrt_grid grid, const struct zcontract_vec3d *points,
                         size_t n, double max_grade, zrt_segment *segments)
{
    double low = station_height(grid, points[0]);
    double high = low;
    for (size_t i = 0; i < n; ++i) {
        double run = hypot(points[i + 1].x - points[i].x, points[i + 1].z - points[i].z);
        segments[i] = (zrt_segment){.run_m = run, .start_m = low, .end_m = high};
        double target = station_height(grid, points[i + 1]);
        low = grade_bound(target, low, run, max_grade, 1.0);
        high = grade_bound(target, high, run, max_grade, -1.0);
    }
    for (size_t i = n; i-- > 0;) {
        zrt_segment *segment = &segments[i];
        double upper = segment->end_m;
        segment->end_m = (low + high) * 0.5;
        low = grade_bound(segment->start_m, low, segment->run_m, max_grade, 1.0);
        high = grade_bound(upper, high, segment->run_m, max_grade, -1.0);
        segment->start_m = (low + high) * 0.5;
    }
}

static void fit_curves(zrt_segment *segments, size_t n, double max_grade)
{
    for (size_t i = 0; i < n; ++i) {
        zrt_segment *s = &segments[i];
        if (i > 0)
            s->start_m = segments[i - 1].end_m;
        s->end_m = grade_bound(s->end_m, s->start_m, s->run_m, max_grade, 1.0);
        s->end_m = grade_bound(s->end_m, s->start_m, s->run_m, max_grade, -1.0);
        s->grade = (s->end_m - s->start_m) / s->run_m;
    }
    for (size_t i = 1; i < n; ++i) {
        zrt_segment *before = &segments[i - 1];
        zrt_segment *after = &segments[i];
        double half = 0.5 * fmin(before->run_m, after->run_m);
        before->exit_half_m = after->entry_half_m = half;
        before->after_grade = after->grade;
        after->before_grade = before->grade;
    }
}

double zrt_segment_elevation(const zrt_segment *s, double fraction)
{
    double from_start = fraction * s->run_m;
    double from_end = (1.0 - fraction) * s->run_m;
    if (from_start < s->entry_half_m) {
        double u = 1.0 - from_start / s->entry_half_m;
        return s->start_m + (from_start * s->grade +
               (s->grade - s->before_grade) * (s->entry_half_m * 0.25) * u * u);
    }
    if (from_end < s->exit_half_m) {
        double u = 1.0 - from_end / s->exit_half_m;
        return s->end_m + (-from_end * s->grade +
               (s->after_grade - s->grade) * (s->exit_half_m * 0.25) * u * u);
    }
    return interpolate(s->start_m, s->end_m, fraction);
}

typedef struct {
    double start, delta, border, step;
} grid_axis;

static grid_axis axis_start(double start, double end)
{
    if (end < start)
        return (grid_axis){start, end - start, ceil(start) - 1.0, -1.0};
    return (grid_axis){start, end - start, floor(start) + 1.0, 1.0};
}

static double crossing(grid_axis axis)
{
    return axis.delta == 0.0 ? 1.0 : (axis.border - axis.start) / axis.delta;
}

static double clearance(zrt_grid grid, const zrt_segment *s,
                        grid_axis x, grid_axis z, double t)
{
    return zrt_segment_elevation(s, t) -
           terrain_at(grid, x.start + x.delta * t, z.start + z.delta * t);
}

/* Each grid cell and vertical-curve piece gives a quadratic clearance. */
static void clearance_extrema(double a, double mid, double b, double *low, double *high)
{
    *low = fmin(*low, fmin(a, b));
    *high = fmax(*high, fmax(a, b));
    double q = 2.0 * ((a - mid) + (b - mid));
    double l = b - a - q;
    if (q == 0.0 || l == 0.0 || (l < 0.0) == (q < 0.0) || fabs(l) >= 2.0 * fabs(q))
        return;
    double t = -l / (2.0 * q);
    double extreme = a + t * (l + t * q);
    *low = fmin(*low, extreme);
    *high = fmax(*high, extreme);
}

static zrt_tag classify(zrt_grid grid, const zrt_segment *s, zrt_options options,
                        struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    grid_axis x = axis_start(a.x / grid.cell_size_m, b.x / grid.cell_size_m);
    grid_axis z = axis_start(a.z / grid.cell_size_m, b.z / grid.cell_size_m);
    double entry = s->entry_half_m / s->run_m;
    double exit = 1.0 - s->exit_half_m / s->run_m;
    double first = clearance(grid, s, x, z, 0.0);
    double low = first, high = first;
    for (double t = 0.0; t < 1.0;) {
        double tx = crossing(x);
        double tz = crossing(z);
        double next = fmin(1.0, fmin(tx, tz));
        if (entry > t)
            next = fmin(next, entry);
        if (exit > t)
            next = fmin(next, exit);
        double last = clearance(grid, s, x, z, next);
        double mid = clearance(grid, s, x, z, (t + next) * 0.5);
        clearance_extrema(first, mid, last, &low, &high);
        if (tx <= next)
            x.border += x.step;
        if (tz <= next)
            z.border += z.step;
        first = last;
        t = next;
    }
    double fill_excess = high - options.max_fill_m;
    double cut_excess = -low - options.max_cut_m;
    if (fmax(fill_excess, cut_excess) <= 0.0)
        return ZRT_GRADE;
    return fill_excess > cut_excess ? ZRT_BRIDGE : ZRT_TUNNEL;
}

static bool solve_alias(zrt_grid grid, const struct zcontract_vec3d *points, size_t count,
                        zrt_segment *segments, zrt_earthwork *total)
{
    size_t grid_bytes = grid.width * grid.height_count * sizeof(double);
    size_t segment_bytes = (count - 1) * sizeof(*segments);
    size_t point_bytes = count * sizeof(*points);
    return zrt_overlap(segments, segment_bytes, grid.height, grid_bytes) ||
           zrt_overlap(segments, segment_bytes, points, point_bytes) ||
           zrt_overlap(total, sizeof(*total), grid.height, grid_bytes) ||
           zrt_overlap(total, sizeof(*total), points, point_bytes) ||
           zrt_overlap(total, sizeof(*total), segments, segment_bytes);
}

enum zcontract_err zrt_solve_profile(zrt_grid grid, const struct zcontract_vec3d *points,
                                     size_t count, zrt_options options,
                                     zrt_segment *segments, size_t capacity,
                                     zrt_earthwork *total)
{
    enum zcontract_err error = zrt_validate(grid, points, count, options);
    if (error != ZCONTRACT_OK)
        return error;
    if (!segments || !total)
        return ZCONTRACT_INVALID_ARG;
    if (capacity < count - 1)
        return ZCONTRACT_CAPACITY;
    if (solve_alias(grid, points, count, segments, total))
        return ZCONTRACT_INVALID_ARG;

    size_t n = count - 1;
    fit_tangents(grid, points, n, options.max_grade, segments);
    fit_curves(segments, n, options.max_grade);
    for (size_t i = 0; i < n; ++i)
        segments[i].tag = classify(grid, &segments[i], options, points[i], points[i + 1]);
    zrt_raster(grid, points, count, options, segments, nullptr, nullptr, segments, total);
    return ZCONTRACT_OK;
}
