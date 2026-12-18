/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zriverflow/zriverflow.h"

#include <math.h>
#include <string.h>

struct point {
    double x, z;
};

struct segment {
    struct point a, b; /* Grid coordinates. */
    const zrf_node *up, *down;
    const zrf_reach *reach;
};

struct section {
    double distance, half_width, surface, depth, fraction;
};

static bool network_valid(const zrf_network *n)
{
    return n && n->grid.height_m && n->cells && n->nodes && n->reaches &&
           n->grid.width >= 3 && n->grid.height >= 3 &&
           n->grid.width <= UINT32_MAX / n->grid.height &&
           isfinite(n->grid.cell_size_m) && n->grid.cell_size_m > 0.0 &&
           n->node_count <= n->grid.width * n->grid.height && n->reach_count <= n->node_count;
}

static struct point position(zrf_grid g, size_t cell)
{
    return (struct point){(double)(cell % g.width), (double)(cell / g.width)};
}

static struct segment segment_at(const zrf_network *n, size_t i)
{
    const zrf_node *a, *b;
    const zrf_reach *reach = nullptr;
    if (i < n->reach_count) {
        reach = &n->reaches[i];
        a = &n->nodes[reach->upstream];
        b = &n->nodes[reach->downstream];
    } else {
        a = &n->nodes[i - n->reach_count];
        if (a->incoming || a->downstream != ZRF_NONE)
            return (struct segment){0};
        b = a; /* An isolated outlet is a pool. */
    }
    return (struct segment){position(n->grid, a->cell), position(n->grid, b->cell),
                            a, b, reach};
}

static double mix(double a, double b, double t)
{
    return a * (1.0 - t) + b * t;
}

static struct section section_at(struct segment s, struct point p, double cell_size)
{
    double dx = s.b.x - s.a.x, dz = s.b.z - s.a.z;
    double x = p.x - s.a.x, z = p.z - s.a.z;
    double t = 0.0;
    if (s.reach)
        t = fmin(1.0, fmax(0.0, (x * dx + z * dz) / (dx * dx + dz * dz)));
    return (struct section){
        .distance = hypot(x - t * dx, z - t * dz) * cell_size,
        .half_width = 0.5 * mix(s.up->width_m, s.down->width_m, t),
        .surface = mix(s.up->surface_m, s.down->surface_m, t),
        .depth = mix(s.up->surface_m - s.up->bed_m, s.down->surface_m - s.down->bed_m, t),
        .fraction = t
    };
}

static double bank_radius(double half_width, double cell_size)
{
    return fmax(1.5 * half_width, 0.75 * cell_size);
}

static void cut(zrf_grid g, double *carved, struct segment s, size_t x, size_t z)
{
    struct section cross = section_at(s, (struct point){(double)x, (double)z}, g.cell_size_m);
    double radius = bank_radius(cross.half_width, g.cell_size_m);
    if (cross.distance >= radius)
        return;
    size_t i = z * g.width + x;
    double y;
    if (cross.distance < cross.half_width) {
        double side = cross.distance / cross.half_width;
        y = cross.surface - cross.depth * (1.0 - side * side);
    } else {
        double t = (cross.distance - cross.half_width) / (radius - cross.half_width);
        y = mix(cross.surface, g.height_m[i], t * t * (3.0 - 2.0 * t));
    }
    carved[i] = fmin(carved[i], y);
}

static void carve_segment(zrf_grid g, double *carved, struct segment s)
{
    double pad = bank_radius(0.5 * fmax(s.up->width_m, s.down->width_m),
                             g.cell_size_m) / g.cell_size_m;
    size_t x0 = (size_t)fmax(0.0, ceil(fmin(s.a.x, s.b.x) - pad));
    size_t z0 = (size_t)fmax(0.0, ceil(fmin(s.a.z, s.b.z) - pad));
    size_t x1 = (size_t)fmin((double)(g.width - 1), floor(fmax(s.a.x, s.b.x) + pad));
    size_t z1 = (size_t)fmin((double)(g.height - 1), floor(fmax(s.a.z, s.b.z) + pad));
    for (size_t z = z0; z <= z1; ++z)
        for (size_t x = x0; x <= x1; ++x)
            cut(g, carved, s, x, z);
}

enum zcontract_err zrf_carve_terrain(const zrf_network *n, double *carved, size_t capacity)
{
    if (!network_valid(n) || !carved || carved == n->grid.height_m)
        return ZCONTRACT_INVALID_ARG;
    size_t count = n->grid.width * n->grid.height;
    if (capacity < count)
        return ZCONTRACT_CAPACITY;
    memcpy(carved, n->grid.height_m, count * sizeof(*carved));
    for (size_t i = 0; i < n->reach_count + n->node_count; ++i) {
        struct segment s = segment_at(n, i);
        if (s.up)
            carve_segment(n->grid, carved, s);
    }
    /* Preserve the routed profile where neighboring cuts overlap a center. */
    for (size_t i = 0; i < n->node_count; ++i)
        carved[n->nodes[i].cell] = n->nodes[i].bed_m;
    return ZCONTRACT_OK;
}

static zrf_flow section_flow(struct segment s, struct section cross)
{
    double side = cross.distance / cross.half_width;
    double depth = cross.depth * (1.0 - side * side);
    zrf_flow flow = {
        .in_channel = true, .water_surface_y = cross.surface,
        .bed_y = cross.surface - depth, .water_depth = depth
    };
    if (s.reach) {
        double q_per_width = s.reach->discharge_m3_s / (2.0 * cross.half_width);
        double speed = q_per_width / cross.depth;
        double step = hypot(s.b.x - s.a.x, s.b.z - s.a.z);
        flow.vx = speed * (s.b.x - s.a.x) / step;
        flow.vz = speed * (s.b.z - s.a.z) / step;
        flow.slope = s.reach->slope;
        flow.foam_factor = s.reach->foam_factor;
    }
    return flow;
}

static zrf_flow sample(const zrf_network *n, struct point p)
{
    struct section best = {.distance = INFINITY};
    struct segment selected = {0};
    for (size_t i = 0; i < n->reach_count + n->node_count; ++i) {
        struct segment s = segment_at(n, i);
        if (!s.up)
            continue;
        struct section cross = section_at(s, p, n->grid.cell_size_m);
        bool outgoing = cross.distance == best.distance && cross.fraction == 0.0 &&
                        best.fraction == 1.0;
        if (cross.distance < cross.half_width && (cross.distance < best.distance || outgoing)) {
            best = cross;
            selected = s;
        }
    }
    return selected.up ? section_flow(selected, best) : (zrf_flow){0};
}

enum zcontract_err zrf_sample_flow(const zrf_network *n, double x, double z, zrf_flow *out)
{
    if (!network_valid(n) || !out || !isfinite(x) || !isfinite(z))
        return ZCONTRACT_INVALID_ARG;
    double cell = n->grid.cell_size_m;
    if (x < 0.0 || z < 0.0 || x > (double)(n->grid.width - 1) * cell ||
        z > (double)(n->grid.height - 1) * cell) {
        *out = (zrf_flow){0};
        return ZCONTRACT_OK;
    }
    *out = sample(n, (struct point){x / cell, z / cell});
    return ZCONTRACT_OK;
}
