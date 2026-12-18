/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zriverflow/zriverflow.h"

#include <float.h>
#include <math.h>

static const int dx[] = {-1, 0, 1, -1, 1, -1, 0, 1};
static const int dz[] = {-1, -1, -1, 0, 0, 1, 1, 1};

static bool storage_present(zrf_grid g, zrf_storage s, const zrf_network *out)
{
    return out && g.height_m && s.cells && s.nodes && s.reaches && s.heap && s.order;
}

static enum zcontract_err validate_capacity(zrf_grid g, zrf_storage s)
{
    if (g.width < 3 || g.height < 3 || g.channel_threshold <= 0)
        return ZCONTRACT_INVALID_ARG;
    if (g.width > UINT32_MAX / g.height || g.width > SIZE_MAX / sizeof(zrf_reach) / g.height ||
        g.width > SIZE_MAX / sizeof(zrf_node) / g.height)
        return ZCONTRACT_OUT_OF_RANGE;
    size_t n = g.width * g.height;
    if (g.height_count < n || s.cell_capacity < n || s.node_capacity < n ||
        s.reach_capacity < n || s.scratch_capacity < n)
        return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

static enum zcontract_err validate_units(zrf_grid g)
{
    if (!isfinite(g.cell_size_m) || !isfinite(g.rainfall_m_per_s) ||
        g.cell_size_m <= 0.0 || g.rainfall_m_per_s < 0.0)
        return ZCONTRACT_INVALID_ARG;
    if (g.cell_size_m < 1e-6 || g.cell_size_m > 1e9 || g.rainfall_m_per_s > 1e3 ||
        (g.rainfall_m_per_s > 0.0 && g.rainfall_m_per_s < 1e-15))
        return ZCONTRACT_OUT_OF_RANGE;
    size_t n = g.width * g.height;
    for (size_t i = 0; i < n; ++i) {
        if (!isfinite(g.height_m[i]))
            return ZCONTRACT_INVALID_ARG;
        if (fabs(g.height_m[i]) > 1e12)
            return ZCONTRACT_OUT_OF_RANGE;
    }
    return ZCONTRACT_OK;
}

static size_t neighbor(zrf_grid g, size_t i, unsigned d)
{
    size_t x = i % g.width, z = i / g.width;
    /* Unsigned wrap places a negative index beyond the opposite boundary. */
    x += (size_t)dx[d];
    z += (size_t)dz[d];
    return x < g.width && z < g.height ? z * g.width + x : ZRF_NONE;
}

static double step_units(size_t width, size_t i, size_t j)
{
    bool diagonal = i % width != j % width && i / width != j / width;
    return diagonal ? 1.4142135623730950488 : 1.0;
}

static bool earlier(const zrf_cell *cells, size_t a, size_t b)
{
    double x = cells[a].filled_m, y = cells[b].filled_m;
    return x < y || (x == y && a < b);
}

static void push(zrf_storage s, size_t end, size_t cell)
{
    while (end) {
        size_t parent = (end - 1) / 2;
        if (!earlier(s.cells, cell, s.heap[parent]))
            break;
        s.heap[end] = s.heap[parent];
        end = parent;
    }
    s.heap[end] = cell;
}

static size_t pop(zrf_storage s, size_t length)
{
    size_t root = s.heap[0], tail = s.heap[length], i = 0;
    while (i < length / 2) {
        size_t child = 2 * i + 1;
        if (child + 1 < length && earlier(s.cells, s.heap[child + 1], s.heap[child]))
            ++child;
        if (!earlier(s.cells, s.heap[child], tail))
            break;
        s.heap[i] = s.heap[child];
        i = child;
    }
    s.heap[i] = tail;
    return root;
}

static size_t seed_perimeter(zrf_grid g, zrf_storage s)
{
    size_t queued = 0, n = g.width * g.height;
    for (size_t i = 0; i < n; ++i) {
        size_t x = i % g.width, z = i / g.width;
        s.cells[i] = (zrf_cell){.downstream = ZRF_NONE, .node = ZRF_NONE, .strahler = 1};
        if (x == 0 || z == 0 || x == g.width - 1 || z == g.height - 1) {
            s.cells[i].filled_m = g.height_m[i];
            s.cells[i].accumulation = 1;
            push(s, queued++, i);
        }
    }
    return queued;
}

static void flood(zrf_grid g, zrf_storage s)
{
    size_t queued = seed_perimeter(g, s), count = 0;
    while (queued) {
        size_t i = pop(s, --queued);
        s.order[count++] = i;
        for (unsigned d = 0; d < 8; ++d) {
            size_t j = neighbor(g, i, d);
            if (j == ZRF_NONE || s.cells[j].accumulation)
                continue;
            s.cells[j].accumulation = 1;
            s.cells[j].filled_m = fmax(g.height_m[j], s.cells[i].filled_m);
            s.cells[j].downstream = i;
            push(s, queued++, j);
        }
    }
}

static void route(zrf_grid g, zrf_storage s)
{
    size_t n = g.width * g.height;
    for (size_t k = 0; k < n; ++k) {
        size_t i = s.order[k];
        zrf_cell *cell = &s.cells[i];
        if (cell->downstream == ZRF_NONE)
            continue;
        double best = 0.0;
        for (unsigned d = 0; d < 8; ++d) {
            size_t j = neighbor(g, i, d);
            if (j == ZRF_NONE || s.cells[j].filled_m >= cell->filled_m)
                continue;
            /* The common cell size cancels. Scale the drop before ranking tiny gradients. */
            double drop = (cell->filled_m - s.cells[j].filled_m) * 0x1p64;
            double slope = drop / step_units(g.width, i, j);
            if (slope > best) {
                best = slope;
                cell->downstream = j;
            }
        }
    }
}

static void accumulate(zrf_grid g, zrf_storage s)
{
    /* Heap entries now track whether the maximum donor order has occurred twice. */
    size_t n = g.width * g.height;
    for (size_t i = 0; i < n; ++i)
        s.heap[i] = 0;
    for (size_t k = n; k > 0; --k) {
        size_t i = s.order[k - 1];
        zrf_cell *cell = &s.cells[i];
        cell->strahler += (uint8_t)s.heap[i];
        size_t j = cell->downstream;
        if (j == ZRF_NONE)
            continue;
        zrf_cell *down = &s.cells[j];
        if (down->accumulation > 1 && cell->strahler == down->strahler)
            s.heap[j] = 1;
        if (cell->strahler > down->strahler) {
            down->strahler = cell->strahler;
            s.heap[j] = 0;
        }
        down->accumulation += cell->accumulation;
    }
}

static void channel_inputs(zrf_grid g, zrf_storage s, zrf_node *node)
{
    size_t i = node->cell, local_cells = s.cells[i].accumulation;
    double incoming_q = 0.0;
    for (unsigned d = 0; d < 8; ++d) {
        size_t j = neighbor(g, i, d);
        if (j == ZRF_NONE || s.cells[j].downstream != i || s.cells[j].node == ZRF_NONE)
            continue;
        ++node->incoming;
        local_cells -= s.cells[j].accumulation;
        incoming_q += s.nodes[s.cells[j].node].discharge_m3_s;
    }
    node->local_m3_s = (double)local_cells * (g.rainfall_m_per_s * g.cell_size_m * g.cell_size_m);
    node->discharge_m3_s = incoming_q + node->local_m3_s;
    if (node->incoming == 0)
        node->flags |= ZRF_SPRING;
    if (node->incoming >= 2)
        node->flags |= ZRF_CONFLUENCE;
}

static double routing_slope(zrf_grid g, zrf_storage s, size_t i)
{
    size_t j = s.cells[i].downstream;
    if (j != ZRF_NONE)
        return (s.cells[i].filled_m - s.cells[j].filled_m) /
               (g.cell_size_m * step_units(g.width, i, j));
    double slope = 0.0;
    for (unsigned d = 0; d < 8; ++d) {
        size_t k = neighbor(g, i, d);
        if (k != ZRF_NONE && s.cells[k].downstream == i && s.cells[k].node != ZRF_NONE)
            slope = fmax(slope, (s.cells[k].filled_m - s.cells[i].filled_m) /
                                (g.cell_size_m * step_units(g.width, k, i)));
    }
    return slope;
}

static double normal_depth(zrf_node *node, double slope)
{
    double q = node->discharge_m3_s;
    double w = 2.0 * sqrt(q), d = 0.35 * pow(q, 0.4);
    double radius = (w * d) / (w + 2.0 * d);
    /* Scaling both dimensions by k scales rectangular Manning discharge by k^(8/3). */
    double normal_q = w * d * pow(radius, 2.0 / 3.0) * sqrt(fmax(slope, 0.0001)) / 0.035;
    double scale = pow(q / normal_q, 3.0 / 8.0);
    node->width_m = w * scale;
    return d * scale;
}

static size_t extract_nodes(zrf_grid g, zrf_storage s)
{
    size_t count = 0;
    for (size_t k = g.width * g.height; k > 0; --k) {
        size_t i = s.order[k - 1];
        if (s.cells[i].accumulation < (uint64_t)g.channel_threshold)
            continue;
        s.cells[i].node = count;
        s.nodes[count++] = (zrf_node){
            .cell = i, .downstream = ZRF_NONE, .strahler = s.cells[i].strahler,
            .bed_m = DBL_MAX, .surface_m = DBL_MAX
        };
    }
    for (size_t k = 0; k < count; ++k) {
        zrf_node *node = &s.nodes[k];
        channel_inputs(g, s, node);
        double d = normal_depth(node, routing_slope(g, s, node->cell));
        double ceiling = fmin(g.height_m[node->cell], node->surface_m);
        node->bed_m = fmin(node->bed_m, fmin(ceiling - d, nextafter(ceiling, -INFINITY)));
        node->surface_m = fmin(ceiling, fmax(node->bed_m + d, nextafter(node->bed_m, INFINITY)));
        size_t j = s.cells[node->cell].downstream;
        if (j == ZRF_NONE) {
            node->flags |= ZRF_OUTLET;
            continue;
        }
        node->downstream = s.cells[j].node;
        zrf_node *down = &s.nodes[node->downstream];
        down->bed_m = fmin(down->bed_m, nextafter(node->bed_m, -INFINITY));
        down->surface_m = fmin(down->surface_m, node->surface_m);
    }
    return count;
}

static size_t extract_reaches(zrf_grid g, zrf_storage s, size_t count)
{
    size_t reaches = 0;
    for (size_t i = 0; i < count; ++i) {
        zrf_node *a = &s.nodes[i];
        if (a->downstream == ZRF_NONE)
            continue;
        const zrf_node *b = &s.nodes[a->downstream];
        double length = g.cell_size_m * step_units(g.width, a->cell, b->cell);
        double width = (a->width_m + b->width_m) * 0.5;
        double depth = ((a->surface_m - a->bed_m) + (b->surface_m - b->bed_m)) * 0.5;
        double slope = (a->bed_m - b->bed_m) / length;
        double speed = a->discharge_m3_s / (width * depth);
        double foam = fmin(1.0, slope * 5.0) * fmin(1.0, speed);
        if (slope >= 0.12)
            a->flags |= ZRF_WATERFALL;
        s.reaches[reaches++] = (zrf_reach){
            .upstream = i, .downstream = a->downstream, .length_m = length,
            .discharge_m3_s = a->discharge_m3_s, .width_m = width, .depth_m = depth,
            .speed_m_s = speed, .slope = slope, .foam_factor = foam
        };
    }
    return reaches;
}

enum zcontract_err zrf_build(zrf_grid g, zrf_storage s, zrf_network *out)
{
    if (!storage_present(g, s, out))
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err error = validate_capacity(g, s);
    if (error != ZCONTRACT_OK)
        return error;
    error = validate_units(g);
    if (error != ZCONTRACT_OK)
        return error;
    flood(g, s);
    route(g, s);
    accumulate(g, s);
    size_t nodes = g.rainfall_m_per_s > 0.0 ? extract_nodes(g, s) : 0;
    size_t reaches = extract_reaches(g, s, nodes);
    *out = (zrf_network){g, s.cells, s.nodes, s.reaches, nodes, reaches};
    return ZCONTRACT_OK;
}
