/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct { const void *data; size_t count, size; } span;

double *ztb_layer(ztb_field f, unsigned layer)
{
    if (!layer) return f.height;
    if (layer < ZTB_WATER_PLANE) return f.splat[layer - ZTB_FIRST_SPLAT];
    if (layer == ZTB_WATER_PLANE) return f.water_height;
    return f.foliage[layer - ZTB_FIRST_FOLIAGE];
}

bool ztb_separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && n <= UINTPTR_MAX - x && m <= UINTPTR_MAX - y &&
           (x + n <= y || y + m <= x);
}

static size_t spans(const ztb_editor *e, ztb_field f, ztb_storage s, span out[17])
{
    size_t n = 0;
    out[n++] = (span){e, 1, sizeof *e};
    for (unsigned k = 0; k < ZTB_LAYERS; ++k)
        out[n++] = (span){ztb_layer(f, k), f.count, sizeof(double)};
    out[n++] = (span){s.heights, f.count, sizeof *s.heights};
    out[n++] = (span){s.heads, f.count, sizeof *s.heads};
    out[n++] = (span){s.pending, s.pending_capacity, sizeof *s.pending};
    out[n++] = (span){s.deltas, s.delta_capacity, sizeof *s.deltas};
    out[n++] = (span){s.strokes, s.stroke_capacity, sizeof *s.strokes};
    if (s.nodes) out[n++] = (span){s.nodes, s.node_capacity, sizeof *s.nodes};
    return n;
}

bool ztb_external(const ztb_editor *e, const void *p, size_t n)
{
    span list[17];
    size_t count = spans(e, e->field, e->storage, list);
    for (size_t i = 0; i < count; ++i)
        if (!ztb_separate(p, n, list[i].data, list[i].count * list[i].size))
            return false;
    return true;
}

static enum zcontract_err check_spans(const span *list, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!list[i].data || !list[i].count) return ZCONTRACT_INVALID_ARG;
        if (list[i].count > (UINTPTR_MAX - (uintptr_t)list[i].data) / list[i].size ||
            list[i].count > SIZE_MAX / list[i].size) return ZCONTRACT_OVERFLOW;
        for (size_t j = 0; j < i; ++j)
            if (!ztb_separate(list[i].data, list[i].count * list[i].size,
                              list[j].data, list[j].count * list[j].size))
                return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

bool ztb_elevation(double y)
{
    return fabs(y) <= ZTB_ELEVATION_LIMIT;
}

static bool unit(double value)
{
    return value >= 0 && value <= 1;
}

static bool valid_cell(ztb_field f, size_t i)
{
    if (!ztb_elevation(f.height[i])) return false;
    if (f.water_height[i] != ZTB_DRY && !ztb_elevation(f.water_height[i])) return false;
    double total = 0;
    for (unsigned k = 0; k < ZTB_CHANNELS; ++k) {
        if (!unit(f.splat[k][i]) || !unit(f.foliage[k][i])) return false;
        total += f.splat[k][i];
    }
    return fabs(total - 1) < 1e-6;
}

static size_t tree_nodes(ztb_field f)
{
    return f.width == f.depth ? ztr_node_count(f.width) : 0;
}

void ztb_update_bounds(ztb_editor *e)
{
    ztb_field f = e->field;
    if (e->storage.nodes) {
        ztr_grid g = {f.height, f.count, f.width, f.spacing};
        // Geometry and all height values were validated before publication.
        ztr_build(&e->tree, g, e->storage.nodes, e->storage.node_capacity);
        e->bounds = e->tree.nodes[0];
        return;
    }
    ztr_bounds bounds = {f.height[0], f.height[0]};
    for (size_t i = 1; i < f.count; ++i) {
        bounds.low = fmin(bounds.low, f.height[i]);
        bounds.high = fmax(bounds.high, f.height[i]);
    }
    e->bounds = bounds;
}

static enum zcontract_err check_geometry(ztb_field f, ztb_storage s)
{
    if (!f.width || !f.depth || !(f.spacing >= 1e-6 && f.spacing <= 1e6))
        return ZCONTRACT_INVALID_ARG;
    if (f.width > (UINT32_MAX / ZTB_LAYERS) / f.depth ||
        s.pending_capacity > UINT32_MAX) return ZCONTRACT_OVERFLOW;
    if (f.count != f.width * f.depth || (!s.nodes && s.node_capacity))
        return ZCONTRACT_INVALID_ARG;
    if (s.nodes && !tree_nodes(f)) return ZCONTRACT_INVALID_ARG;
    if (s.nodes && s.node_capacity < tree_nodes(f)) return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

enum zcontract_err ztb_init(ztb_editor *e, ztb_field f, ztb_storage s)
{
    enum zcontract_err err = check_geometry(f, s);
    if (err != ZCONTRACT_OK) return err;
    span list[17];
    size_t count = spans(e, f, s, list);
    err = check_spans(list, count);
    if (err != ZCONTRACT_OK) return err;
    for (size_t i = 0; i < f.count; ++i)
        if (!valid_cell(f, i)) return ZCONTRACT_INVALID_ARG;

    *e = (ztb_editor){.field = f, .storage = s, .ready = true};
    for (size_t i = 0; i < f.count; ++i) s.heads[i] = UINT32_MAX;
    ztb_update_bounds(e);
    return ZCONTRACT_OK;
}

double ztb_water_depth(const ztb_editor *e, size_t i)
{
    if (!e || !e->ready || i >= e->field.count) return 0;
    return fmax(0, e->field.water_height[i] - e->field.height[i]);
}

void ztb_mark(const ztb_editor *e, ztb_dirty *d, uint32_t key)
{
    static const unsigned bits[ZTB_LAYERS] = {
        ZTB_HEIGHT, ZTB_SPLAT, ZTB_SPLAT, ZTB_SPLAT, ZTB_SPLAT,
        ZTB_WATER_HEIGHT, ZTB_FOLIAGE, ZTB_FOLIAGE, ZTB_FOLIAGE, ZTB_FOLIAGE
    };
    size_t i = key / ZTB_LAYERS;
    size_t x = i % e->field.width, z = i / e->field.width;
    if (!d->layers) *d = (ztb_dirty){x, z, x + 1, z + 1, 0};
    if (x < d->x0) d->x0 = x;
    if (z < d->z0) d->z0 = z;
    if (x >= d->x1) d->x1 = x + 1;
    if (z >= d->z1) d->z1 = z + 1;
    d->layers |= bits[key % ZTB_LAYERS];
}
