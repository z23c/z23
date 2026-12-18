/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool valid_ramp(const ztb_brush *b)
{
    return ztb_elevation(b->x) && ztb_elevation(b->z) &&
           ztb_elevation(b->ramp_x) && ztb_elevation(b->ramp_z) &&
           ztb_elevation(b->ramp_start) && ztb_elevation(b->ramp_end) &&
           (b->ramp_x != b->x || b->ramp_z != b->z);
}

static bool valid_mode(const ztb_brush *b)
{
    switch (b->mode) {
    case ZTB_RAMP:
        return valid_ramp(b);
    case ZTB_WATER:
    case ZTB_FLATTEN:
        return ztb_elevation(b->target);
    case ZTB_THERMAL_EROSION:
        return isfinite(b->talus) && b->talus >= 0;
    case ZTB_MATERIAL_SPLAT:
        return b->channel < ZTB_CHANNELS;
    case ZTB_VEGETATION:
        return b->channel < ZTB_CHANNELS && b->target >= 0 && b->target <= 1 &&
               isfinite(b->max_slope) && b->max_slope >= 0;
    default:
        return true;
    }
}

static bool valid_brush(const ztb_brush *b)
{
    return b->mode >= ZTB_RAISE && b->mode <= ZTB_VEGETATION &&
           b->falloff >= ZTB_SMOOTHSTEP && b->falloff <= ZTB_FLAT &&
           isfinite(b->x) && isfinite(b->z) && isfinite(b->radius) && b->radius > 0 &&
           isfinite(b->strength) && b->strength >= 0 && valid_mode(b);
}

static size_t clamp_index(double position, size_t limit)
{
    return (size_t)fmax(0, fmin(position, (double)limit));
}

static ztb_dirty area(ztb_field f, const ztb_brush *b)
{
    // Keep a one-sample margin for rounding when converting metres to indices.
    // The distance test decides which samples are actually covered.
    return (ztb_dirty){
        clamp_index(ceil((b->x - b->radius) / f.spacing) - 1, f.width),
        clamp_index(ceil((b->z - b->radius) / f.spacing) - 1, f.depth),
        clamp_index(floor((b->x + b->radius) / f.spacing) + 2, f.width),
        clamp_index(floor((b->z + b->radius) / f.spacing) + 2, f.depth),
        0
    };
}

double ztb_weight(const ztb_dab *d, size_t x, size_t z)
{
    const ztb_brush *b = d->brush;
    double spacing = d->editor->field.spacing;
    double r = hypot(((double)x * spacing - b->x) / b->radius,
                     ((double)z * spacing - b->z) / b->radius);
    if (r > 1) return 0;
    double t = 1 - r;
    switch (b->falloff) {
    case ZTB_SMOOTHSTEP: return t * t * (3 - 2 * t);
    case ZTB_GAUSSIAN: return (exp(-4 * r * r) - exp(-4.0)) / (1 - exp(-4.0));
    case ZTB_LINEAR: return t;
    default: return 1;
    }
}

static void prepare_height(const ztb_dab *d)
{
    if (d->brush->mode >= ZTB_THERMAL_EROSION) {
        ztb_erode(d);
        return;
    }
    ztb_field f = d->editor->field;
    for (size_t z = d->area.z0; z < d->area.z1; ++z)
        for (size_t x = d->area.x0; x < d->area.x1; ++x)
            d->editor->storage.heights[z * f.width + x] =
                ztb_sculpt(d, x, z, ztb_weight(d, x, z));
}

static enum zcontract_err scan(const ztb_dab *d, ztb_dirty *dirty, bool write)
{
    ztb_editor *e = d->editor;
    size_t needed = e->pending_count;
    for (size_t z = d->area.z0; z < d->area.z1; ++z) {
        for (size_t x = d->area.x0; x < d->area.x1; ++x) {
            size_t i = z * e->field.width + x;
            double values[ZTB_CHANNELS];
            double weight = ztb_weight(d, x, z);
            if (!weight) continue;
            unsigned first = 0;
            unsigned count = 1;
            if (d->brush->mode < ZTB_MATERIAL_SPLAT) {
                values[0] = e->storage.heights[i];
                if (!ztb_elevation(values[0])) return ZCONTRACT_OUT_OF_RANGE;
            } else {
                first = ztb_paint(d, i, weight, values);
                count = first == ZTB_FIRST_SPLAT ? ZTB_CHANNELS : 1;
            }
            for (unsigned j = 0; j < count; ++j) {
                unsigned layer = first + j;
                uint32_t key = (uint32_t)(i * ZTB_LAYERS + layer);
                if (memcmp(&ztb_layer(e->field, layer)[i], &values[j], sizeof(double)) == 0)
                    continue;
                if (write) {
                    ztb_record(e, key, &values[j], dirty);
                } else if (ztb_find(e, key) == UINT32_MAX) {
                    if (needed >= e->storage.pending_capacity ||
                        needed >= e->storage.delta_capacity) return ZCONTRACT_CAPACITY;
                    ++needed;
                }
            }
        }
    }
    return ZCONTRACT_OK;
}

enum zcontract_err ztb_apply_brush(ztb_editor *e, const ztb_brush *b, ztb_dirty *out)
{
    if (!e || !e->ready || !ztb_external(e, b, sizeof *b) ||
        !ztb_external(e, out, sizeof *out) || !ztb_separate(b, sizeof *b, out, sizeof *out) ||
        !valid_brush(b)) return ZCONTRACT_INVALID_ARG;
    if (!e->active) return ZCONTRACT_DENIED;

    ztb_dab dab = {e, b, area(e->field, b)};
    ztb_dirty dirty = {0};
    if (b->strength && dab.area.x0 < dab.area.x1 && dab.area.z0 < dab.area.z1) {
        if (b->mode < ZTB_MATERIAL_SPLAT) prepare_height(&dab);
        enum zcontract_err err = scan(&dab, &dirty, false);
        if (err != ZCONTRACT_OK) return err;
        scan(&dab, &dirty, true);
        if (dirty.layers & ZTB_HEIGHT) ztb_update_bounds(e);
    }
    *out = dirty;
    return ZCONTRACT_OK;
}
