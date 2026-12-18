/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <zterrainlod/zterrainlod.h>

static void material(ztb_field f, size_t i, unsigned channel, double amount, double out[4])
{
    double sum = 0;
    for (unsigned k = 0; k < ZTB_CHANNELS; ++k) sum += f.splat[k][i];
    for (unsigned k = 0; k < ZTB_CHANNELS; ++k)
        out[k] = (1 - amount) * (f.splat[k][i] / sum);
    out[channel] += amount;
}

static double fallback_slope(ztb_field f, size_t i, size_t x, size_t z)
{
    double h = f.height[i];
    double slope = 0;
    if (x) slope = fabs(h - f.height[i - 1]);
    if (x + 1 < f.width) slope = fmax(slope, fabs(h - f.height[i + 1]));
    if (z) slope = fmax(slope, fabs(h - f.height[i - f.width]));
    if (z + 1 < f.depth) slope = fmax(slope, fabs(h - f.height[i + f.width]));
    return slope / f.spacing;
}

static double slope(ztb_field f, size_t i)
{
    size_t x = i % f.width, z = i / f.width;
    if (f.width == f.depth && ztr_node_count(f.width)) {
        ztl_grid grid = {f.height, f.count, (unsigned)(f.width - 1), f.spacing};
        ztl_surface surface;
        if (ztl_sample(&grid, (double)x * f.spacing, (double)z * f.spacing, &surface))
            return hypot(surface.normal.x, surface.normal.z) / surface.normal.y;
    }
    return fallback_slope(f, i, x, z);
}

static double blend(double old, double target, double amount)
{
    if (amount == 1) return target;
    return old + amount * (target - old);
}

unsigned ztb_paint(const ztb_dab *d, size_t i, double weight, double out[ZTB_CHANNELS])
{
    ztb_field f = d->editor->field;
    const ztb_brush *b = d->brush;
    double amount = weight * fmin(1, b->strength);
    if (b->mode == ZTB_MATERIAL_SPLAT) {
        material(f, i, b->channel, amount, out);
        return ZTB_FIRST_SPLAT;
    }
    if (b->mode == ZTB_WATER) {
        double old = f.water_height[i];
        double start = old == ZTB_DRY ? f.height[i] : old;
        out[0] = blend(start, b->target, amount);
        if (!amount || (old == ZTB_DRY && out[0] <= f.height[i])) out[0] = old;
        return ZTB_WATER_PLANE;
    }
    double old = f.foliage[b->channel][i];
    double target = b->target;
    if (target > old && (f.water_height[i] > f.height[i] || slope(f, i) > b->max_slope))
        target = old;
    out[0] = amount ? blend(old, target, amount) : old;
    return ZTB_FIRST_FOLIAGE + b->channel;
}
