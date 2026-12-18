/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double neighborhood(ztb_field f, size_t x, size_t z)
{
    size_t x0 = x ? x - 1 : x, z0 = z ? z - 1 : z;
    size_t x1 = x + 1 < f.width ? x + 1 : x;
    size_t z1 = z + 1 < f.depth ? z + 1 : z;
    double sum = 0;
    for (size_t j = z0; j <= z1; ++j)
        for (size_t i = x0; i <= x1; ++i)
            sum += f.height[j * f.width + i];
    return sum / (double)((x1 - x0 + 1) * (z1 - z0 + 1));
}

static double ramp(const ztb_brush *b, double x, double z)
{
    double dx = b->ramp_x - b->x, dz = b->ramp_z - b->z;
    double scale = fmax(fabs(dx), fabs(dz));
    dx /= scale;
    dz /= scale;
    double projection = ((x - b->x) * dx + (z - b->z) * dz) / (dx * dx + dz * dz);
    double t = fmax(0, fmin(1, projection / scale));
    return b->ramp_start + t * (b->ramp_end - b->ramp_start);
}

static double noise(size_t i, uint32_t seed)
{
    uint32_t bits = (uint32_t)i + seed;
    bits ^= bits >> 16;
    bits *= UINT32_C(0x7feb352d);
    bits ^= bits >> 15;
    bits *= UINT32_C(0x846ca68b);
    bits ^= bits >> 16;
    return (double)(bits >> 8) * 0x1p-23 - 1;
}

double ztb_sculpt(const ztb_dab *d, size_t x, size_t z, double weight)
{
    ztb_field f = d->editor->field;
    const ztb_brush *b = d->brush;
    size_t i = z * f.width + x;
    double old = f.height[i], target = b->target;
    if (!weight) return old;
    switch (b->mode) {
    case ZTB_RAISE: return old + weight * b->strength;
    case ZTB_LOWER: return old - weight * b->strength;
    case ZTB_NOISE: return old + (weight * b->strength) * noise(i, b->seed);
    case ZTB_SMOOTH: target = neighborhood(f, x, z); break;
    case ZTB_RAMP: target = ramp(b, (double)x * f.spacing, (double)z * f.spacing); break;
    default: break;
    }
    double amount = weight * fmin(b->strength, 1);
    return amount == 1 ? target : old + amount * (target - old);
}
