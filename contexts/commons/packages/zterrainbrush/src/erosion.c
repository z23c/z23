/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct { size_t x, z; double drop, weight; } descent;

static descent downhill(const ztb_dab *d, size_t x, size_t z)
{
    size_t width = d->editor->field.width;
    const double *h = d->editor->storage.heights;
    const ztb_dirty *a = &d->area;
    size_t x0 = x > a->x0 ? x - 1 : x, x1 = x + 1 < a->x1 ? x + 1 : x;
    size_t z0 = z > a->z0 ? z - 1 : z, z1 = z + 1 < a->z1 ? z + 1 : z;
    descent best = {x, z, 0, 0};
    double top = h[z * width + x];
    // Equal gradients keep the first qualifying cardinal neighbor in row order.
    for (size_t j = z0; j <= z1; ++j) {
        for (size_t i = x0; i <= x1; ++i) {
            if ((i == x) == (j == z)) continue;
            double drop = top - h[j * width + i];
            if (drop <= best.drop) continue;
            double weight = ztb_weight(d, i, j);
            if (weight) best = (descent){i, j, drop, weight};
        }
    }
    return best;
}

static void thermal(const ztb_dab *d, size_t x, size_t z, double weight)
{
    size_t width = d->editor->field.width;
    double *h = d->editor->storage.heights;
    descent n = downhill(d, x, z);
    double excess = n.drop - d->brush->talus * d->editor->field.spacing;
    if (excess <= 0) return;
    double rate = fmin(d->brush->strength, 1) * fmin(weight, n.weight);
    double amount = 0.5 * rate * excess;
    h[z * width + x] -= amount;
    h[n.z * width + n.x] += amount;
}

static void hydraulic(const ztb_dab *d, size_t x, size_t z, double weight)
{
    size_t width = d->editor->field.width;
    double *h = d->editor->storage.heights;
    double sediment = 0;
    double rate = 0.25 * fmin(d->brush->strength, 1) * weight;
    for (unsigned hop = 0; hop < 8; ++hop) {
        descent n = downhill(d, x, z);
        if (!n.weight) break;
        size_t i = z * width + x;
        double before = h[i];
        h[i] -= rate * n.weight * n.drop;
        sediment += before - h[i];
        x = n.x;
        z = n.z;
    }
    if (sediment) h[z * width + x] += sediment;
}

void ztb_erode(const ztb_dab *d)
{
    ztb_editor *e = d->editor;
    size_t width = e->field.width;
    const ztb_dirty *a = &d->area;
    for (size_t z = a->z0; z < a->z1; ++z) {
        size_t i = z * width + a->x0;
        memcpy(&e->storage.heights[i], &e->field.height[i], (a->x1 - a->x0) * sizeof(double));
    }
    for (size_t z = a->z0; z < a->z1; ++z) {
        for (size_t x = a->x0; x < a->x1; ++x) {
            double weight = ztb_weight(d, x, z);
            if (!weight) continue;
            if (d->brush->mode == ZTB_THERMAL_EROSION) thermal(d, x, z, weight);
            else hydraulic(d, x, z, weight);
        }
    }
}
