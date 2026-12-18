/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcloth_internal.h"

bool zcl__cloth_project(Cloth *c, unsigned n, const uint32_t ids[], const D3 grad[],
                        double error, double alpha, double *lambda)
{
    double denom = alpha;
    for (unsigned j = 0; j < n; ++j)
        denom += c->inv_mass[ids[j]] * dot(grad[j], grad[j]);
    if (denom == 0)
        return true;
    double delta = (-error - alpha * *lambda) / denom;
    if (!isfinite(delta) || !isfinite(*lambda + delta))
        return false;
    *lambda += delta;
    for (unsigned j = 0; j < n; ++j) {
        uint32_t i = ids[j];
        if (c->inv_mass[i] == 0)
            continue;
        D3 correction = scale(grad[j], delta*c->inv_mass[i]);
        if (!store(&c->pos[i], add(wide(c->pos[i]), correction)))
            return false;
    }
    return true;
}
