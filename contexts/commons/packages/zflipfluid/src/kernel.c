/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

size_t zff_shape(zff_grid g)
{
    if (!g.dim || g.dim > 3 || !(g.dx >= 1e-20 && g.dx <= 1e20)) return 0;
    size_t n = 1;
    for (unsigned i = 0; i < g.dim; ++i) {
        size_t e = g.extent[i];
        if (e < 3 || e > 1000000 || n > PTRDIFF_MAX / sizeof(zff_node) / e)
            return 0;
        n *= e;
    }
    return n;
}

static bool valid_particle(unsigned dim, const zff_particle *p)
{
    if (!bounded(p->mass) || p->mass < 0) return false;
    for (unsigned i = 0; i < dim; ++i) {
        if (!bounded(p->x[i]) || !bounded(p->v[i])) return false;
        for (unsigned j = 0; j < dim; ++j)
            if (!bounded(p->c[i][j])) return false;
    }
    return true;
}

bool zff_valid(zff_grid g, const zff_particle *p, size_t count)
{
    size_t n = zff_shape(g);
    if (!n || !p || !g.nodes || n > g.capacity || !count ||
        count > PTRDIFF_MAX / sizeof(*p) ||
        !separate(p, count * sizeof(*p), g.nodes, n * sizeof(*g.nodes)))
        return false;
    for (size_t i = 0; i < count; ++i)
        if (!valid_particle(g.dim, p + i)) return false;
    return true;
}

void zff_wall(zff_grid g, zff_particle *p)
{
    for (unsigned i = 0; i < g.dim; ++i) {
        double hi = (g.extent[i] - 2) * g.dx;
        if (p->x[i] < g.dx) p->x[i] = g.dx;
        if (p->x[i] > hi) p->x[i] = hi;
        if ((p->x[i] == g.dx && p->v[i] < 0) ||
            (p->x[i] == hi && p->v[i] > 0)) {
            p->v[i] = -p->v[i];
            for (unsigned j = 0; j < g.dim; ++j) {
                if (j == i) continue;
                p->c[i][j] = -p->c[i][j];
                p->c[j][i] = -p->c[j][i];
            }
        }
    }
}

static size_t expand(zff_sample *out, size_t n, unsigned axis,
                     size_t stride, double u, double dx)
{
    size_t center = (size_t)(u + 0.5);
    double t = u - center, a = 0.5 - t, b = 0.5 + t;
    double w[] = {0.5*a*a, 0.75-t*t, 0.5*b*b};
    double dw[] = {-a, -2*t, b};
    for (size_t i = 0; i < n; ++i) {
        zff_sample base = out[i];
        for (unsigned j = 0; j < 3; ++j) {
            zff_sample s = base;
            s.index += (center - 1 + j) * stride;
            s.offset[axis] = (j - 1.0 - t) * dx;
            for (unsigned k = 0; k < axis; ++k) s.gradient[k] *= w[j];
            s.gradient[axis] = base.weight * dw[j] / dx;
            s.weight *= w[j];
            out[i + j*n] = s;
        }
    }
    return 3*n;
}

size_t zff_kernel(zff_grid g, const double x[3], zff_sample *out, size_t capacity)
{
    if (!zff_shape(g) || !x || !out) return 0;
    size_t needed = (size_t[]){0, 3, 9, 27}[g.dim];
    if (capacity < needed || !separate(x, g.dim*sizeof(*x), out, needed*sizeof(*out)))
        return 0;
    for (unsigned i = 0; i < g.dim; ++i)
        if (!bounded(x[i])) return 0;
    out[0] = (zff_sample){.weight = 1};
    size_t n = 1, stride = 1;
    for (unsigned i = 0; i < g.dim; ++i) {
        double u = x[i] / g.dx, hi = g.extent[i] - 2;
        if (u < 1) u = 1;
        if (u > hi) u = hi;
        n = expand(out, n, i, stride, u, g.dx);
        stride *= g.extent[i];
    }
    return n;
}
