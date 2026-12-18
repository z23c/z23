/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool valid_kernels(const zfs_kernel *k, size_t n, zfs_sample *out, size_t m)
{
    if (!zfs_span(k, n, sizeof *k) || !zfs_span(out, m, sizeof *out) ||
        zfs_overlap(k, n * sizeof *k, out, m * sizeof *out)) return false;
    for (size_t i = 0; i < n; ++i) {
        if (!zfs_valid(k[i].center) || !(k[i].determinant > 0 &&
              k[i].determinant <= 2e60)) return false;
        for (int j = 0; j < 3; ++j)
            for (int l = 0; l < 3; ++l)
                if (!(fabs(k[i].G[j][l]) <= 2e26)) return false;
    }
    return true;
}

static void contribute(const zfs_kernel *k, zfs_point p, zfs_sample *s)
{
    double u[3] = {0};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            u[i] += k->G[i][j] * (p.v[j] - k->center.v[j]);
    double q = sqrt(u[0]*u[0] + u[1]*u[1] + u[2]*u[2]);
    if (q >= 1) return;
    double a = 1 - q, scale = (8 / 3.14159265358979323846) * k->determinant;
    double slope = q < 0.5 ? 18*q - 12 : -6*a*a/q;
    s->field += scale * (q < 0.5 ? 1 + 6*q*q*(q-1) : 2*a*a*a);
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            s->gradient.v[i] += scale * slope * k->G[j][i] * u[j];
}

static zfs_sample sample(const zfs_kernel *k, size_t n, zfs_point p)
{
    zfs_sample s = {0};
    for (size_t i = 0; i < n; ++i) contribute(&k[i], p, &s);
    const double *g = s.gradient.v;
    double len = hypot(hypot(g[0], g[1]), g[2]);
    if (len > 0)
        for (int i = 0; i < 3; ++i) s.normal.v[i] = -g[i] / len;
    return s;
}

bool zfs_eval(const zfs_kernel *k, size_t n, zfs_point p, zfs_sample *out)
{
    if (!zfs_valid(p) || !valid_kernels(k, n, out, 1)) return false;
    *out = sample(k, n, p);
    return true;
}

static size_t grid_count(zfs_grid g)
{
    if (!zfs_valid(g.origin) || !(g.step >= 1e-20 && g.step <= 1e20 &&
          g.band > 0 && g.band <= 1e20 && g.level > 0 && isfinite(g.level)))
        return 0;
    size_t m = 1;
    for (int i = 0; i < 3; ++i) {
        if (!g.size[i] || g.size[i] > SIZE_MAX / m) return 0;
        m *= g.size[i];
        if (g.origin.v[i] + (g.size[i]-1) * g.step > 1e20) return 0;
    }
    return m;
}

static double square(double x)
{
    return x*x;
}

static void scatter(zfs_grid g, zfs_sample *out, const size_t pos[3],
                    int axis, double fraction)
{
    size_t lo[3], hi[3];
    double shift[3] = {0};
    shift[axis] = fraction;
    for (int i = 0; i < 3; ++i) {
        size_t r = (size_t)fmin(ceil(g.band/g.step), (double)g.size[i]);
        lo[i] = pos[i] > r ? pos[i]-r : 0;
        hi[i] = pos[i]+r < g.size[i] ? pos[i]+r : g.size[i]-1;
    }
    for (size_t z = lo[2]; z <= hi[2]; ++z)
        for (size_t y = lo[1]; y <= hi[1]; ++y)
            for (size_t x = lo[0]; x <= hi[0]; ++x) {
                double d2 = square((double)x-pos[0]-shift[0]) +
                            square((double)y-pos[1]-shift[1]) +
                            square((double)z-pos[2]-shift[2]);
                size_t j = (z*g.size[1]+y)*g.size[0]+x;
                out[j].distance = fmin(out[j].distance, g.step*sqrt(d2));
            }
}

bool zfs_raster(const zfs_kernel *k, size_t n, zfs_grid g,
                zfs_sample *out, size_t capacity)
{
    size_t m = grid_count(g);
    if (!m || m > capacity || !valid_kernels(k, n, out, m)) return false;
    size_t stride[3] = {1, g.size[0], g.size[0]*g.size[1]};
    for (size_t j = 0; j < m; ++j) {
        zfs_point p = g.origin;
        for (int i = 0; i < 3; ++i)
            p.v[i] += (j/stride[i] % g.size[i])*g.step;
        out[j] = sample(k, n, p);
        out[j].distance = g.band;
    }
    for (size_t j = 0; j < m; ++j) {
        size_t pos[3];
        for (int i = 0; i < 3; ++i) pos[i] = j/stride[i] % g.size[i];
        double a = out[j].field;
        if (a == g.level) scatter(g, out, pos, 0, 0);
        for (int i = 0; i < 3; ++i) {
            if (pos[i]+1 == g.size[i]) continue;
            double b = out[j+stride[i]].field;
            if ((a < g.level) != (b < g.level))
                scatter(g, out, pos, i, (g.level-a)/(b-a));
        }
    }
    for (size_t j = 0; j < m; ++j) {
        if (out[j].field > g.level) out[j].distance = -out[j].distance;
    }
    return true;
}
