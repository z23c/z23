/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

static void rotate(zfs_matrix a, zfs_matrix r, int p, int q)
{
    double b = a[p][q];
    if (b == 0) return;
    double d = (a[q][q] - a[p][p]) * 0.5;
    double t = b / (d + copysign(hypot(d, b), d));
    double c = 1 / sqrt(1 + t * t), s = t * c;
    a[p][p] -= t * b;
    a[q][q] += t * b;
    a[p][q] = a[q][p] = 0;
    int k = 3 - p - q;
    double x = a[k][p], y = a[k][q];
    a[p][k] = a[k][p] = c * x - s * y;
    a[q][k] = a[k][q] = s * x + c * y;
    for (int i = 0; i < 3; ++i) {
        x = r[i][p];
        y = r[i][q];
        r[i][p] = c * x - s * y;
        r[i][q] = s * x + c * y;
    }
}

static void spectral(zfs_matrix m, const zfs_matrix r, const double v[3])
{
    for (int i = 0; i < 3; ++i)
        for (int j = i; j < 3; ++j) {
            double sum = 0;
            for (int k = 0; k < 3; ++k)
                sum += r[i][k] * r[j][k] * v[k];
            m[i][j] = m[j][i] = sum;
        }
}

static void shape(zfs_kernel *out, double h, double kr)
{
    zfs_matrix a, r = {{1,0,0},{0,1,0},{0,0,1}};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            a[i][j] = out->raw[i][j];
    for (int sweep = 0; sweep < 12; ++sweep) {
        rotate(a, r, 0, 1);
        rotate(a, r, 0, 2);
        rotate(a, r, 1, 2);
    }
    double peak = fmax(a[0][0], fmax(a[1][1], a[2][2]));
    double floor_var = fmax(peak / kr, h * h * DBL_EPSILON);
    double v[3], inv[3];
    for (int i = 0; i < 3; ++i)
        v[i] = fmax(a[i][i], floor_var);
    double mean = cbrt(v[0] * v[1] * v[2]);
    for (int i = 0; i < 3; ++i)
        inv[i] = mean / (h * v[i]);
    spectral(out->covariance, r, v);
    spectral(out->G, r, inv);
    if (peak <= floor_var) {
        for (int i = 0; i < 3; ++i)
            for (int j = 0; j < 3; ++j)
                out->G[i][j] = i == j ? 1 / h : 0;
    }
    out->determinant = 1 / (h * h * h);
}

static double weight(zfs_point p, zfs_point q, double h, double delta[3])
{
    double d2 = 0;
    for (int i = 0; i < 3; ++i) {
        delta[i] = q.v[i] - p.v[i];
        d2 += delta[i] * delta[i];
    }
    double u = sqrt(d2) / (2 * h);
    return u < 1 ? 1 - u * u * u : 0;
}

static void fit_one(const zfs_point *p, size_t n, zfs_point x, double h,
                    double lambda, zfs_kernel *out)
{
    double total = 0, mean[3] = {0}, d[3];
    for (size_t j = 0; j < n; ++j) {
        double w = weight(x, p[j], h, d);
        total += w;
        for (int i = 0; i < 3; ++i) mean[i] += w * d[i];
    }
    for (int i = 0; i < 3; ++i) {
        mean[i] /= total;
        out->center.v[i] = x.v[i] + lambda * mean[i];
    }
    for (size_t j = 0; j < n; ++j) {
        double w = weight(x, p[j], h, d) / total;
        for (int i = 0; i < 3; ++i) d[i] -= mean[i];
        for (int i = 0; i < 3; ++i)
            for (int k = i; k < 3; ++k) {
                out->raw[i][k] += w * (d[i] * d[k]);
                out->raw[k][i] = out->raw[i][k];
            }
    }
}

bool zfs_fit(const zfs_point *p, size_t n, double h, double lambda,
             double kr, zfs_kernel *out, size_t capacity)
{
    if (!(h >= 1e-20 && h <= 1e20 && lambda >= 0 && lambda <= 1 &&
          kr >= 1 && kr <= 1e6)) return false;
    if (capacity < n || !zfs_span(p, n, sizeof *p) ||
        !zfs_span(out, n, sizeof *out) ||
        zfs_overlap(p, n * sizeof *p, out, n * sizeof *out)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!zfs_valid(p[i])) return false;
    for (size_t i = 0; i < n; ++i) {
        out[i] = (zfs_kernel){0};
        fit_one(p, n, p[i], h, lambda, &out[i]);
        shape(&out[i], h, kr);
    }
    return true;
}
