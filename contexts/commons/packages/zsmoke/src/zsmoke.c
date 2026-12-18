/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <stdint.h>
#include <stdckdint.h>

size_t zsmoke_size(size_t nx, size_t ny, size_t nz)
{
    size_t total = PLANES;
    size_t dims[] = {nx, ny, nz};
    for (int a = 0; a < 3; ++a) {
        size_t n = dims[a];
        if (n < 2 || n == SIZE_MAX || ckd_mul(&total, total, n + 1))
            return 0;
    }
    return total <= PTRDIFF_MAX / sizeof(double) ? total : 0;
}

static bool valid(const zsmoke *g, double *data, size_t capacity, size_t count)
{
    uintptr_t p = (uintptr_t)data, q = (uintptr_t)g;
    if (!g || !data || !count || capacity < count || p % alignof(double))
        return false;
    if (capacity > (UINTPTR_MAX - p) / sizeof(double)) return false;
    return p > q ? p - q >= sizeof *g : q - p >= capacity * sizeof(double);
}

bool zsmoke_init(zsmoke *g, size_t nx, size_t ny, size_t nz,
                 double *data, size_t capacity)
{
    size_t count = zsmoke_size(nx, ny, nz);
    if (!valid(g, data, capacity, count)) return false;
    *g = (zsmoke){{nx, ny, nz}, capacity, data};
    memset(data, 0, count * sizeof(double));
    return true;
}

double *zsmoke_field(zsmoke *g, enum zsmoke_field field)
{
    if (!g || (unsigned)field > ZS_FUEL) return NULL;
    size_t count = zsmoke_size(g->n[0], g->n[1], g->n[2]);
    if (!valid(g, g->data, g->capacity, count)) return NULL;
    return g->data + field * (count / PLANES);
}

bool zs_open(zsmoke *state, grid *out)
{
    double *data = zsmoke_field(state, ZS_U);
    if (!data) return false;
    memcpy(out->n, state->n, sizeof out->n);
    size_t volume = 1;
    for (int a = 0; a < 3; ++a) {
        out->stride[a] = volume;
        volume *= out->n[a] + 1;
    }
    out->volume = volume;
    for (int a = 0; a < PLANES; ++a) out->f[a] = data + a * volume;
    for (size_t i = 0; i < 6 * volume; ++i)
        if (!isfinite(data[i]) || fabs(data[i]) > 1e40) return false;
    CELLS(*out) {
        size_t pos[] = {x,y,z}, i = INDEX(*out);
        for (int a = 0; a < 3; ++a) {
            if (pos[a]) continue;
            out->f[a][i] = 0;
            out->f[a][i + out->n[a] * out->stride[a]] = 0;
        }
    }
    return true;
}

/* The Neumann Laplacian is the graph Laplacian of adjacent cells. */
static double apply(grid g, const double *v, double *av, double *diag)
{
    double sum = 0;
    CELLS(g) {
        size_t pos[] = {x,y,z}, i = INDEX(g);
        double value = 0, degree = 0;
        for (int a = 0; a < 3; ++a) {
            size_t s = g.stride[a];
            if (pos[a]) {
                value += v[i] - v[i-s];
                degree++;
            }
            if (pos[a]+1 < g.n[a]) {
                value += v[i] - v[i+s];
                degree++;
            }
        }
        diag[i] = degree;
        av[i] = value;
        sum += value * v[i];
    }
    return sum;
}

static double residual(grid g, double *r)
{
    double peak = 0;
    CELLS(g) {
        size_t i = INDEX(g);
        r[i] = 0;
        for (int a = 0; a < 3; ++a)
            r[i] += g.f[a][i] - g.f[a][i+g.stride[a]];
        peak = fmax(peak, fabs(r[i]));
    }
    return peak;
}

static double precondition(grid g, double *r, const double *diag)
{
    double sum = 0, norm = 0;
    CELLS(g) sum += r[INDEX(g)];
    double mean = sum / (g.n[0]*g.n[1]*g.n[2]);
    CELLS(g) {
        size_t i = INDEX(g);
        r[i] -= mean;
        norm += r[i]*r[i]/diag[i];
    }
    return norm;
}

static bool solve(grid g, double *p, double *r)
{
    double *d = g.f[8], *ad = g.f[9], *diag = g.f[10];
    memset(p, 0, g.volume * sizeof *p);
    apply(g, p, ad, diag);
    double norm = precondition(g, r, diag);
    CELLS(g) d[INDEX(g)] = r[INDEX(g)] / diag[INDEX(g)];
    for (size_t k = 0; k < g.volume; ++k) {
        double denom = apply(g, d, ad, diag);
        if (!(denom > 0) || !isfinite(denom)) return false;
        double step = norm / denom, peak = 0;
        CELLS(g) {
            size_t i = INDEX(g);
            p[i] += step * d[i];
            r[i] -= step * ad[i];
            peak = fmax(peak, fabs(r[i]));
        }
        if (peak < 1e-11) return true;
        double next = precondition(g, r, diag);
        CELLS(g) {
            size_t i = INDEX(g);
            d[i] = r[i]/diag[i] + (next/norm)*d[i];
        }
        norm = next;
    }
    return false;
}

bool zsmoke_project(zsmoke *state)
{
    grid g;
    if (!zs_open(state, &g)) return false;
    double *p = g.f[6], *r = g.f[7];
    if (residual(g, r) < 1e-11) return true;
    if (!solve(g, p, r)) return false;
    CELLS(g) {
        size_t pos[] = {x,y,z}, i = INDEX(g);
        for (int a = 0; a < 3; ++a)
            if (pos[a]) g.f[a][i] -= p[i] - p[i-g.stride[a]];
    }
    return residual(g, r) < 1e-8;
}
