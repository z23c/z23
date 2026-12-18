/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Separable linear-time exact Euclidean distance transform.
 * Squared distance to the nearest site is exact on the integer grid.
 */
#include "zfontatlas/zfontatlas.h"

#include <math.h>
#include <stdint.h>

static const double ZFA_FAR = 1.0e15;

static int has_real(const double *f, int n)
{
    for (int i = 0; i < n; i++) {
        if (f[i] < ZFA_FAR * 0.5)
            return 1;
    }
    return 0;
}

static double sep_at(const double *f, int q, int r)
{
    double qq = (double)q * (double)q;
    double rr = (double)r * (double)r;
    return ((f[q] + qq) - (f[r] + rr)) / (2.0 * (double)(q - r));
}

static void envelope(const double *f, int n, int *v, double *z)
{
    int k = 0;
    v[0] = 0;
    z[0] = -1.0e300;
    z[1] = 1.0e300;
    for (int q = 1; q < n; q++) {
        int r = v[k];
        double s = sep_at(f, q, r);
        while (k > 0 && s <= z[k]) {
            k--;
            r = v[k];
            s = sep_at(f, q, r);
        }
        k++;
        v[k] = q;
        z[k] = s;
        z[k + 1] = 1.0e300;
    }
}

static void eval_dt(const double *f, int n, const int *v, const double *z,
                    double *d)
{
    int k = 0;
    for (int q = 0; q < n; q++) {
        while (z[k + 1] < (double)q)
            k++;
        int r = v[k];
        double dx = (double)q - (double)r;
        d[q] = dx * dx + f[r];
    }
}

static void transform(const double *f, int n, double *d, int *v, double *z)
{
    if (!has_real(f, n)) {
        for (int i = 0; i < n; i++)
            d[i] = ZFA_FAR;
        return;
    }
    envelope(f, n, v, z);
    eval_dt(f, n, v, z, d);
}

static void pass_rows(double *grid, uint32_t w, uint32_t h,
                      double *f, double *d, double *z, int *v)
{
    for (uint32_t y = 0; y < h; y++) {
        for (uint32_t x = 0; x < w; x++)
            f[x] = grid[y * w + x];
        transform(f, (int)w, d, v, z);
        for (uint32_t x = 0; x < w; x++)
            grid[y * w + x] = d[x];
    }
}

static void pass_cols(double *grid, uint32_t w, uint32_t h,
                      double *f, double *d, double *z, int *v)
{
    for (uint32_t x = 0; x < w; x++) {
        for (uint32_t y = 0; y < h; y++)
            f[y] = grid[y * w + x];
        transform(f, (int)h, d, v, z);
        for (uint32_t y = 0; y < h; y++)
            grid[y * w + x] = d[y];
    }
}

static void fill_sites(const uint8_t *src, uint32_t n, uint32_t threshold,
                       int want_ink, double *grid)
{
    for (uint32_t i = 0; i < n; i++) {
        int ink = (uint32_t)src[i] >= threshold;
        int site = want_ink ? ink : !ink;
        grid[i] = site ? 0.0 : ZFA_FAR;
    }
}

static uint8_t quantize(double s, double spread)
{
    double t;
    if (!(spread > 0.0))
        t = s < 0.0 ? 1.0 : (s > 0.0 ? 0.0 : 0.5);
    else
        t = 0.5 - s / (2.0 * spread);
    if (t < 0.0)
        t = 0.0;
    if (t > 1.0)
        t = 1.0;
    int v = (int)(t * 255.0 + 0.5);
    if (v < 0)
        return 0;
    if (v > 255)
        return 255;
    return (uint8_t)v;
}

static int hits(const void *a, uint32_t a_bytes, const void *b, uint32_t b_bytes)
{
    uintptr_t aa = (uintptr_t)a;
    uintptr_t bb = (uintptr_t)b;
    if (a_bytes == 0 || b_bytes == 0)
        return 0;
    if (aa > UINTPTR_MAX - a_bytes || bb > UINTPTR_MAX - b_bytes)
        return 1;
    return aa < bb + b_bytes && bb < aa + a_bytes;
}

static int sdf_bad_alias(const uint8_t *src, const double *dist,
                         const uint8_t *sdf, const double *scratch,
                         const int *ivals, uint32_t cells, uint32_t nd,
                         uint32_t ni)
{
    uint32_t sb = nd * (uint32_t)sizeof(double);
    uint32_t db = cells * (uint32_t)sizeof(double);
    uint32_t ib = ni * (uint32_t)sizeof(int);
    if (hits(src, cells, scratch, sb) || hits(src, cells, dist, db))
        return 1;
    if (hits(dist, db, scratch, sb) || hits(ivals, ib, scratch, sb))
        return 1;
    if (hits(ivals, ib, src, cells) || hits(ivals, ib, dist, db))
        return 1;
    if (sdf && hits(sdf, cells, scratch, sb))
        return 1;
    if (sdf && hits(sdf, cells, dist, db))
        return 1;
    return 0;
}

static int sdf_args(const uint8_t *src, uint32_t w, uint32_t h, double spread,
                    const double *dist, const double *scratch, uint32_t nd,
                    const int *ivals, uint32_t ni, uint32_t *cells)
{
    uint32_t need_d;
    uint32_t need_i;
    if (!src || !dist || !scratch || !ivals)
        return ZFA_ERR_NULL;
    if (w == 0 || h == 0 || spread < 0.0)
        return ZFA_ERR_RANGE;
    need_d = zfa_sdf_scratch_doubles(w, h);
    need_i = zfa_sdf_scratch_ints(w, h);
    if (need_d == 0 || need_i == 0)
        return ZFA_ERR_RANGE;
    if (nd < need_d || ni < need_i)
        return ZFA_ERR_OVERFLOW;
    *cells = w * h;
    return ZFA_OK;
}

static void write_fields(const double *grid, double *dist, uint8_t *sdf,
                         uint32_t n, double spread, int second)
{
    for (uint32_t i = 0; i < n; i++) {
        double leg = sqrt(grid[i]);
        if (!second)
            dist[i] = leg;
        else
            dist[i] -= leg;
        if (second && sdf)
            sdf[i] = quantize(dist[i], spread);
    }
}

int zfa_sdf_map(const uint8_t *src, uint32_t w, uint32_t h,
                uint32_t threshold, double spread,
                double *dist, uint8_t *sdf,
                double *scratch, uint32_t scratch_doubles,
                int *ivals, uint32_t ival_count)
{
    uint32_t cells = 0;
    uint32_t n;
    double *grid;
    double *f;
    double *d;
    double *z;
    int rc = sdf_args(src, w, h, spread, dist, scratch, scratch_doubles,
                      ivals, ival_count, &cells);
    if (rc)
        return rc;
    if (sdf_bad_alias(src, dist, sdf, scratch, ivals, cells,
                      scratch_doubles, ival_count))
        return ZFA_ERR_RANGE;
    n = zfa_sdf_scratch_ints(w, h);
    grid = scratch;
    f = grid + cells;
    d = f + n;
    z = d + n;
    fill_sites(src, cells, threshold, 1, grid);
    pass_rows(grid, w, h, f, d, z, ivals);
    pass_cols(grid, w, h, f, d, z, ivals);
    write_fields(grid, dist, sdf, cells, spread, 0);
    fill_sites(src, cells, threshold, 0, grid);
    pass_rows(grid, w, h, f, d, z, ivals);
    pass_cols(grid, w, h, f, d, z, ivals);
    write_fields(grid, dist, sdf, cells, spread, 1);
    return ZFA_OK;
}
