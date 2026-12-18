/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLUIDSURF_H
#define ZFLUIDSURF_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double v[3]; } zfs_point;
typedef double zfs_matrix[3][3];

typedef struct {
    zfs_point center;
    zfs_matrix raw, covariance, G;
    double determinant;
} zfs_kernel;

typedef struct {
    double field;
    zfs_point gradient, normal;
    double distance;
} zfs_sample;

typedef struct {
    zfs_point origin;
    size_t size[3];
    double step, level, band;
} zfs_grid;

bool zfs_fit(const zfs_point *points, size_t count, double h, double lambda,
             double kr, zfs_kernel *out, size_t capacity);
bool zfs_eval(const zfs_kernel *kernels, size_t count, zfs_point p, zfs_sample *out);
bool zfs_raster(const zfs_kernel *kernels, size_t count, zfs_grid grid,
                zfs_sample *out, size_t capacity);

#endif
