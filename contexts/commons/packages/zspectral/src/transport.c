/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspectral/zspectral.h"
#include <float.h>
#include <math.h>
#include <string.h>

bool zs_sample(double u, double nm[4])
{
    if (!nm || !(u >= 0 && u < 1)) return false;
    int hero = (int)(4 * u);
    double offset = (4 * u - hero) * 100;
    for (int i = 0; i < 4; ++i) {
        double edge = 480 + 100 * ((hero + i) % 4);
        nm[i] = fmin(edge - 100 + offset, nextafter(edge, 0));
    }
    return true;
}

static bool basis(const double nm[4], double a[4][5])
{
    if (!nm) return false;
    for (int i = 0; i < 4; ++i) {
        double xyz[3];
        if (!zs_cie(nm[i], xyz)) return false;
        for (int j = 0; j < 3; ++j) a[j][i] = xyz[j];
        a[3][i] = 1;
    }
    return true;
}

bool zs_encode(const double nm[4], const double density[4], zs_space space, double color[4])
{
    double a[4][5], value[4] = {0};
    if (!density || !color || !basis(nm, a)) return false;
    for (int i = 0; i < 4; ++i) {
        if (!(density[i] >= 0 && density[i] <= DBL_MAX / 65536)) return false;
        for (int j = 0; j < 4; ++j)
            value[j] += 100 * density[i] * a[j][i];
    }
    if (!zs_convert(ZS_XYZ, space, value, value)) return false;
    memcpy(color, value, sizeof value);
    return true;
}

/* Pivot the augmented system of three matching curves and the power row. */
static bool eliminate(double a[4][5], int col)
{
    int pivot = col;
    for (int i = col + 1; i < 4; ++i)
        if (fabs(a[i][col]) > fabs(a[pivot][col])) pivot = i;
    double scale = a[pivot][col];
    if (fabs(scale) < 1e-12) return false;
    for (int j = col; j < 5; ++j) {
        double temp = a[pivot][j];
        a[pivot][j] = a[col][j];
        a[col][j] = temp / scale;
    }
    for (int i = 0; i < 4; ++i) {
        if (i == col) continue;
        double factor = a[i][col];
        for (int j = col; j < 5; ++j)
            a[i][j] -= factor * a[col][j];
    }
    return true;
}

bool zs_decode(const double nm[4], const double color[4], zs_space space, double density[4])
{
    double a[4][5], value[4];
    if (!color || !density || !basis(nm, a)) return false;
    if (!(color[3] >= 0 && color[3] <= DBL_MAX / 32)) return false;
    if (!zs_convert(space, ZS_XYZ, color, value)) return false;
    value[3] = color[3];
    for (int i = 0; i < 4; ++i) a[i][4] = value[i] / 100;
    for (int i = 0; i < 4; ++i)
        if (!eliminate(a, i)) return false;
    for (int i = 0; i < 4; ++i) {
        value[i] = a[i][4];
        if (!isfinite(value[i])) return false;
    }
    memcpy(density, value, sizeof value);
    return true;
}
