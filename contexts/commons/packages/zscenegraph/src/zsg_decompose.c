/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsg_internal.h"

#include <math.h>

static double zsg__dot3(const double *a, const double *b)
{
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

static double zsg__norm3(const double *v)
{
    double largest = fmax(fabs(v[0]), fmax(fabs(v[1]), fabs(v[2])));
    if (!(largest > 0.0) || !isfinite(largest)) return 0.0;
    double x = v[0] / largest;
    double y = v[1] / largest;
    double z = v[2] / largest;
    return largest * sqrt(x * x + y * y + z * z);
}

static void zsg__column(const zsg_mat4 *matrix, size_t column, double out[3])
{
    for (size_t row = 0; row < 3; row++) out[row] = matrix->m[row * 4 + column];
}

static bool zsg__linear_inverse(const zsg_mat4 *matrix, double inverse[9])
{
    double largest = 0.0;
    double a[9];
    for (size_t i = 0; i < 9; i++) {
        size_t row = i / 3;
        size_t column = i % 3;
        a[i] = matrix->m[row * 4 + column];
        largest = fmax(largest, fabs(a[i]));
    }
    if (!(largest > 0.0) || !isfinite(largest)) return false;
    for (size_t i = 0; i < 9; i++) a[i] /= largest;
    double c00 = a[4] * a[8] - a[5] * a[7];
    double c01 = a[5] * a[6] - a[3] * a[8];
    double c02 = a[3] * a[7] - a[4] * a[6];
    double determinant = a[0] * c00 + a[1] * c01 + a[2] * c02;
    if (determinant == 0.0 || !isfinite(determinant)) return false;
    double adjugate[9] = {
        c00, a[2] * a[7] - a[1] * a[8], a[1] * a[5] - a[2] * a[4],
        c01, a[0] * a[8] - a[2] * a[6], a[2] * a[3] - a[0] * a[5],
        c02, a[1] * a[6] - a[0] * a[7], a[0] * a[4] - a[1] * a[3]
    };
    for (size_t i = 0; i < 9; i++) {
        inverse[i] = adjugate[i] / determinant / largest;
        if (!isfinite(inverse[i])) return false;
    }
    return true;
}

bool zsg__mat_inverse(const zsg_mat4 *matrix, zsg_mat4 *out)
{
    double inverse[9];
    if (!zsg__mat_finite(matrix) || !zsg__linear_inverse(matrix, inverse)) {
        return false;
    }
    zsg_mat4 result = zsg__mat_identity();
    for (size_t row = 0; row < 3; row++) {
        double translation = 0.0;
        for (size_t column = 0; column < 3; column++) {
            result.m[row * 4 + column] = inverse[row * 3 + column];
            translation += inverse[row * 3 + column] * matrix->m[column * 4 + 3];
        }
        result.m[row * 4 + 3] = -translation;
    }
    if (!zsg__mat_finite(&result)) return false;
    *out = result;
    return true;
}

static zsg_quat zsg__quat_positive(double trace, const double r[9])
{
    zsg_quat q;
    if (trace > 0.0) {
        double s = 2.0 * sqrt(trace + 1.0);
        q.v[3] = 0.25 * s;
        q.v[0] = (r[7] - r[5]) / s;
        q.v[1] = (r[2] - r[6]) / s;
        q.v[2] = (r[3] - r[1]) / s;
    } else if (r[0] > r[4] && r[0] > r[8]) {
        double s = 2.0 * sqrt(1.0 + r[0] - r[4] - r[8]);
        q.v[3] = (r[7] - r[5]) / s;
        q.v[0] = 0.25 * s;
        q.v[1] = (r[3] + r[1]) / s;
        q.v[2] = (r[6] + r[2]) / s;
    } else if (r[4] > r[8]) {
        double s = 2.0 * sqrt(1.0 + r[4] - r[0] - r[8]);
        q.v[3] = (r[2] - r[6]) / s;
        q.v[0] = (r[3] + r[1]) / s;
        q.v[1] = 0.25 * s;
        q.v[2] = (r[7] + r[5]) / s;
    } else {
        double s = 2.0 * sqrt(1.0 + r[8] - r[0] - r[4]);
        q.v[3] = (r[3] - r[1]) / s;
        q.v[0] = (r[6] + r[2]) / s;
        q.v[1] = (r[7] + r[5]) / s;
        q.v[2] = 0.25 * s;
    }
    return q;
}

static bool zsg__rotation_columns(const zsg_mat4 *matrix, double r[9],
                                  zsg_vec3 *scale)
{
    double column[3][3];
    for (size_t c = 0; c < 3; c++) {
        zsg__column(matrix, c, column[c]);
        scale->v[c] = zsg__norm3(column[c]);
        if (!(scale->v[c] > 0.0) || !isfinite(scale->v[c])) return false;
        for (size_t row = 0; row < 3; row++) {
            r[row * 3 + c] = column[c][row] / scale->v[c];
        }
    }
    for (size_t a = 0; a < 3; a++) {
        for (size_t b = a + 1; b < 3; b++) {
            double dot = 0.0;
            for (size_t row = 0; row < 3; row++) {
                dot += r[row * 3 + a] * r[row * 3 + b];
            }
            if (fabs(dot) > 1.0e-12) return false;
        }
    }
    return true;
}

bool zsg__mat_to_trs(const zsg_mat4 *matrix, zsg_trs *out)
{
    if (!zsg__mat_finite(matrix)) return false;
    zsg_trs result = zsg_trs_identity();
    double r[9];
    if (!zsg__rotation_columns(matrix, r, &result.scale)) return false;
    double cross[3] = {
        r[1] * r[5] - r[2] * r[4],
        r[2] * r[3] - r[0] * r[5],
        r[0] * r[4] - r[1] * r[3]
    };
    if (zsg__dot3(cross, &r[6]) <= 0.0) return false;
    for (size_t i = 0; i < 3; i++) result.translation.v[i] = matrix->m[i * 4 + 3];
    result.rotation = zsg__quat_positive(r[0] + r[4] + r[8], r);
    if (!zsg__trs_normalize(&result)) return false;
    zsg_mat4 check;
    if (!zsg__mat_from_trs(&result, &check)) return false;
    for (size_t row = 0; row < 3; row++) {
        for (size_t column = 0; column < 3; column++) {
            size_t i = row * 4 + column;
            double tolerance = 1.0e-11 * fmax(1.0, fabs(matrix->m[i]));
            if (fabs(check.m[i] - matrix->m[i]) > tolerance) return false;
        }
    }
    *out = result;
    return true;
}
