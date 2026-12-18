/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcg_internal.h"

#include <math.h>
#include <string.h>

static double zcg_planck_x(double t)
{
    double t2 = t * t;
    double t3 = t2 * t;
    if (t <= 4000.0)
        return -0.2661239e9 / t3 - 0.2343589e6 / t2 + 0.8776956e3 / t + 0.179910;
    return -3.0258469e9 / t3 + 2.1070379e6 / t2 + 0.2226347e3 / t + 0.240390;
}

static double zcg_planck_y(double t, double x)
{
    double x2 = x * x;
    double x3 = x2 * x;
    if (t <= 2222.0)
        return -1.1063814 * x3 - 1.34811020 * x2 + 2.18555832 * x - 0.20219683;
    if (t <= 4000.0)
        return -0.9549476 * x3 - 1.37418593 * x2 + 2.09137015 * x - 0.16748867;
    return 3.0817580 * x3 - 5.87338670 * x2 + 3.75112997 * x - 0.37001483;
}

static int zcg_tint_xy(double *x, double *y, double tint)
{
    double den, u, v, den2, nx, ny;
    if (tint == 0.0)
        return 1;
    den = -2.0 * *x + 12.0 * *y + 3.0;
    if (den > -1.0e-12 && den < 1.0e-12)
        return 0;
    u = 4.0 * *x / den;
    v = 6.0 * *y / den + tint * 0.02;
    den2 = 2.0 * u - 8.0 * v + 4.0;
    if (den2 > -1.0e-12 && den2 < 1.0e-12)
        return 0;
    nx = 3.0 * u / den2;
    ny = 2.0 * v / den2;
    if (!(nx > 0.01 && nx < 0.75 && ny > 0.01 && ny < 0.85))
        return 0;
    *x = nx;
    *y = ny;
    return 1;
}

static int zcg_xyz(double x, double y, double out[3])
{
    if (!(y > 1.0e-4))
        return 0;
    out[0] = x / y;
    out[1] = 1.0;
    out[2] = (1.0 - x - y) / y;
    return isfinite(out[0]) && isfinite(out[2]);
}

static void zcg_mul3(const double *a, const double *b, double *o)
{
    double t[9];
    for (int r = 0; r < 3; ++r) {
        for (int c = 0; c < 3; ++c)
            t[r * 3 + c] = a[r * 3] * b[c] + a[r * 3 + 1] * b[3 + c] +
                           a[r * 3 + 2] * b[6 + c];
    }
    memcpy(o, t, sizeof t);
}

static void zcg_mul_vec(const double *m, const double v[3], double o[3])
{
    o[0] = m[0] * v[0] + m[1] * v[1] + m[2] * v[2];
    o[1] = m[3] * v[0] + m[4] * v[1] + m[5] * v[2];
    o[2] = m[6] * v[0] + m[7] * v[1] + m[8] * v[2];
}

static void zcg_scale_rows(double *m, const double s[3])
{
    for (int r = 0; r < 3; ++r) {
        for (int c = 0; c < 3; ++c)
            m[r * 3 + c] *= s[r];
    }
}

static int zcg_lms_scale(const double *ref, const double *tgt, double s[3])
{
    for (int i = 0; i < 3; ++i) {
        if (!(ref[i] > 1.0e-8))
            return 0;
        s[i] = tgt[i] / ref[i];
        if (!(s[i] > 1.0e-3 && s[i] < 1.0e3) || !isfinite(s[i]))
            return 0;
    }
    return 1;
}

static int zcg_xy_of(float temp_k, float tint, double xyz[3])
{
    double x = zcg_planck_x((double)temp_k);
    double y = zcg_planck_y((double)temp_k, x);
    if (!zcg_tint_xy(&x, &y, (double)tint))
        return 0;
    return zcg_xyz(x, y, xyz);
}

static int zcg_store_wb(const double *m, float out[9])
{
    for (int i = 0; i < 9; ++i) {
        if (!isfinite(m[i]))
            return 0;
        out[i] = (float)m[i];
    }
    return 1;
}

int zcg_wb_prepare(float temp_k, float tint, float out[9])
{
    static const double rgb_xyz[9] = {
        0.4124564, 0.3575761, 0.1804375, 0.2126729, 0.7151522, 0.0721750,
        0.0193339, 0.1191920, 0.9503041
    };
    static const double xyz_rgb[9] = {
        3.2404542, -1.5371385, -0.4985314, -0.9692660, 1.8760108, 0.0415560,
        0.0556434, -0.2040259, 1.0572252
    };
    static const double bradford[9] = {
        0.8951000, 0.2664000, -0.1614000, -0.7502000, 1.7135000, 0.0367000,
        0.0389000, -0.0685000, 1.0296000
    };
    static const double bradford_inv[9] = {
        0.9869929054, -0.1470542564, 0.1599626517, 0.4323052695, 0.5183602715,
        0.0492912282, -0.0085286646, 0.0400428217, 0.9684866958
    };
    double ref[3], tgt[3], lref[3], ltgt[3], scale[3];
    double to_lms[9], from_lms[9], shaped[9], full[9];
    if (temp_k == 6500.0f && tint == 0.0f)
        return 0;
    if (!zcg_xy_of(6500.0f, 0.0f, ref) || !zcg_xy_of(temp_k, tint, tgt))
        return 0;
    zcg_mul3(bradford, rgb_xyz, to_lms);
    zcg_mul3(xyz_rgb, bradford_inv, from_lms);
    zcg_mul_vec(bradford, ref, lref);
    zcg_mul_vec(bradford, tgt, ltgt);
    if (!zcg_lms_scale(lref, ltgt, scale))
        return 0;
    memcpy(shaped, to_lms, sizeof shaped);
    zcg_scale_rows(shaped, scale);
    zcg_mul3(from_lms, shaped, full);
    return zcg_store_wb(full, out);
}
