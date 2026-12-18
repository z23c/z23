/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Scaled radial dead zone and response curves. Only add, multiply, divide
 * and square root are used, so results do not depend on the maths library.
 */
#include "zinput/zinput.h"

#include <math.h>
#include <stddef.h>

#ifdef __clang__
#pragma STDC FP_CONTRACT OFF
#endif

static bool in_range(float v, float lo, float hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

bool zin_curve_valid(const zin_curve *c)
{
    if (c == NULL)
        return false;
    return in_range(c->inner_dz, 0.0f, 1.0f) &&
           in_range(c->outer_dz, 0.0f, 1.0f) && c->inner_dz < c->outer_dz &&
           in_range(c->gamma, 0.25f, 8.0f) &&
           in_range(c->s_curve, 0.0f, 1.0f) && in_range(c->snap, 0.0f, 0.9f);
}

/* t^gamma for t in [0,1], gamma in steps of 1/256. Non-decreasing in t. */
static double power_curve(double t, float gamma)
{
    unsigned q = (unsigned)(gamma * 256.0f + 0.5f);
    double r = 1.0;
    for (unsigned i = 0; i < q / 256u; ++i)
        r *= t;
    double root = t;
    for (unsigned bit = 128u; bit != 0u; bit >>= 1) {
        root = sqrt(root);
        if (q & bit)
            r *= root;
    }
    return r;
}

/* Map a raw magnitude onto [0,1] through dead zones and curves. */
static double shape(const zin_curve *c, double mag)
{
    if (mag <= (double)c->inner_dz)
        return 0.0;
    if (mag >= (double)c->outer_dz)
        return 1.0;
    double t = (mag - (double)c->inner_dz) /
               ((double)c->outer_dz - (double)c->inner_dz);
    double p = power_curve(t, c->gamma);
    double s = p * p * (3.0 - 2.0 * p);
    double r = p + (double)c->s_curve * (s - p);
    return r > 1.0 ? 1.0 : r;
}

/* Shrink each component by a share of the other: continuous, and it leaves
 * pure axes and exact diagonals pointing where they were. */
static void snap_direction(double snap, double *x, double *y)
{
    double ax = fabs(*x), ay = fabs(*y);
    double sx = ax - snap * ay, sy = ay - snap * ax;
    *x = copysign(sx > 0.0 ? sx : 0.0, *x);
    *y = copysign(sy > 0.0 ? sy : 0.0, *y);
}

zin_status zin_stick_apply(const zin_curve *c, float x, float y, float *ox,
                           float *oy)
{
    if (ox == NULL || oy == NULL)
        return ZIN_ERR_ARGS;
    *ox = 0.0f;
    *oy = 0.0f;
    if (!zin_curve_valid(c))
        return ZIN_ERR_ARGS;
    if (!isfinite(x) || !isfinite(y))
        return ZIN_ERR_NONFINITE;
    double dx = (double)x, dy = (double)y;
    double out = shape(c, sqrt(dx * dx + dy * dy));
    if (out <= 0.0)
        return ZIN_OK;
    snap_direction((double)c->snap, &dx, &dy);
    double len = sqrt(dx * dx + dy * dy);
    if (len <= 0.0)
        return ZIN_OK;
    float fx = (float)(dx / len * out), fy = (float)(dy / len * out);
    /* Rounding to float may push the length a hair past one. */
    while ((double)fx * (double)fx + (double)fy * (double)fy > 1.0) {
        fx = nextafterf(fx, 0.0f);
        fy = nextafterf(fy, 0.0f);
    }
    *ox = fx + 0.0f;
    *oy = fy + 0.0f;
    return ZIN_OK;
}

zin_status zin_axis_apply(const zin_curve *c, float v, float *out)
{
    if (out == NULL)
        return ZIN_ERR_ARGS;
    *out = 0.0f;
    if (!zin_curve_valid(c))
        return ZIN_ERR_ARGS;
    if (!isfinite(v))
        return ZIN_ERR_NONFINITE;
    float r = (float)shape(c, fabs((double)v));
    *out = copysignf(r, v) + 0.0f;
    return ZIN_OK;
}
