/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmip_internal.h"

#include <math.h>

bool zmip_renormalize(float *x, float *y, float *z)
{
    double dx, dy, dz, len;
    if (!x || !y || !z) return false;
    dx = (double)(*x);
    dy = (double)(*y);
    dz = (double)(*z);
    if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz)) {
        *x = 0.f;
        *y = 0.f;
        *z = 1.f;
        return false;
    }
    len = sqrt(dx * dx + dy * dy + dz * dz);
    if (!isfinite(len) || !(len > 1.0e-20)) {
        *x = 0.f;
        *y = 0.f;
        *z = 1.f;
        return false;
    }
    *x = (float)(dx / len);
    *y = (float)(dy / len);
    *z = (float)(dz / len);
    return true;
}

/* Variance of a mean unit vector of the given length. */
float zmip_toksvig_variance(float mean_length)
{
    if (!(mean_length > 0.f)) return 1.f;
    if (mean_length >= 1.f) return 0.f;
    return (1.f - mean_length) / mean_length;
}

float zmip_toksvig_roughness(float roughness, float mean_length)
{
    float a2, sum;
    if (!(roughness > 0.f)) roughness = 0.f;
    if (roughness > 1.f) roughness = 1.f;
    a2 = roughness * roughness;
    sum = a2 + zmip_toksvig_variance(mean_length);
    if (sum > 1.f) sum = 1.f;
    return sqrtf(sum);
}
