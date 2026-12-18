/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips_internal.h"

#include <math.h>

int zmips_renormalize(float *x, float *y, float *z)
{
    double dx, dy, dz, len;
    if (!x || !y || !z) return 0;
    dx = (double)(*x);
    dy = (double)(*y);
    dz = (double)(*z);
    if (!isfinite(dx) || !isfinite(dy) || !isfinite(dz)) {
        *x = 0.f;
        *y = 0.f;
        *z = 1.f;
        return 0;
    }
    len = sqrt(dx * dx + dy * dy + dz * dz);
    if (!(len > 1.0e-20)) {
        *x = 0.f;
        *y = 0.f;
        *z = 1.f;
        return 0;
    }
    *x = (float)(dx / len);
    *y = (float)(dy / len);
    *z = (float)(dz / len);
    return 1;
}

float zmips_toksvig_variance(float mean_length)
{
    if (!(mean_length > 0.f)) return 1.f;
    if (mean_length >= 1.f) return 0.f;
    return (1.f - mean_length) / mean_length;
}

float zmips_toksvig_roughness(float roughness, float mean_length)
{
    float a2, sum;
    if (!(roughness > 0.f)) roughness = 0.f;
    if (roughness > 1.f) roughness = 1.f;
    a2 = roughness * roughness;
    sum = a2 + zmips_toksvig_variance(mean_length);
    if (sum > 1.f) sum = 1.f;
    if (!(sum > 0.f)) return 0.f;
    return sqrtf(sum);
}
