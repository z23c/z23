/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmp_internal.h"

static float sign_nz(float value)
{
    if (value < 0.f) return -1.f;
    return 1.f;
}

/* Lower hemisphere, including z == 0, folds across the square. */
static void fold_oct(float *x, float *y)
{
    float nx = (1.f - zmp_absf(*y)) * sign_nz(*x);
    float ny = (1.f - zmp_absf(*x)) * sign_nz(*y);
    *x = nx;
    *y = ny;
}

int zmp_norm_encode(float x, float y, float z, struct zmp_qnorm *out)
{
    double sum;
    float ox;
    float oy;
    float oz;
    if (!out) return ZMP_ERR_NULL;
    if (!zmp_f_finite(x)) return ZMP_ERR_RANGE;
    if (!zmp_f_finite(y)) return ZMP_ERR_RANGE;
    if (!zmp_f_finite(z)) return ZMP_ERR_RANGE;
    sum = (double)zmp_absf(x) + zmp_absf(y) + zmp_absf(z);
    if (!(sum > 0.0)) return ZMP_ERR_RANGE;
    ox = (float)(x / sum);
    oy = (float)(y / sum);
    oz = (float)(z / sum);
    if (oz <= 0.f) fold_oct(&ox, &oy);
    out->u = zmp_unorm(ox * 0.5f + 0.5f);
    out->v = zmp_unorm(oy * 0.5f + 0.5f);
    return ZMP_OK;
}

int zmp_norm_decode(const struct zmp_qnorm *q, struct zmp_vec3 *out)
{
    float ox;
    float oy;
    float oz;
    float len2;
    float inv;
    if (!q || !out) return ZMP_ERR_NULL;
    if (zmp_ranges_overlap(q, sizeof *q, out, sizeof *out)) return ZMP_ERR_ALIAS;
    ox = (float)q->u * (1.f / 65535.f);
    oy = (float)q->v * (1.f / 65535.f);
    ox = ox * 2.f - 1.f;
    oy = oy * 2.f - 1.f;
    oz = 1.f - zmp_absf(ox) - zmp_absf(oy);
    if (oz <= 0.f) fold_oct(&ox, &oy);
    len2 = ox * ox + oy * oy + oz * oz;
    if (!(len2 > 0.f)) return ZMP_ERR_RANGE;
    inv = 1.f / zmp_sqrtf(len2);
    out->x = ox * inv;
    out->y = oy * inv;
    out->z = oz * inv;
    return ZMP_OK;
}
