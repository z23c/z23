/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips_internal.h"

static float hits(const float *alpha, size_t count, size_t stride,
                  float cutoff, float scale)
{
    size_t i, hit = 0;
    for (i = 0; i < count; i++) {
        float v = alpha[i * stride] * scale;
        if (v >= cutoff) hit++;
    }
    if (count == 0) return 0.f;
    return (float)hit / (float)count;
}

float zmips_alpha_coverage(const float *alpha, size_t count, float cutoff)
{
    if (!alpha || count == 0) return 0.f;
    return hits(alpha, count, 1u, cutoff, 1.f);
}

float zmips_alpha_scale_at(const float *alpha, size_t count, size_t stride,
                           float cutoff, float target)
{
    float lo = 0.f;
    float hi = 256.f;
    float clo, chi, elo, ehi;
    int i;
    if (!alpha || count == 0 || stride == 0) return 1.f;
    if (!(cutoff > 0.f)) return 1.f;
    if (cutoff > 1.f) cutoff = 1.f;
    if (!(target > 0.f)) return 0.f;
    if (target > 1.f) target = 1.f;
    for (i = 0; i < 20; i++) {
        float mid = 0.5f * (lo + hi);
        float cov = hits(alpha, count, stride, cutoff, mid);
        if (cov > target) hi = mid;
        else lo = mid;
    }
    clo = hits(alpha, count, stride, cutoff, lo);
    chi = hits(alpha, count, stride, cutoff, hi);
    elo = clo - target;
    if (elo < 0.f) elo = -elo;
    ehi = chi - target;
    if (ehi < 0.f) ehi = -ehi;
    if (ehi < elo) return hi;
    if (elo < ehi) return lo;
    if (chi >= target) return hi;
    return lo;
}

float zmips_alpha_scale(const float *alpha, size_t count, float cutoff,
                        float target)
{
    return zmips_alpha_scale_at(alpha, count, 1u, cutoff, target);
}

float zmips_image_coverage(const struct zmips_image *src, float cutoff)
{
    size_t n, i, hit = 0;
    if (!src || src->width == 0 || src->height == 0) return 0.f;
    n = (size_t)src->width * (size_t)src->height;
    for (i = 0; i < n; i++) {
        if (zmips_load_a(src, i) >= cutoff) hit++;
    }
    return (float)hit / (float)n;
}
