/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmip_internal.h"

static float zmip_hits(const float *alpha, size_t count, size_t stride,
                       float cutoff, float scale)
{
    size_t i, hit = 0;
    for (i = 0; i < count; i++) {
        float v = alpha[i * stride] * scale;
        if (v >= cutoff) hit++;
    }
    return (float)hit / (float)count;
}

float zmip_alpha_coverage(const float *alpha, size_t count, float cutoff)
{
    if (!alpha || count == 0) return 0.f;
    return zmip_hits(alpha, count, 1u, cutoff, 1.f);
}

float zmip_alpha_scale_at(const float *alpha, size_t count, size_t stride,
                          float cutoff, float target_coverage)
{
    float lo = 0.f;
    float hi = 64.f;
    float clo, chi, elo, ehi;
    int i;
    if (!alpha || count == 0 || stride == 0) return 1.f;
    if (!(cutoff > 0.f)) return 1.f;
    if (!(target_coverage > 0.f)) return 0.f;
    if (target_coverage > 1.f) target_coverage = 1.f;
    for (i = 0; i < 24; i++) {
        float mid = 0.5f * (lo + hi);
        float cov = zmip_hits(alpha, count, stride, cutoff, mid);
        if (cov > target_coverage) hi = mid;
        else lo = mid;
    }
    clo = zmip_hits(alpha, count, stride, cutoff, lo);
    chi = zmip_hits(alpha, count, stride, cutoff, hi);
    elo = clo - target_coverage;
    if (elo < 0.f) elo = -elo;
    ehi = chi - target_coverage;
    if (ehi < 0.f) ehi = -ehi;
    if (ehi < elo) return hi;
    return lo;
}

float zmip_alpha_coverage_scale(const float *alpha, size_t count,
                                float cutoff, float target_coverage)
{
    return zmip_alpha_scale_at(alpha, count, 1u, cutoff, target_coverage);
}
