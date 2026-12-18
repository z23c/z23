/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Gravity, drag, point attractors, vortices and curl-noise turbulence.
 */
#include "zptc_internal.h"

#include <math.h>

#define ZPTC_MODES 4
#define ZPTC_CURL_STEP 1e-3

/* Wave vectors of the potential, four per component. */
static const double zptc_waves[3][ZPTC_MODES][3] = {
    {{1.0, 0.3, -0.7}, {-0.4, 1.1, 0.5}, {0.6, -0.8, 1.2}, {1.3, 0.9, 0.2}},
    {{0.2, -1.0, 0.8}, {1.2, 0.4, 0.6}, {-0.9, 0.7, -0.3}, {0.5, 1.4, -1.1}},
    {{-0.8, 0.6, 1.0}, {0.7, -1.3, -0.2}, {1.1, 0.5, 0.9}, {-0.3, -0.6, 1.3}}};

/* One component of the vector potential. */
static double potential(uint32_t seed, int axis, const double p[3])
{
    double sum = 0.0;
    for (int m = 0; m < ZPTC_MODES; m++) {
        uint32_t h = (seed ^ (uint32_t)(axis * ZPTC_MODES + m + 1)) *
                     UINT32_C(2654435761);
        h ^= h >> 15;
        h *= UINT32_C(2246822519);
        h ^= h >> 13;
        const double *w = zptc_waves[axis][m];
        sum += sin(w[0] * p[0] + w[1] * p[1] + w[2] * p[2] +
                   (double)h * (6.28318530717958647692 * 0x1p-32));
    }
    return sum / ZPTC_MODES;
}

/* d(potential[axis]) / d(q[along]). */
static double slope(uint32_t seed, int axis, const double q[3], int along)
{
    double high[3] = {q[0], q[1], q[2]};
    double low[3] = {q[0], q[1], q[2]};
    high[along] += ZPTC_CURL_STEP;
    low[along] -= ZPTC_CURL_STEP;
    return (potential(seed, axis, high) - potential(seed, axis, low)) /
           (2.0 * ZPTC_CURL_STEP);
}

static bool finite3(const double v[3])
{
    return isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

static void curl_at(uint32_t seed, double frequency, const double point[3],
                    double out[3])
{
    double q[3];
    for (int k = 0; k < 3; k++)
        q[k] = point[k] * frequency;
    out[0] = slope(seed, 2, q, 1) - slope(seed, 1, q, 2);
    out[1] = slope(seed, 0, q, 2) - slope(seed, 2, q, 0);
    out[2] = slope(seed, 1, q, 0) - slope(seed, 0, q, 1);
}

zptc_status zptc_curl(uint32_t seed, double frequency, const double point[3],
                      double velocity[3])
{
    if (!point || !velocity)
        return ZPTC_ERR_ARGS;
    if (!isfinite(frequency) || !finite3(point))
        return ZPTC_ERR_NONFINITE;
    if (!(frequency > 0.0))
        return ZPTC_ERR_ARGS;
    const double scaled[3] = {point[0] * frequency, point[1] * frequency,
                              point[2] * frequency};
    if (!finite3(scaled))
        return ZPTC_ERR_NONFINITE;
    double curl[3];
    curl_at(seed, frequency, point, curl);
    if (!finite3(curl))
        return ZPTC_ERR_NONFINITE;
    for (int k = 0; k < 3; k++)
        velocity[k] = curl[k];
    return ZPTC_OK;
}

static zptc_status attractor_check(const zptc_attractor *a)
{
    if (!zptc_finite_all(a->center, 3) || !isfinite(a->strength) ||
        !isfinite(a->softening))
        return ZPTC_ERR_NONFINITE;
    return a->softening > 0.0f ? ZPTC_OK : ZPTC_ERR_ARGS;
}

static zptc_status vortex_check(const zptc_vortex *v)
{
    if (!zptc_finite_all(v->center, 3) || !zptc_finite_all(v->axis, 3) ||
        !isfinite(v->strength) || !isfinite(v->softening))
        return ZPTC_ERR_NONFINITE;
    bool aimed = v->axis[0] != 0 || v->axis[1] != 0 || v->axis[2] != 0;
    return aimed && v->softening > 0.0f ? ZPTC_OK : ZPTC_ERR_ARGS;
}

static zptc_status scalar_check(const zptc_forces *f)
{
    if (!zptc_finite_all(f->gravity, 3) || !isfinite(f->drag) ||
        !isfinite(f->curl_strength) || !isfinite(f->curl_frequency))
        return ZPTC_ERR_NONFINITE;
    bool turbulent = f->curl_strength != 0.0f;
    if (f->drag < 0.0f || (turbulent && !(f->curl_frequency > 0.0f)))
        return ZPTC_ERR_ARGS;
    if ((f->attractor_count && !f->attractors) ||
        (f->vortex_count && !f->vortices))
        return ZPTC_ERR_ARGS;
    return ZPTC_OK;
}

zptc_status zptc_forces_check(const zptc_forces *f)
{
    zptc_status status = scalar_check(f);
    for (size_t i = 0; status == ZPTC_OK && i < f->attractor_count; i++)
        status = attractor_check(&f->attractors[i]);
    for (size_t i = 0; status == ZPTC_OK && i < f->vortex_count; i++)
        status = vortex_check(&f->vortices[i]);
    return status;
}

static void attract(const zptc_attractor *a, const double p[3], double acc[3])
{
    double d[3], r2 = (double)a->softening * (double)a->softening;
    for (int k = 0; k < 3; k++) {
        d[k] = (double)a->center[k] - p[k];
        r2 += d[k] * d[k];
    }
    double scale = (double)a->strength / (r2 * sqrt(r2));
    for (int k = 0; k < 3; k++)
        acc[k] += d[k] * scale;
}

static void swirl(const zptc_vortex *v, const double p[3], double acc[3])
{
    double n[3] = {v->axis[0], v->axis[1], v->axis[2]};
    double length = sqrt(n[0] * n[0] + n[1] * n[1] + n[2] * n[2]);
    double r[3], along = 0.0;
    for (int k = 0; k < 3; k++) {
        n[k] /= length;
        r[k] = p[k] - (double)v->center[k];
        along += r[k] * n[k];
    }
    double r2 = (double)v->softening * (double)v->softening;
    for (int k = 0; k < 3; k++) {
        r[k] -= along * n[k];
        r2 += r[k] * r[k];
    }
    double scale = (double)v->strength / r2;
    acc[0] += (n[1] * r[2] - n[2] * r[1]) * scale;
    acc[1] += (n[2] * r[0] - n[0] * r[2]) * scale;
    acc[2] += (n[0] * r[1] - n[1] * r[0]) * scale;
}

void zptc_fields(const zptc_forces *f, double seconds, zptc_motion *m)
{
    for (int k = 0; k < 3; k++) {
        m->a[k] = f->gravity[k];
        m->c[k] = 0.0;
    }
    for (size_t i = 0; i < f->attractor_count; i++)
        attract(&f->attractors[i], m->p, m->a);
    for (size_t i = 0; i < f->vortex_count; i++)
        swirl(&f->vortices[i], m->p, m->a);
    if (f->curl_strength != 0.0f) {
        curl_at(f->curl_seed, f->curl_frequency, m->p, m->c);
        for (int k = 0; k < 3; k++)
            m->c[k] *= (double)f->curl_strength;
    }
    /* Restate drag as a constant acceleration over this interval. */
    if (f->drag > 0.0f && seconds > 0.0) {
        double keep = exp(-(double)f->drag * seconds);
        for (int k = 0; k < 3; k++)
            m->a[k] = ((m->v[k] + m->a[k] * seconds) * keep - m->v[k]) /
                      seconds;
    }
}
