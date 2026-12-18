/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwavmix/zwavmix.h"

#include <math.h>
#include <stdint.h>

static const double k_pi = 3.14159265358979323846;
static const double k_denorm = 1e-18;

static double flush_denorm(double z)
{
    if (fabs(z) < k_denorm)
        return 0.0;
    return z;
}

static void bq_clear(struct zwavmix_biquad *bq)
{
    bq->b0 = 0.0;
    bq->b1 = 0.0;
    bq->b2 = 0.0;
    bq->a1 = 0.0;
    bq->a2 = 0.0;
    bq->z1 = 0.0;
    bq->z2 = 0.0;
}

static int coef_finite(const struct zwavmix_biquad *bq)
{
    if (!isfinite(bq->b0) || !isfinite(bq->b1) || !isfinite(bq->b2))
        return 0;
    if (!isfinite(bq->a1) || !isfinite(bq->a2))
        return 0;
    if (!isfinite(bq->z1) || !isfinite(bq->z2))
        return 0;
    return 1;
}

static int bq_store(struct zwavmix_biquad *bq, double b0, double b1, double b2,
                    double a0, double a1, double a2)
{
    if (!isfinite(a0) || a0 == 0.0)
        return 0;
    bq->b0 = b0 / a0;
    bq->b1 = b1 / a0;
    bq->b2 = b2 / a0;
    bq->a1 = a1 / a0;
    bq->a2 = a2 / a0;
    bq->z1 = 0.0;
    bq->z2 = 0.0;
    if (!isfinite(bq->b0) || !isfinite(bq->b1) || !isfinite(bq->b2))
        return 0;
    if (!isfinite(bq->a1) || !isfinite(bq->a2))
        return 0;
    return 1;
}

static int shape_lpf(struct zwavmix_biquad *bq, double cw, double alpha)
{
    double b0 = (1.0 - cw) * 0.5;
    return bq_store(bq, b0, 1.0 - cw, b0, 1.0 + alpha, -2.0 * cw,
                    1.0 - alpha);
}

static int shape_hpf(struct zwavmix_biquad *bq, double cw, double alpha)
{
    double b0 = (1.0 + cw) * 0.5;
    return bq_store(bq, b0, -(1.0 + cw), b0, 1.0 + alpha, -2.0 * cw,
                    1.0 - alpha);
}

static int shape_bpf(struct zwavmix_biquad *bq, double cw, double alpha)
{
    return bq_store(bq, alpha, 0.0, -alpha, 1.0 + alpha, -2.0 * cw,
                    1.0 - alpha);
}

static int shape_peak(struct zwavmix_biquad *bq, double cw, double alpha,
                      double a)
{
    return bq_store(bq, 1.0 + alpha * a, -2.0 * cw, 1.0 - alpha * a,
                    1.0 + alpha / a, -2.0 * cw, 1.0 - alpha / a);
}

static int shape_lowshelf(struct zwavmix_biquad *bq, double cw, double alpha,
                          double a)
{
    double sa = sqrt(a);
    double two = 2.0 * sa * alpha;
    double ap = a + 1.0;
    double am = a - 1.0;
    double b0 = a * (ap - am * cw + two);
    double b1 = 2.0 * a * (am - ap * cw);
    double b2 = a * (ap - am * cw - two);
    double a0 = ap + am * cw + two;
    double a1 = -2.0 * (am + ap * cw);
    double a2 = ap + am * cw - two;
    return bq_store(bq, b0, b1, b2, a0, a1, a2);
}

static int shape_highshelf(struct zwavmix_biquad *bq, double cw, double alpha,
                           double a)
{
    double sa = sqrt(a);
    double two = 2.0 * sa * alpha;
    double ap = a + 1.0;
    double am = a - 1.0;
    double b0 = a * (ap + am * cw + two);
    double b1 = -2.0 * a * (am + ap * cw);
    double b2 = a * (ap + am * cw - two);
    double a0 = ap - am * cw + two;
    double a1 = 2.0 * (am - ap * cw);
    double a2 = ap - am * cw - two;
    return bq_store(bq, b0, b1, b2, a0, a1, a2);
}

static int uses_gain(int kind)
{
    if (kind == ZWAVMIX_BQ_PEAK)
        return 1;
    if (kind == ZWAVMIX_BQ_LOWSHELF)
        return 1;
    if (kind == ZWAVMIX_BQ_HIGHSHELF)
        return 1;
    return 0;
}

static int kind_ok(int kind)
{
    return kind >= ZWAVMIX_BQ_LPF && kind <= ZWAVMIX_BQ_HIGHSHELF;
}

static int band_ok(double freq, double sr, double q)
{
    if (!isfinite(sr) || !(sr > 0.0))
        return 0;
    if (!isfinite(freq) || !(freq > 0.0) || !(freq < sr * 0.5))
        return 0;
    if (!isfinite(q) || !(q > 0.0))
        return 0;
    return 1;
}

static int shape(struct zwavmix_biquad *bq, int kind, double cw, double alpha,
                 double a)
{
    if (kind == ZWAVMIX_BQ_LPF)
        return shape_lpf(bq, cw, alpha);
    if (kind == ZWAVMIX_BQ_HPF)
        return shape_hpf(bq, cw, alpha);
    if (kind == ZWAVMIX_BQ_BPF)
        return shape_bpf(bq, cw, alpha);
    if (kind == ZWAVMIX_BQ_PEAK)
        return shape_peak(bq, cw, alpha, a);
    if (kind == ZWAVMIX_BQ_LOWSHELF)
        return shape_lowshelf(bq, cw, alpha, a);
    if (kind == ZWAVMIX_BQ_HIGHSHELF)
        return shape_highshelf(bq, cw, alpha, a);
    return 0;
}

int zwavmix_biquad_design(struct zwavmix_biquad *bq, int kind,
                          double sample_rate, double freq_hz, double q,
                          double gain_db)
{
    double w, alpha, a;
    if (!bq)
        return 0;
    if (!kind_ok(kind) || !band_ok(freq_hz, sample_rate, q)) {
        bq_clear(bq);
        return 0;
    }
    if (uses_gain(kind) && !isfinite(gain_db)) {
        bq_clear(bq);
        return 0;
    }
    w = 2.0 * k_pi * freq_hz / sample_rate;
    alpha = sin(w) / (2.0 * q);
    a = 1.0;
    if (uses_gain(kind))
        a = pow(10.0, gain_db / 40.0);
    if (!(a > 0.0) || !isfinite(a) || !isfinite(alpha)) {
        bq_clear(bq);
        return 0;
    }
    if (!shape(bq, kind, cos(w), alpha, a)) {
        bq_clear(bq);
        return 0;
    }
    return 1;
}

int zwavmix_biquad_reset(struct zwavmix_biquad *bq)
{
    if (!bq)
        return 0;
    bq->z1 = 0.0;
    bq->z2 = 0.0;
    return 1;
}

static int bq_step(struct zwavmix_biquad *bq, double x, double *out)
{
    double y = bq->b0 * x + bq->z1;
    double next_z1 = bq->b1 * x - bq->a1 * y + bq->z2;
    double next_z2 = bq->b2 * x - bq->a2 * y;
    if (!isfinite(y) || !isfinite(next_z1) || !isfinite(next_z2))
        return 0;
    bq->z1 = flush_denorm(next_z1);
    bq->z2 = flush_denorm(next_z2);
    *out = y;
    return 1;
}

double zwavmix_biquad_tick(struct zwavmix_biquad *bq, double x)
{
    double y;
    if (!bq || !isfinite(x) || !bq_step(bq, x, &y))
        return 0.0;
    return y;
}

static int ranges_overlap(const double *a, const double *b, size_t n)
{
    uintptr_t ua, ub, ea, eb, bytes;
    if (a == b || n == 0)
        return 0;
    bytes = n * sizeof(double);
    ua = (uintptr_t)a;
    ub = (uintptr_t)b;
    if (ua > UINTPTR_MAX - bytes || ub > UINTPTR_MAX - bytes)
        return 1;
    ea = ua + bytes;
    eb = ub + bytes;
    return ua < eb && ub < ea;
}

static int block_finite(const double *x, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (!isfinite(x[i]))
            return 0;
    }
    return 1;
}

int zwavmix_biquad_process(struct zwavmix_biquad *bq, const double *in,
                           double *out, size_t n)
{
    size_t i;
    if (!bq || !in || !out)
        return 0;
    if (n > ZWAVMIX_CAP)
        return 0;
    if (ranges_overlap(in, out, n))
        return 0;
    if (!coef_finite(bq) || !block_finite(in, n))
        return 0;
    struct zwavmix_biquad pending = *bq;
    for (i = 0; i < n; i++) {
        if (!bq_step(&pending, in[i], &out[i]))
            return 0;
    }
    bq->z1 = pending.z1;
    bq->z2 = pending.z2;
    return 1;
}

static int probe_ok(double freq, double sr)
{
    if (!isfinite(sr) || !(sr > 0.0))
        return 0;
    if (!isfinite(freq) || freq < 0.0 || freq > sr * 0.5)
        return 0;
    return 1;
}

static double mag2(double nr, double ni, double dr, double di)
{
    double d2 = dr * dr + di * di;
    if (!(d2 > 0.0) || !isfinite(d2))
        return -1.0;
    return (nr * nr + ni * ni) / d2;
}

int zwavmix_biquad_response_db(const struct zwavmix_biquad *bq, double freq_hz,
                               double sample_rate, double *db)
{
    double w, c, s, c2, s2, nr, ni, dr, di, m2;
    if (!bq || !db)
        return 0;
    if (!probe_ok(freq_hz, sample_rate) || !coef_finite(bq))
        return 0;
    w = 2.0 * k_pi * freq_hz / sample_rate;
    c = cos(w);
    s = sin(w);
    c2 = c * c - s * s;
    s2 = 2.0 * s * c;
    nr = bq->b0 + bq->b1 * c + bq->b2 * c2;
    ni = -(bq->b1 * s + bq->b2 * s2);
    dr = 1.0 + bq->a1 * c + bq->a2 * c2;
    di = -(bq->a1 * s + bq->a2 * s2);
    m2 = mag2(nr, ni, dr, di);
    if (!isfinite(m2) || m2 < 0.0)
        return 0;
    if (m2 == 0.0) {
        *db = -240.0;
        return 1;
    }
    *db = 10.0 * log10(m2);
    if (!isfinite(*db))
        return 0;
    return 1;
}
