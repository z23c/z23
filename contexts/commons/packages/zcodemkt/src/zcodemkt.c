/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcm_internal.h"

#include <float.h>
#include <math.h>

bool zcm_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    if (an == 0 || bn == 0)
        return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}

static bool valid_quote(const double *q, uint8_t k, double b, const double *out,
                        size_t count)
{
    if (!q || !out || k < 2 || k > ZCM_MAX_OUTCOMES || !isfinite(b) || b <= 0)
        return false;
    if (zcm_overlap(q, k * sizeof *q, out, count * sizeof *out))
        return false;
    for (uint8_t i = 0; i < k; ++i)
        if (!isfinite(q[i]))
            return false;
    return true;
}

/* Scale before subtracting if opposite signs make the gap overflow. */
static long double scaled_gap(long double a, long double m, long double b)
{
    if (signbit(a) != signbit(m) && fabsl(a) > LDBL_MAX - fabsl(m))
        return a / b - m / b;
    return (a - m) / b;
}

static double max_share(const double *q, uint8_t k)
{
    double m = q[0];
    for (uint8_t i = 1; i < k; ++i)
        m = fmax(m, q[i]);
    return m;
}

static long double shifted_weights(const double *q, uint8_t k, double b, double m,
                                   long double *weight)
{
    long double sum = 0;
    for (uint8_t i = 0; i < k; ++i) {
        weight[i] = expl(scaled_gap(q[i], m, b));
        sum += weight[i];
    }
    return sum;
}

enum zcontract_err zcm_cost(const double *q, uint8_t k, double b, double *out)
{
    if (!valid_quote(q, k, b, out, 1))
        return ZCONTRACT_INVALID_ARG;
    uint8_t peak = 0;
    double second = -DBL_MAX;
    for (uint8_t i = 1; i < k; ++i) {
        if (q[i] > q[peak]) {
            second = q[peak];
            peak = i;
        } else {
            second = fmax(second, q[i]);
        }
    }
    double m = q[peak];
    long double tail = 0;
    bool in_credits = scaled_gap(second, m, b) < -40;
    long double offset = in_credits ? logl(b) : 0;
    for (uint8_t i = 0; i < k; ++i)
        if (i != peak)
            tail += expl(offset + scaled_gap(q[i], m, b));
    long double cost = in_credits ? m + tail : fmal(b, log1pl(tail), m);
    *out = (double)fminl(DBL_MAX, cost);
    return ZCONTRACT_OK;
}

enum zcontract_err zcm_probabilities(const double *q, uint8_t k, double b, double *out)
{
    if (!valid_quote(q, k, b, out, k))
        return ZCONTRACT_INVALID_ARG;
    long double w[ZCM_MAX_OUTCOMES];
    long double sum = shifted_weights(q, k, b, max_share(q, k), w);
    for (uint8_t i = 0; i < k; ++i)
        out[i] = fmin(nextafter(1, 0), fmax(DBL_TRUE_MIN, (double)(w[i] / sum)));
    return ZCONTRACT_OK;
}

static long double other_log_mass(const double *q, uint8_t k, double b, uint8_t outcome,
                                  double *m)
{
    uint8_t peak = outcome == 0 ? 1 : 0;
    for (uint8_t i = 0; i < k; ++i)
        if (i != outcome && q[i] > q[peak])
            peak = i;
    *m = q[peak];
    long double tail = 0;
    for (uint8_t i = 0; i < k; ++i)
        if (i != outcome && i != peak)
            tail += expl(scaled_gap(q[i], *m, b));
    return log1pl(tail);
}

static long double probability(long double odds)
{
    if (odds >= 0)
        return 1 / (1 + expl(-odds));
    long double weight = expl(odds);
    return weight / (1 + weight);
}

/* The changed outcome is a two-term log-sum-exp against the unchanged mass. */
static long double short_trade(long double odds, long double step, long double delta)
{
    if (odds < -40 && delta != 0) {
        long double factor = step == 0 ? 1 : expm1l(step) / step;
        return copysignl(expl(logl(fabsl(delta)) + odds + logl(factor)), delta);
    }
    long double p = probability(odds);
    if (step == 0)
        return delta * p;
    long double relative = expm1l(step);
    long double change = p * relative;
    if (change == 0)
        return delta * p * (relative / step);
    return delta * p * (relative / step) * (log1pl(change) / change);
}

/* Combine the largest opposite-sign terms first. This preserves small
 * trades on a large common share offset and near-cancelling large trades. */
static long double end_gap(double q, double m, double b, double delta)
{
    long double terms[] = {q, -(long double)m, delta};
    for (size_t i = 1; i < 3; ++i) {
        for (size_t j = i; j > 0 && fabsl(terms[j]) > fabsl(terms[j - 1]); --j) {
            long double swap = terms[j];
            terms[j] = terms[j - 1];
            terms[j - 1] = swap;
        }
    }
    if (signbit(terms[0]) != signbit(terms[1]))
        return scaled_gap(terms[0] + terms[1], -terms[2], b);
    if (signbit(terms[0]) != signbit(terms[2]))
        return scaled_gap(terms[0] + terms[2], -terms[1], b);
    return terms[0] / b + terms[1] / b + terms[2] / b;
}

static long double scaled_correction(long double odds, long double b)
{
    long double magnitude = fabsl(odds);
    if (magnitude > 40)
        return expl(logl(b) - magnitude);
    return b * log1pl(expl(-magnitude));
}

static long double crossing_charge(double q, double m, double b, double delta,
                                   long double odds, long double mass)
{
    if (isfinite(odds))
        return b * odds;
    long double gap = delta > 0 ? end_gap(q, m, 1, delta) : scaled_gap(q, m, 1);
    return fmal(-b, mass, gap);
}

long double zcm_quote(const double *q, uint8_t k, double b, uint8_t outcome, double delta)
{
    double m;
    long double mass = other_log_mass(q, k, b, outcome, &m);
    long double step = (long double)delta / b;
    long double before = scaled_gap(q[outcome], m, b) - mass;
    if (fabsl(step) <= 0.5L)
        return short_trade(before, step, delta);
    long double after = end_gap(q[outcome], m, b, delta) - mass;
    long double correction = scaled_correction(after, b) - scaled_correction(before, b);
    if (before >= 0 && after >= 0)
        return delta + correction;
    if (before < 0 && after < 0)
        return correction;
    if (after >= 0)
        return crossing_charge(q[outcome], m, b, delta, after, mass) + correction;
    return -crossing_charge(q[outcome], m, b, delta, before, mass) + correction;
}

static double bounded_quote(const double *q, uint8_t k, double b, uint8_t outcome,
                            double delta)
{
    long double quote = zcm_quote(q, k, b, outcome, delta);
    return (double)fminl(fmax(0, delta), fmaxl(fmin(0, delta), quote));
}

enum zcontract_err zcm_trade_cost(const double *q, uint8_t k, double b,
                                 uint8_t outcome, double delta_shares, double *out)
{
    if (!valid_quote(q, k, b, out, 1) || outcome >= k || !isfinite(delta_shares))
        return ZCONTRACT_INVALID_ARG;
    *out = bounded_quote(q, k, b, outcome, delta_shares);
    return ZCONTRACT_OK;
}

enum zcontract_err zcm_shares_for_budget(const double *q, uint8_t k, double b,
                                        uint8_t outcome, double max_cost, double *out)
{
    if (!valid_quote(q, k, b, out, 1) || outcome >= k ||
        !isfinite(max_cost) || max_cost <= 0)
        return ZCONTRACT_INVALID_ARG;
    double lo = max_cost, hi = DBL_MAX;
    if (bounded_quote(q, k, b, outcome, hi) <= max_cost) {
        *out = hi;
        return ZCONTRACT_OK;
    }
    while (nextafter(lo, hi) < hi) {
        double mid = lo + (hi - lo) / 2;
        if (mid == lo || mid == hi)
            break;
        if (bounded_quote(q, k, b, outcome, mid) <= max_cost)
            lo = mid;
        else
            hi = mid;
    }
    *out = lo;
    return ZCONTRACT_OK;
}
