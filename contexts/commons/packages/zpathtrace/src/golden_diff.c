/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static void sift(double *a, size_t n, size_t i)
{
    double value = a[i];
    while (i < n / 2) {
        size_t child = 2 * i + 1;
        if (child + 1 < n && a[child + 1] > a[child])
            ++child;
        if (a[child] <= value)
            break;
        a[i] = a[child];
        i = child;
    }
    a[i] = value;
}

/* Discard floor(n/100) maxima to expose the nearest-rank percentile. */
static double percentile(double *a, size_t n)
{
    for (size_t i = n / 2; i > 0; --i)
        sift(a, n, i - 1);
    for (size_t i = n / 100; i > 0; --i) {
        --n;
        a[0] = a[n];
        sift(a, n, 0);
    }
    return a[0];
}

static bool valid_limits(const struct zpt_golden_limits *l)
{
    return l && isfinite(l->rmse) && l->rmse >= 0 &&
           isfinite(l->log_rmse) && l->log_rmse >= 0 &&
           isfinite(l->p99) && l->p99 >= 0 &&
           isfinite(l->max_delta) && l->max_delta >= 0;
}

static bool measure(const float *a, const float *b, size_t n, double *scratch,
                    struct zpt_golden_report *r)
{
    double linear = 0, logs = 0;
    for (size_t i = 0; i < n; ++i, a += 3, b += 3) {
        if (!color_ok(a) || !color_ok(b))
            return false;
        double peak = 0;
        for (int c = 0; c < 3; ++c) {
            double delta = (double)a[c] - b[c];
            peak = fmax(peak, fabs(delta));
            linear += delta * delta;
        }
        scratch[i] = peak;
        r->max_delta = fmax(r->max_delta, peak);
        double d = log1p(luminance(a)) - log1p(luminance(b));
        logs += d * d;
    }
    r->rmse = sqrt(linear / (3 * n));
    r->log_rmse = sqrt(logs / n);
    r->p99 = percentile(scratch, n);
    return true;
}

bool zpt_golden_diff(const float *ref, const float *live, size_t pixels,
                     double *scratch, const struct zpt_golden_limits *limits,
                     struct zpt_golden_report *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!ref || !live || !scratch || !pixels || pixels > SIZE_MAX / sizeof(float) / 3 ||
        pixels > SIZE_MAX / sizeof(double) || !valid_limits(limits))
        return false;
    if (!measure(ref, live, pixels, scratch, out)) {
        memset(out, 0, sizeof *out);
        return false;
    }
    out->passed = out->rmse <= limits->rmse && out->log_rmse <= limits->log_rmse &&
                  out->p99 <= limits->p99 && out->max_delta <= limits->max_delta;
    return true;
}
