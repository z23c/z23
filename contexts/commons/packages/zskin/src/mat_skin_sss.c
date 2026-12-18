// SPDX-License-Identifier: Apache-2.0
#include "zskn_internal.h"

double zskn_profile(double r, double d, double albedo)
{
    if (!(r > 0 && d > 0 && isfinite(r) && isfinite(d) && zskn_unit(albedo)))
        return NAN;
    if (albedo == 0)
        return 0;
    // Factor out the slow exponential before combining extreme scales.
    double t = (r / d) / 3;
    return exp(log(albedo) - log(8 * ZSKN_PI) - log(r) - log(d) - t +
               log1p(exp(-2 * t)));
}

// Integrate each exponential over a bin. The last bin includes the tail.
static double bin(double step, size_t i, size_t radius)
{
    if (!radius)
        return 1;
    if (!i)
        return -expm1(-0.5 * step);
    double tail = exp(-((double)i - 0.5) * step);
    return 0.5 * tail * (i == radius ? 1 : -expm1(-step));
}

static double weight(double step, size_t i, size_t radius)
{
    return 0.25 * bin(step, i, radius) + 0.75 * bin(step / 3, i, radius);
}

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

bool zskn_kernel(zskn_rgb d, double pitch, size_t radius, zskn_rgb *taps)
{
    if (!taps || radius > (SIZE_MAX / sizeof(*taps) - 1) / 2 ||
        !positive(pitch) || !positive(d.r) || !positive(d.g) || !positive(d.b))
        return false;
    for (size_t i = 0; i <= radius; ++i) {
        zskn_rgb w = {weight(pitch / d.r, i, radius),
                      weight(pitch / d.g, i, radius),
                      weight(pitch / d.b, i, radius)};
        taps[radius - i] = taps[radius + i] = w;
    }
    return true;
}

double zskn_specular(double incidence, double mirror)
{
    if (!zskn_unit(incidence) || !(fabs(mirror) <= 1))
        return NAN;
    return zskn_fresnel(incidence, 0.028) *
           (0.7 * zskn_gloss(mirror, 24) + 0.3 * zskn_gloss(mirror, 128));
}
