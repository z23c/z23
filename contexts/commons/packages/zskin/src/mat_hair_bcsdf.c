// SPDX-License-Identifier: Apache-2.0
#include "zskn_internal.h"

static bool direction_ok(zskn_direction v)
{
    return fabs(v.elevation) <= ZSKN_PI / 2 && fabs(v.azimuth) <= ZSKN_PI;
}

static bool absorption_ok(double a)
{
    return a >= 0 && isfinite(a);
}

// Unit-area longitudinal tent. Restricting to the cylinder can only lose mass.
static double peak(double angle, double width)
{
    return fmax(0, 1 - fabs(angle) / width) / width;
}

// Integral of cos^8(phi/2) over a turn is 2*pi*70/256.
static double around(double cosine)
{
    double t = (1 + cosine) / 2;
    return t * t * t * t * (128 / (70 * ZSKN_PI));
}

static zskn_rgb attenuate(double scale, zskn_rgb a, double length)
{
    return (zskn_rgb){scale * exp(-a.r * length),
                      scale * exp(-a.g * length),
                      scale * exp(-a.b * length)};
}

bool zskn_hair(zskn_fiber fiber, zskn_direction wi, zskn_direction wo,
               zskn_lobes *out)
{
    double a = fiber.tilt, w = fiber.width;
    zskn_rgb s = fiber.absorption;
    if (!out || !direction_ok(wi) || !direction_ok(wo) ||
        !(a >= 0 && a <= 0.4) || !(w >= 0.001 && w <= 1) ||
        !absorption_ok(s.r) || !absorption_ok(s.g) || !absorption_ok(s.b))
        return false;

    double sum = wi.elevation + wo.elevation;
    double c = cos(wi.azimuth - wo.azimuth);
    double front = around(c);
    // Fixed interface reflectance keeps path budgets independent of wo.
    const double f = 0.046;
    double pass = (1 - f) * (1 - f);
    double skew = sin((wi.elevation - wo.elevation) / 2) / 1.55;
    double chord = 1 / sqrt(1 - skew * skew);
    out->r = f * front * peak(sum + 2 * a, w);
    out->tt = attenuate(pass * around(-c) * peak(sum, w / 2), s, chord);
    out->trt = attenuate(f * pass * front * peak(sum - 4 * a, 2 * w), s, 2 * chord);
    return true;
}
