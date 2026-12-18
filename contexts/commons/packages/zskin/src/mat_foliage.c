// SPDX-License-Identifier: Apache-2.0
#include "zskn_internal.h"

static double dot(zskn_vec a, zskn_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static bool unit_vector(zskn_vec v)
{
    return fabs(dot(v, v) - 1) <= 1e-9;
}

bool zskn_leaf(double albedo, double transmission, zskn_vec normal,
               zskn_vec light, zskn_vec view, double *out)
{
    if (!out || !zskn_unit(albedo) || !zskn_unit(transmission) ||
        albedo + transmission > 1 || !unit_vector(normal) ||
        !unit_vector(light) || !unit_vector(view))
        return false;
    double nl = dot(normal, light), nv = dot(normal, view);
    double lv = dot(light, view);
    if (nl == 0 || nv == 0) {
        *out = 0;
    } else if ((nl > 0) == (nv > 0)) {
        double mirror = fmin(1, 2 * nl * nv - lv);
        *out = albedo * (0.96 / ZSKN_PI + 0.04 * zskn_gloss(mirror, 32));
    } else {
        double wrap = (1 + fmin(1, fabs(nl * nv))) / 2;
        *out = transmission * (0.6 * wrap / ZSKN_PI +
                               0.4 * zskn_gloss(fmin(1, -lv), 8));
    }
    return true;
}

bool zskn_bend(zskn_vec rest, double height, double strength,
               double seconds, double phase, zskn_vec *out)
{
    if (!out || !zskn_unit(height) || !zskn_unit(strength) ||
        !isfinite(dot(rest, rest)) || !isfinite(seconds) || !isfinite(phase))
        return false;
    double t = remainder(seconds, 2 * ZSKN_PI);
    double p = remainder(phase, 2 * ZSKN_PI);
    double gain = strength * height;
    double trunk = 0.32 * gain * height * sin(t);
    double branch = 0.08 * gain * sin(3 * t + p);
    double leaf = 0.02 * gain * sin(13 * t + 2 * p);
    // Local leaf rotation around z, branch around x, then trunk around z.
    double x = cos(leaf) * rest.x - sin(leaf) * rest.y;
    double y = sin(leaf) * rest.x + cos(leaf) * rest.y;
    double b = cos(branch) * y - sin(branch) * rest.z;
    *out = (zskn_vec){cos(trunk) * x - sin(trunk) * b,
                      sin(trunk) * x + cos(trunk) * b,
                      sin(branch) * y + cos(branch) * rest.z};
    return true;
}
