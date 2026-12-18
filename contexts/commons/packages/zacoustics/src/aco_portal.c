/* SPDX-License-Identifier: Apache-2.0 */
#include "zaco_internal.h"

static bool valid_door(const zaco_portal *d)
{
    if (!zaco_valid_point((zaco_point){0, d->y_min, d->z_min}) ||
        !zaco_valid_point((zaco_point){0, d->y_max, d->z_max}) ||
        !(d->y_min < d->y_max && d->z_min < d->z_max) ||
        !(d->aperture >= 0 && d->aperture <= 1)) return false;
    for (size_t i = 0; i < ZACO_BANDS; ++i) {
        double g = d->wall_gain.band[i];
        if (!(g >= 0 && g <= 1)) return false;
    }
    return true;
}

/* Unfold the two perpendicular distances about the edge line. */
static double along(double a, double b, double da, double db, double lo, double hi)
{
    double p = a + (b - a) * (da / (da + db));
    return fmin(hi, fmax(lo, p));
}

static void consider(zaco_path *best, zaco_point a, zaco_point b, zaco_point p)
{
    double length = zaco_distance(a, p) + zaco_distance(p, b);
    if (length < best->distance_m) {
        best->distance_m = length;
        best->crossing = p;
    }
}

static zaco_path shortest(const zaco_portal *d, zaco_point a, zaco_point b)
{
    zaco_path path = {.distance_m = INFINITY};
    for (unsigned i = 0; i < 2; ++i) {
        double y = i ? d->y_max : d->y_min, z = i ? d->z_max : d->z_min;
        double h = along(a.z, b.z, hypot(a.x, a.y - y), hypot(b.x, b.y - y),
                         d->z_min, d->z_max);
        double w = along(a.y, b.y, hypot(a.x, a.z - z), hypot(b.x, b.z - z),
                         d->y_min, d->y_max);
        consider(&path, a, b, (zaco_point){0, y, h});
        consider(&path, a, b, (zaco_point){0, w, z});
    }
    return path;
}

static double bend(zaco_point a, zaco_point b, zaco_point p)
{
    zaco_point u = {-a.x, p.y - a.y, p.z - a.z};
    zaco_point v = {b.x, b.y - p.y, b.z - p.z};
    double dot = u.x * v.x + u.y * v.y + u.z * v.z;
    double cross = hypot(hypot(u.y * v.z - u.z * v.y, u.z * v.x - u.x * v.z),
                         u.x * v.y - u.y * v.x);
    return atan2(cross, dot);
}

static double knife_gain(double excess, double frequency)
{
    /* Single knife edge, P.526 approximation normalized at grazing incidence. */
    double v = 2 * sqrt(excess * frequency / ZACO_SPEED);
    return exp(asinh(-.1) - asinh(v - .1));
}

bool zaco_propagate(const zaco_portal *d, zaco_point a, zaco_point b, zaco_path *out)
{
    if (!zaco_disjoint(d, sizeof *d, out, sizeof *out) || !valid_door(d) ||
        !zaco_valid_point(a) || !zaco_valid_point(b) ||
        fabs(a.x) < 1e-9 || fabs(b.x) < 1e-9 || (a.x > 0) == (b.x > 0)) return false;
    double t = a.x / (a.x - b.x);
    double y = a.y + t * (b.y - a.y), z = a.z + t * (b.z - a.z);
    double direct = zaco_distance(a, b);
    zaco_path path = {.crossing = {0, y, z}, .distance_m = direct};
    double excess = 0;
    if (y < d->y_min || y > d->y_max || z < d->z_min || z > d->z_max) {
        path = shortest(d, a, b);
        path.bend_rad = bend(a, b, path.crossing);
        /* Rationalized path difference avoids cancellation at grazing angles. */
        double s = sin(.5 * path.bend_rad);
        excess = 4 * zaco_distance(a, path.crossing) * zaco_distance(b, path.crossing)
                 * s * s / (path.distance_m + direct);
    }
    static const double hz[] = {125, 500, 2000, 8000};
    double u = d->aperture;
    double mix = u * u * (3 - 2 * u);
    for (size_t i = 0; i < ZACO_BANDS; ++i) {
        double open = excess > 0 ? knife_gain(excess, hz[i]) : 1;
        path.gain.band[i] = (1 - mix) * d->wall_gain.band[i] + mix * open;
    }
    *out = path;
    return true;
}
