/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrayshadow/zrayshadow.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef struct {
    double l10, l11, l20, l21, l22;
} factor;

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

/* H[i,j] = E[z^(i+j)]. Mixing with uniform depth adds a positive
   integral of every nonzero squared quadratic to its quadratic form. */
static bool cholesky(zrayshadow_moments m, double alpha, factor *l)
{
    if (!unit(m.m1) || !unit(m.m2) || !unit(m.m3) || !unit(m.m4))
        return false;
    double keep = 1 - alpha;
    l->l10 = keep * m.m1 + alpha / 2;
    l->l20 = keep * m.m2 + alpha / 3;
    double m3 = keep * m.m3 + alpha / 4;
    double m4 = keep * m.m4 + alpha / 5;
    double pivot = l->l20 - l->l10 * l->l10;
    if (pivot <= 0)
        return false;
    l->l11 = sqrt(pivot);
    l->l21 = (m3 - l->l10 * l->l20) / l->l11;
    pivot = m4 - l->l20 * l->l20 - l->l21 * l->l21;
    if (pivot <= 0)
        return false;
    l->l22 = sqrt(pivot);
    return true;
}

/* At each quadrature node the mass is 1 / ||L^-1 (1,z,z²)||². */
static double occlusion(factor l, double z, double receiver)
{
    if (z >= receiver)
        return 0;
    double y = (z - l.l10) / l.l11;
    double t = (z * z - l.l20 - l.l21 * y) / l.l22;
    return 1 / (1 + y * y + t * t);
}

bool zrayshadow_msm4(const zrayshadow_moments *moments, double receiver,
                     double alpha, double *visibility)
{
    factor l;
    if (!moments || !visibility || !unit(receiver) || !unit(alpha) ||
        alpha < 1e-8 || !cholesky(*moments, alpha, &l))
        return false;

    /* Solve L L^T c = (1,r,r²). The two other support points are
       the roots of c0 + c1 z + c2 z², one at infinity in the linear case. */
    double y = (receiver - l.l10) / l.l11;
    double a = (receiver * receiver - l.l20 - l.l21 * y) / (l.l22 * l.l22);
    double b = (y - l.l21 * a) / l.l11;
    double c = 1 - l.l10 * b - l.l20 * a;
    double disc = b * b - 4 * a * c;
    if (!(disc > 0))
        return false;
    double q = -0.5 * (b + copysign(sqrt(disc), b));
    double shadow = occlusion(l, c / q, receiver);
    if (a != 0)
        shadow += occlusion(l, q / a, receiver);
    *visibility = fmax(0, 1 - shadow);
    return true;
}

/* Fixed Poisson disk in texel units before radius scaling. */
static const zrayshadow_point disk[] = {
    {0,0}, {-.79,-.48}, {.83,-.28}, {-.16,-.91}, {.36,.31},
    {-.91,.26}, {-.37,.83}, {.61,.71}, {.12,-.52}, {.52,-.72},
    {-.48,-.21}, {.08,.87}, {-.39,.32}, {.89,.15}, {-.12,.55},
    {.43,-.12}, {-.45,-.62}, {-.67,.59}, {-.13,-.30}, {-.82,-.09}
};
enum { taps = sizeof disk / sizeof disk[0] };

static double clamp_axis(double x, size_t n)
{
    return fmin(fmax(0, x), (double)(n - 1));
}

static double depth_at(zrayshadow_map map, size_t x, size_t y)
{
    double z = map.depth[y * map.width + x];
    return isfinite(z) && z > 0 ? z : NAN;
}

static bool blockers(zrayshadow_map map, zrayshadow_point p, double radius,
                     double receiver, double *mean)
{
    unsigned count = 0;
    for (unsigned i = 0; i < taps; ++i) {
        double x = clamp_axis(p.x + radius * disk[i].x, map.width);
        double y = clamp_axis(p.y + radius * disk[i].y, map.height);
        double z = depth_at(map, (size_t)(x + .5), (size_t)(y + .5));
        if (!isfinite(z))
            return false;
        if (z < receiver)
            *mean += (z - *mean) / ++count;
    }
    return true;
}

static double compare(zrayshadow_map map, size_t x, size_t y, double receiver)
{
    double z = depth_at(map, x, y);
    return isfinite(z) ? (double)(z >= receiver) : NAN;
}

/* Interpolate comparisons, so a depth discontinuity stays sharp at each tap. */
static double pcf(zrayshadow_map map, double x, double y, double r)
{
    x = clamp_axis(x, map.width);
    y = clamp_axis(y, map.height);
    size_t i = (size_t)x, j = (size_t)y;
    size_t u = i + (i + 1 < map.width);
    size_t v = j + (j + 1 < map.height);
    double dx = x - (double)i, dy = y - (double)j;
    double top = (1 - dx) * compare(map, i, j, r) + dx * compare(map, u, j, r);
    double bottom = (1 - dx) * compare(map, i, v, r) + dx * compare(map, u, v, r);
    return (1 - dy) * top + dy * bottom;
}

static bool valid_map(const zrayshadow_map *map, zrayshadow_point p)
{
    if (!map || !map->depth || !map->width || !map->height)
        return false;
    return map->width <= PTRDIFF_MAX / sizeof(double) / map->height &&
           map->width <= UINT32_MAX && map->height <= UINT32_MAX &&
           p.x >= 0 && p.x <= map->width - 1 &&
           p.y >= 0 && p.y <= map->height - 1;
}

/* Scale the factors separately so a large ratio can pair with a tiny light. */
static double penumbra(double gap, double blocker, double light)
{
    int eg, eb, el;
    double g = frexp(gap, &eg);
    double b = frexp(blocker, &eb);
    double w = frexp(light, &el);
    return scalbn(g * w / b, eg + el - eb);
}

bool zrayshadow_pcss(const zrayshadow_map *map, zrayshadow_point center,
                     double receiver, double light_width, double search_radius,
                     zrayshadow_result *result)
{
    if (!result || !valid_map(map, center) || !(receiver > 0) ||
        !isfinite(receiver) || !(light_width >= 0) || !isfinite(light_width) ||
        !(search_radius >= 0) || !isfinite(search_radius))
        return false;
    zrayshadow_result out = {0, 0, 1};
    if (!blockers(*map, center, search_radius, receiver, &out.blocker))
        return false;
    if (out.blocker > 0) {
        out.penumbra = penumbra(receiver - out.blocker, out.blocker, light_width);
        if (!isfinite(out.penumbra))
            return false;
        double radius = out.penumbra / 2;
        double sum = 0;
        for (unsigned i = 0; i < taps; ++i)
            sum += pcf(*map, center.x + radius * disk[i].x,
                       center.y + radius * disk[i].y, receiver);
        out.visibility = sum / taps;
        if (!unit(out.visibility))
            return false;
    }
    *result = out;
    return true;
}

bool zrayshadow_split(double near_plane, double far_plane, unsigned index,
                      unsigned count, double lambda, double *distance)
{
    if (!distance || !count || index > count || !unit(lambda) ||
        !(near_plane > 0 && far_plane > near_plane && isfinite(far_plane)))
        return false;
    if (index == 0 || index == count) {
        *distance = index == 0 ? near_plane : far_plane;
        return true;
    }
    double t = (double)index / count;
    double linear = near_plane + t * (far_plane - near_plane);
    double logarithmic = exp(log(near_plane) + t * (log(far_plane) - log(near_plane)));
    double split = (1 - lambda) * linear + lambda * logarithmic;
    if (!(split >= near_plane && split <= far_plane))
        return false;
    *distance = split;
    return true;
}

bool zrayshadow_snap(const zrayshadow_point *center, double extent,
                     unsigned resolution, zrayshadow_point *snapped)
{
    if (!center || !snapped || !resolution || !isfinite(extent))
        return false;
    double step = extent / resolution;
    if (step < DBL_MIN)
        return false;
    if (step < 1 && (fabs(center->x) >= 0x1p52 * step ||
                     fabs(center->y) >= 0x1p52 * step))
        return false;
    double x = center->x / step, y = center->y / step;
    if (!(fabs(x) < 0x1p52 && fabs(y) < 0x1p52))
        return false;
    zrayshadow_point out = {round(x) * step, round(y) * step};
    if (!isfinite(out.x) || !isfinite(out.y))
        return false;
    *snapped = out;
    return true;
}
