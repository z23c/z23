// SPDX-License-Identifier: Apache-2.0
#include "zpfx_internal.h"

static const double pi = 3.14159265358979323846;

static bool valid(const zpfx_view *v, size_t x, size_t y, double *out)
{
    if (!v || !out || !v->depth || !v->normal || x >= v->width || y >= v->height)
        return false;
    if (v->width > PTRDIFF_MAX / sizeof(*v->normal) / v->height)
        return false;
    return v->pitch > 0 && isfinite(v->pitch) && v->directions > 0 &&
           v->directions <= 4096 && v->steps > 0 && v->steps <= 65536;
}

static bool disjoint(const zpfx_view *v, double *out)
{
    size_t n = v->width * v->height;
    size_t d = n * sizeof(*v->depth), m = n * sizeof(*v->normal);
    return !zpfx_overlap(v->depth, d, v->normal, m) &&
           !zpfx_overlap(out, sizeof(*out), v, sizeof(*v)) &&
           !zpfx_overlap(out, sizeof(*out), v->depth, d) &&
           !zpfx_overlap(out, sizeof(*out), v->normal, m);
}

/* Polar angle from the view axis. A depth discontinuity toward the eye
 * shortens the visible arc. Missing samples leave the horizon open. */
static double horizon(const zpfx_view *v, size_t x, size_t y, double u, double w)
{
    double center = v->depth[y * v->width + x];
    double angle = pi;
    bool sampled = false;
    for (unsigned i = 1; i <= v->steps; ++i) {
        ptrdiff_t dx = lround(u * i), dy = lround(w * i);
        size_t sx = x + (size_t)dx, sy = y + (size_t)dy;
        if (sx >= v->width || sy >= v->height)
            break;
        double z = v->depth[sy * v->width + sx];
        if (!isfinite(z) || z <= 0)
            return NAN;
        sampled = true;
        if (z <= center || angle > pi / 2)
            angle = fmin(angle, atan2(v->pitch * hypot(dx, dy), center - z));
    }
    return sampled ? angle : pi / 2;
}

/* Integrate (nz cos t + tangent sin t) sin t analytically, terminating
 * at the projected normal's hemisphere boundary or the sampled horizon. */
static double arc(double nz, double tangent, double limit)
{
    double t = fmin(limit, atan2(nz, -tangent));
    double s = sin(t);
    return 0.5 * (nz * s * s + tangent * (t - s * cos(t)));
}

bool zpfx_gtao(const zpfx_view *v, size_t x, size_t y, double *out)
{
    if (!valid(v, x, y, out) || !disjoint(v, out))
        return false;
    size_t k = y * v->width + x;
    const float *n = v->normal[k];
    if (!isfinite(n[0]) || !isfinite(n[1]) || !isfinite(n[2]) || n[2] <= 0 ||
        !isfinite(v->depth[k]) || v->depth[k] <= 0)
        return false;

    double visible = 0, open = 0;
    for (unsigned i = 0; i < 2 * v->directions; ++i) {
        double phi = (i + 0.5) * pi / v->directions;
        double u = cos(phi), w = sin(phi);
        double h = horizon(v, x, y, u, w);
        if (!isfinite(h))
            return false;
        double tangent = n[0] * u + n[1] * w;
        visible += arc(n[2], tangent, h);
        open += arc(n[2], tangent, pi);
    }
    *out = fmin(1, fmax(0, visible / open));
    return true;
}

bool zpfx_multibounce(double a, double albedo, double *out)
{
    if (!out || !zpfx_unit(a) || !zpfx_unit(albedo))
        return false;
    *out = a == 0 ? 0 : a / ((1 - albedo) + a * albedo);
    return true;
}
