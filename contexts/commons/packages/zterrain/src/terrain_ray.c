// SPDX-License-Identifier: Apache-2.0
#include <zterrain/zterrain.h>
#include <float.h>
#include <math.h>

static size_t index_at(double x, size_t n) { return (size_t)fmax(0, fmin(x, n - 2)); }

bool ztr_height(ztr_grid g, double x, double z, double *height)
{
    if (!height || !ztr_valid(g))
        return false;
    double end = (g.n - 1) * g.cell;
    if (!(x >= 0 && z >= 0 && x <= end && z <= end))
        return false;
    size_t i = index_at(x / g.cell, g.n), j = index_at(z / g.cell, g.n);
    double u = x / g.cell - i, v = z / g.cell - j;
    const double *p = g.height + j * g.n + i;
    double h = (1 - v) * ((1 - u) * p[0] + u * p[1]) + v * ((1 - u) * p[g.n] + u * p[g.n + 1]);
    if (!isfinite(h))
        return false;
    *height = h;
    return true;
}

static ztr_biome classify(double h, double slope)
{
    if (slope > 0.85)
        return ZTR_CLIFF;
    if (h < 2)
        return ZTR_SAND;
    return h >= 80 ? ZTR_SNOW : ZTR_GRASS;
}

bool ztr_sample(ztr_grid g, double x, double z, ztr_surface *surface)
{
    double h, l, r, b, f;
    if (!surface || !ztr_height(g, x, z, &h))
        return false;
    double end = (g.n - 1) * g.cell;
    double x0 = fmax(0, x - g.cell), x1 = fmin(end, x + g.cell);
    double z0 = fmax(0, z - g.cell), z1 = fmin(end, z + g.cell);
    if (!ztr_height(g, x0, z, &l) || !ztr_height(g, x1, z, &r) || !ztr_height(g, x, z0, &b) ||
        !ztr_height(g, x, z1, &f))
        return false;
    double dx = (r - l) / (x1 - x0), dz = (f - b) / (z1 - z0);
    double length = hypot(1, hypot(dx, dz));
    if (!isfinite(length))
        return false;
    double slope = acos(1 / length);
    *surface =
        (ztr_surface){h, slope, {-dx / length, 1 / length, -dz / length}, classify(h, slope)};
    return true;
}

typedef struct {
    const ztr_tree *tree;
    ztr_vec o, d;
    ztr_hit *hit;
} ray;

static bool clip(double o, double d, double max, double *a, double *b)
{
    if (!d)
        return o >= 0 && o <= max;
    double t0 = -o / d, t1 = (max - o) / d;
    *a = fmax(*a, fmin(t0, t1));
    *b = fmin(*b, fmax(t0, t1));
    return *a <= *b;
}

// Parameterize each traversed segment on [0,1] to keep coefficients local.
static double first_root(double a, double b, double c, double *second)
{
    *second = INFINITY;
    if (c == 0)
        return 0;
    if (a == 0)
        return b == 0 ? INFINITY : -c / b;
    double disc = fma(-4 * a, c, b * b);
    if (disc < -8 * DBL_EPSILON * (b * b + fabs(4 * a * c)))
        return INFINITY;
    double q = -0.5 * (b + copysign(sqrt(fmax(0, disc)), b));
    if (q == 0)
        return -b / (2 * a);
    double s = q / a, t = c / q;
    *second = fmax(s, t);
    return fmin(s, t);
}

static bool contact(ray r, double start, double dt, double s)
{
    ztr_grid g = r.tree->grid;
    if (!(s >= -1e-13 && s <= 1 + 1e-13))
        return false;
    double t = fma(dt, fmin(1, fmax(0, s)), start);
    double end = (g.n - 1) * g.cell;
    ztr_vec point = {fmin(end, fmax(0, fma(t, r.d.x, r.o.x))), fma(t, r.d.y, r.o.y),
                     fmin(end, fmax(0, fma(t, r.d.z, r.o.z)))};
    double h;
    if (!ztr_height(g, point.x, point.z, &h) ||
        !(fabs(h - point.y) <= 1e-4 + 16.0 * DBL_EPSILON * fmax(fabs(h), fabs(point.y))))
        return false;
    *r.hit = (ztr_hit){t, point};
    return true;
}

static bool cell_hit(ray r, size_t x, size_t z, double start, double stop)
{
    ztr_grid g = r.tree->grid;
    const double *p = g.height + z * g.n + x;
    double u = fma(start, r.d.x, r.o.x) / g.cell - x;
    double v = fma(start, r.d.z, r.o.z) / g.cell - z;
    double dt = stop - start, du = dt * r.d.x / g.cell, dv = dt * r.d.z / g.cell;
    double hx = p[1] - p[0], hz = p[g.n] - p[0], cross = p[g.n + 1] - p[g.n] - hx;
    double a = cross * du * dv;
    double b = (hx + cross * v) * du + (hz + cross * u) * dv - dt * r.d.y;
    double c = p[0] + hx * u + hz * v + cross * u * v - fma(start, r.d.y, r.o.y);
    double second;
    double first = first_root(a, b, c, &second);
    return contact(r, start, dt, first) || contact(r, start, dt, second);
}

// A 2x2 DDA at each level. Midplane crossings partition the interval in ray order.
static bool walk(ray r, size_t id, size_t x, size_t z, size_t span, double a, double b)
{
    if (span == 1)
        return cell_hit(r, x, z, a, b);
    ztr_bounds bounds = r.tree->nodes[id];
    double y0 = fma(a, r.d.y, r.o.y), y1 = fma(b, r.d.y, r.o.y);
    if (fmax(y0, y1) < bounds.low || fmin(y0, y1) > bounds.high)
        return false;
    size_t h = span / 2;
    double mx = (x + h) * r.tree->grid.cell, mz = (z + h) * r.tree->grid.cell;
    double tx = r.d.x ? (mx - r.o.x) / r.d.x : b;
    double tz = r.d.z ? (mz - r.o.z) / r.d.z : b;
    double stops[] = {fmin(tx, tz), fmax(tx, tz), b};
    for (size_t i = 0; i < 3; ++i) {
        double end = stops[i];
        if (i < 2 && (end <= a || end >= b))
            continue;
        double mid = a + (end - a) * 0.5;
        size_t ix = fma(mid, r.d.x, r.o.x) >= mx, iz = fma(mid, r.d.z, r.o.z) >= mz;
        if (walk(r, 4 * id + 1 + ix + 2 * iz, x + ix * h, z + iz * h, h, a, end))
            return true;
        a = end;
    }
    return false;
}

static bool finite_vec(ztr_vec v) { return isfinite(v.x) && isfinite(v.y) && isfinite(v.z); }

bool ztr_raycast(const ztr_tree *t, ztr_vec o, ztr_vec d, double limit, ztr_hit *hit)
{
    if (!t || !hit || !t->nodes || !ztr_valid(t->grid) || t->count < ztr_node_count(t->grid.n))
        return false;
    if (!finite_vec(o) || !finite_vec(d) || !isfinite(limit) || limit < 0 || !(d.x || d.y || d.z))
        return false;
    double end = (t->grid.n - 1) * t->grid.cell, start = 0;
    if (!clip(o.x, d.x, end, &start, &limit) || !clip(o.z, d.z, end, &start, &limit))
        return false;
    return walk((ray){t, o, d, hit}, 0, 0, 0, t->grid.n - 1, start, limit);
}
