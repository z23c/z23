// SPDX-License-Identifier: Apache-2.0
#include "zshw_internal.h"

bool zshw_inside(const zshw_grid *g, double x, double z)
{
    return x >= 0 && z >= 0 && x <= g->nx * g->dx && z <= g->nz * g->dx;
}

static bool impulse(zshw_grid *g, double x, double z, double radius,
                    double du, double dv, bool apply)
{
    for (size_t i = 0; i < g->nx * g->nz; ++i) {
        double rx = (i % g->nx + 0.5) * g->dx - x;
        double rz = (i / g->nx + 0.5) * g->dx - z;
        double w = fmax(0, 1 - hypot(rx, rz) / radius);
        zshw_cell q = g->cells[i];
        q.hu += q.h * (w * du);
        q.hv += q.h * (w * dv);
        if (!zshw_valid_cell(q))
            return false;
        if (apply)
            g->cells[i] = q;
    }
    return true;
}

bool zshw_wake(zshw_grid *g, double x, double z, double radius, double du, double dv)
{
    double dt;
    return zshw_limit(g, &dt) && zshw_inside(g, x, z) && radius > 0 &&
           isfinite(radius) && isfinite(du) && isfinite(dv) &&
           impulse(g, x, z, radius, du, dv, false) &&
           impulse(g, x, z, radius, du, dv, true);
}

typedef struct { size_t a, b; double t; } span;

static span bracket(double coordinate, double dx, size_t n)
{
    double p = coordinate / dx - 0.5;
    if (p <= 0)
        return (span){0};
    if (p >= n - 1)
        return (span){n - 1, n - 1, 0};
    size_t a = (size_t)p;
    return (span){a, a + 1, p - a};
}

static double blend(double a, double b, double t)
{
    return a + t * (b - a);
}

static double bilinear(const double q[4], double s, double t)
{
    return blend(blend(q[0], q[1], s), blend(q[2], q[3], s), t);
}

bool zshw_interpolate(const zshw_grid *g, double x, double z, zshw_surface *out,
                      double *bed)
{
    if (!zshw_inside(g, x, z))
        return false;
    span a = bracket(x, g->dx, g->nx), b = bracket(z, g->dx, g->nz);
    double h[4], u[4], v[4], bottom[4];
    for (unsigned k = 0; k < 4; ++k) {
        size_t i = (k & 1 ? a.b : a.a) + (k & 2 ? b.b : b.a) * g->nx;
        zshw_cell q = g->cells[i];
        bottom[k] = g->bed[i];
        h[k] = q.h + bottom[k];
        u[k] = q.h ? q.hu / q.h : 0;
        v[k] = q.h ? q.hv / q.h : 0;
    }
    double sx = blend(h[1] - h[0], h[3] - h[2], b.t) / g->dx;
    double sz = blend(h[2] - h[0], h[3] - h[1], a.t) / g->dx;
    double len = hypot(1, hypot(sx, sz));
    zshw_surface s = {bilinear(h, a.t, b.t), bilinear(u, a.t, b.t),
                      bilinear(v, a.t, b.t), {-sx / len, 1 / len, -sz / len}};
    *bed = bilinear(bottom, a.t, b.t);
    if (!isfinite(s.eta) || !isfinite(s.u) || !isfinite(s.v) ||
        !isfinite(*bed) || !isfinite(len))
        return false;
    *out = s;
    return true;
}

bool zshw_sample(const zshw_grid *g, double x, double z, zshw_surface *out)
{
    double dt, bed;
    return out && zshw_limit(g, &dt) && zshw_interpolate(g, x, z, out, &bed);
}
