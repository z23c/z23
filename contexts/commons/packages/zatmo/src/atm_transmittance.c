// SPDX-License-Identifier: Apache-2.0
#include "zatm_internal.h"

double zatm_clamp(double x, double low, double high)
{
    return fmin(high, fmax(low, x));
}

static double tangent(double r, double base)
{
    return sqrt(fmax(0, (r - base) * (r + base)));
}

double zatm_horizon(double r, double ground)
{
    return -tangent(r, ground) / r;
}

double zatm_exit(zatm_profile p, double r, double mu)
{
    double b = r * mu;
    if (mu < zatm_horizon(r, p.ground)) {
        double c = (r - p.ground) * (r + p.ground);
        return c / (-b + sqrt(fmax(0, b * b - c)));
    }
    double c = (p.top - r) * (p.top + r);
    double root = sqrt(fmax(0, b * b + c));
    return b > 0 ? c / (root + b) : root - b;
}

zatm_medium zatm_density(zatm_profile p, double h)
{
    double r = exp(-h / 8), m = exp(-h / 1.2);
    double o = fmax(0, 1 - fabs(h - 25) / 15);
    zatm_medium v;
    for (int i = 0; i < 3; ++i) {
        v.r.c[i] = p.rayleigh.c[i] * r;
        v.m.c[i] = p.mie.c[i] * m;
        v.extinction.c[i] = v.r.c[i] + v.m.c[i] + p.absorption.c[i] * m + p.ozone.c[i] * o;
    }
    return v;
}

zatm_rgb zatm_bilerp(zatm_grid g, double u, double v)
{
    double x = zatm_clamp(u, 0, 1) * (g.width - 1);
    double y = zatm_clamp(v, 0, 1) * (g.height - 1);
    size_t a = (size_t)x, b = (size_t)y;
    size_t j = b * g.width + a;
    size_t k = j + (a < g.width - 1);
    size_t s = b < g.height - 1 ? g.width : 0;
    zatm_rgb result;
    for (int i = 0; i < 3; ++i) {
        double lo = g.data[j].c[i] * (1 - (x-a)) + g.data[k].c[i] * (x-a);
        double hi = g.data[j+s].c[i] * (1 - (x-a)) + g.data[k+s].c[i] * (x-a);
        result.c[i] = lo * (1 - (y-b)) + hi * (y-b);
    }
    return result;
}

zatm_rgb zatm_solar(zatm_model m, double r, double mu)
{
    zatm_profile p = m.profile;
    if (mu < zatm_horizon(r, p.ground))
        return (zatm_rgb){0};
    double rho = tangent(r, p.ground), h = tangent(p.top, p.ground);
    double near = p.top - r;
    double u = (zatm_exit(p, r, mu) - near) / (rho + h - near);
    return zatm_bilerp(m.transmission, u, rho / h);
}

// Composite Simpson integration over the entire path to space.
static zatm_rgb integrate(zatm_profile p, double r, double mu, double d)
{
    enum { steps = 400 };
    zatm_rgb tau = {0};
    for (int j = 0; j <= steps; ++j) {
        double s = d * j / steps;
        double h = sqrt(r*r + s*(s + 2*r*mu)) - p.ground;
        zatm_medium v = zatm_density(p, fmax(0, h));
        double weight = j == 0 || j == steps ? 1 : 2 + 2 * (j % 2);
        for (int i = 0; i < 3; ++i)
            tau.c[i] += weight * v.extinction.c[i];
    }
    for (int i = 0; i < 3; ++i)
        tau.c[i] = exp(-tau.c[i] * d / (3 * steps));
    return tau;
}

void zatm_fill_transmission(zatm_model m)
{
    zatm_grid t = m.transmission;
    zatm_profile p = m.profile;
    double h = tangent(p.top, p.ground);
    for (size_t y = 0; y < t.height; ++y) {
        double rho = h * y / (t.height - 1);
        double r = fmin(p.top, hypot(rho, p.ground));
        for (size_t x = 0; x < t.width; ++x) {
            double u = (double)x / (t.width - 1);
            double d = (1-u) * (p.top-r) + u * (rho+h);
            double mu = d == 0 ? 1 : ((p.top-r)*(p.top+r) - d*d) / (2*r*d);
            t.data[y*t.width+x] = integrate(p, r, mu, d);
        }
    }
}
