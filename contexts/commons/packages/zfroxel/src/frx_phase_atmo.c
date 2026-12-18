// SPDX-License-Identifier: Apache-2.0
#include "zfrx_internal.h"

static const double pi = 3.14159265358979323846;

double zfrx_rayleigh(double mu)
{
    return fabs(mu) <= 1 ? 3 * (1 + mu*mu) / (16*pi) : NAN;
}

double zfrx_hg(double g, double mu)
{
    if (!(fabs(g) < 1 && fabs(mu) <= 1)) return NAN;
    // Keep the peak denominator positive even one ulp from either pole.
    double a = fabs(g), d = 1-a;
    double q = d*d + 2*a*(1 - (g < 0 ? -mu : mu));
    return d*(1+a) / (4*pi*q*sqrt(q));
}

double zfrx_mie(double forward_g, double backward_g, double weight, double mu)
{
    if (!unit(weight)) return NAN;
    return weight*zfrx_hg(forward_g, mu) + (1-weight)*zfrx_hg(backward_g, mu);
}

double zfrx_beer(double extinction, double distance)
{
    if (!positive_or_zero(extinction) || !positive_or_zero(distance)) return NAN;
    return exp(-extinction*distance);
}

bool zfrx_atmosphere(double altitude, zfrx_air *out)
{
    if (!out || !positive_or_zero(altitude)) return false;
    zfrx_vec r = scale((zfrx_vec){5.8e-6, 13.5e-6, 33.1e-6}, exp(-altitude/8000));
    double m = 21e-6 * exp(-altitude/1200);
    *out = (zfrx_air){r, add(r, scale((zfrx_vec){1,1,1}, m/0.9)), m};
    return true;
}
