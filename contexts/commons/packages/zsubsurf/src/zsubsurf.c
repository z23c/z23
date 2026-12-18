/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsubsurf/zsubsurf.h"
#include <float.h>
#include <math.h>

static const double pi = 3.14159265358979323846;
const zs_rgb zs_dermis_mm = {{2.33, 0.46, 0.27}};
const zs_rgb zs_epidermis_mm = {{0.25, 0.12, 0.08}};

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static bool scale_ok(double d)
{
    return d >= DBL_MIN && isfinite(d);
}

static double rise(double x)
{
    return -0.25 * expm1(-x) - 0.75 * expm1(-x / 3);
}

static double density(double x)
{
    return 0.25 * (exp(-x) + exp(-x / 3));
}

static bool radial(double r, double d, double *out)
{
    return out && r >= 0 && isfinite(r) && scale_ok(d);
}

bool zs_cdf(double radius, double d, double *cdf)
{
    if (!radial(radius, d, cdf)) return false;
    *cdf = rise(radius / d);
    return true;
}

bool zs_pdf(double radius, double d, double *pdf)
{
    if (!radial(radius, d, pdf)) return false;
    *pdf = density(radius / d) / d;
    return true;
}

bool zs_diffusion(double radius, const zs_rgb *albedo, const zs_rgb *d, zs_rgb *rd)
{
    if (!albedo || !d || !rd || !(radius > 0)) return false;
    zs_rgb result;
    for (int k = 0; k < 3; ++k) {
        double p;
        if (!unit(albedo->c[k]) || !zs_pdf(radius, d->c[k], &p)) return false;
        result.c[k] = (p * albedo->c[k] / (2 * pi)) / radius;
        if (!isfinite(result.c[k])) return false;
    }
    *rd = result;
    return true;
}

static double quantile(double u)
{
    double lo = 0, hi = -3 * log1p(-u);
    double x = 2 * u;
    for (int i = 0; i < 64; ++i) {
        double err = u < 0.5 ? rise(x) - u :
            (1 - u) - (0.25 * exp(-x) + 0.75 * exp(-x / 3));
        if (err == 0) break;
        if (err > 0) hi = x;
        else lo = x;
        double next = x - err / density(x);
        if (next == x) break;
        x = next > lo && next < hi ? next : (lo + hi) / 2;
    }
    return x;
}

bool zs_sample_radius(double u, double d, zs_sample *sample)
{
    if (!sample || !unit(u) || u == 1 || !scale_ok(d)) return false;
    zs_sample s = {.radius = d * quantile(u)};
    if (!zs_pdf(s.radius, d, &s.pdf)) return false;
    *sample = s;
    return true;
}

// exp(-x) I0(x) via the power series and its large argument expansion.
static double scaled_i0(double x)
{
    if (x > 32) {
        double t = 1 / (8 * x);
        double p = 1 + t * (1 + t * (4.5 + t * (37.5 + t * 459.375)));
        return p / sqrt(2 * pi * x);
    }
    double term = 1, sum = 1;
    for (int k = 1; k <= 80; ++k) {
        term *= x * x / (4 * k * k);
        sum += term;
        if (term <= DBL_EPSILON * sum) break;
    }
    return exp(-x) * sum;
}

static double longitudinal(double ti, double to, double v)
{
    double a = fabs(cos(ti) * cos(to)) / v;
    double delta = sin(ti) + sin(to);
    double dc = fabs(cos(ti)) - cos(to);
    double exponent = -0.5 * (delta * delta + dc * dc) / v;
    return exp(exponent) * scaled_i0(a) / (-v * expm1(-2 / v));
}

static double azimuth(double angle, double s)
{
    double t = exp(-fabs(remainder(angle, 2 * pi)) / s);
    return t / (s * (1 + t) * (1 + t) * tanh(pi / (2 * s)));
}

static bool fiber_ok(const zs_fiber *f)
{
    return f && fabs(f->tilt) <= pi / 8 && fabs(f->offset) <= 1 &&
           unit(f->beta_m) && f->beta_m >= 0.01 &&
           unit(f->beta_n) && f->beta_n >= 0.01 &&
           unit(f->eumelanin) && unit(f->pheomelanin);
}

static double surface_fresnel(double ci)
{
    double eta = 1.55;
    double ct = sqrt(1 - (1 - ci * ci) / (eta * eta));
    double rs = (ci - eta * ct) / (ci + eta * ct);
    double rp = (eta * ci - ct) / (eta * ci + ct);
    return (rs * rs + rp * rp) / 2;
}

static void pigment(const zs_fiber *f, double F, double path, zs_scattering *s)
{
    const zs_rgb eu = {{0.419, 0.697, 1.37}}, ph = {{0.187, 0.4, 1.05}};
    for (int k = 0; k < 3; ++k) {
        double sigma = eu.c[k] * f->eumelanin + ph.c[k] * f->pheomelanin;
        double t = exp(-sigma * path);
        double tt = (1 - F) * (1 - F) * t;
        s->attenuation[0].c[k] = F;
        s->attenuation[1].c[k] = tt;
        s->attenuation[2].c[k] = tt * F * t;
        for (int p = 0; p < 3; ++p) {
            double weight = s->longitudinal[p] * s->azimuthal[p];
            s->lobe[p].c[k] = weight * s->attenuation[p].c[k];
            s->total.c[k] += s->lobe[p].c[k];
        }
    }
}

bool zs_hair(const zs_fiber *f, double ti, double to, double phi, zs_scattering *out)
{
    if (!out || !fiber_ok(f) || fabs(ti) > pi / 2 || fabs(to) > pi / 2 ||
        !isfinite(ti) || !isfinite(to) || !isfinite(phi)) return false;
    double b = f->beta_m, n = f->beta_n;
    double width = 0.726 * b + 0.812 * b * b + 3.7 * pow(b, 20);
    double v = width * width;
    double scale = sqrt(pi / 8) * (0.265 * n + 1.194 * n * n + 5.372 * pow(n, 22));
    double ct = sqrt(1 - pow(sin(ti) / 1.55, 2));
    double gt = asin(f->offset * cos(ti) / (1.55 * ct));
    double go = asin(f->offset);
    double shifts[] = {-2, 1, 4}, variances[] = {v, 0.25 * v, 4 * v};
    zs_scattering s = {0};
    for (int p = 0; p < 3; ++p) {
        double center = 2 * p * gt - 2 * go + p * pi;
        s.longitudinal[p] = longitudinal(ti + shifts[p] * f->tilt, to, variances[p]);
        s.azimuthal[p] = azimuth(remainder(phi, 2 * pi) - center, scale);
    }
    pigment(f, surface_fresnel(cos(ti) * cos(go)), 2 * cos(gt) / ct, &s);
    *out = s;
    return true;
}

static double ggx(double c, double width)
{
    double a2 = width * width;
    double d = (1 - c * c) + c * c * a2;
    return a2 / (pi * d * d);
}

bool zs_skin(double ci, double ch, double f0, double mix,
             double narrow, double broad, zs_skin_response *out)
{
    if (!out || !unit(ci) || !unit(ch) || !unit(f0) || !unit(mix) ||
        !(narrow >= 0.001 && narrow <= broad && broad <= 1)) return false;
    double F = f0 + (1 - f0) * pow(1 - ci, 5);
    *out = (zs_skin_response){
        F * mix * ggx(ch, narrow),
        F * (1 - mix) * ggx(ch, broad),
        1 - F
    };
    return true;
}

// Smith G1 divided by twice the projected cosine, including the grazing limit.
static double visibility(double c, double width)
{
    return 1 / (c + sqrt(c * c + width * width * (1 - c * c)));
}

bool zs_skin_brdf(double ci, double co, double ch, double f0, double mix,
                  double narrow, double broad, zs_skin_response *out)
{
    zs_skin_response s;
    if (!out || !unit(co) || !unit(ci) ||
        !zs_skin(fmax(ci, co), ch, f0, mix, narrow, broad, &s)) return false;
    s.narrow *= visibility(ci, narrow) * visibility(co, narrow);
    s.broad *= visibility(ci, broad) * visibility(co, broad);
    s.transmission = (1 - f0) * (1 - pow(1 - ci, 5));
    *out = s;
    return true;
}
