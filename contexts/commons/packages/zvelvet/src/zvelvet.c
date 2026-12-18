/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvelvet/zvelvet.h"
#include <math.h>

static const double pi = 3.14159265358979323846;

static double square(double x) { return x * x; }
static bool unit(double x) { return x >= 0 && x <= 1; }
static bool width(double x) { return x >= 0.01 && x <= 1; }

double zvelvet_charlie(double s, double r)
{
    if (!unit(s) || !width(r)) return 0;
    return (2 + 1 / r) * pow(s, 1 / r) / (2 * pi);
}

static double fit(double x, double t)
{
    double a = 21.5473 + t * (25.3245 - 21.5473);
    double b = 3.82987 + t * (3.32435 - 3.82987);
    double c = 0.19823 + t * (0.16801 - 0.19823);
    double d = -1.97760 + t * (1.97760 - 1.27393);
    double e = -4.32054 + t * (4.32054 - 4.85967);
    return a / (1 + b * pow(x, c)) + d * x + e;
}

double zvelvet_lambda(double x, double r)
{
    if (!unit(x) || !width(r)) return 0;
    double t = square(1 - r);
    return exp(x < 0.5 ? fit(x, t) : 2 * fit(0.5, t) - fit(1 - x, t));
}

/* With u = 1/s² - 1, the peak integrates to pi * integral exp(-u/r²) du
   under projected solid angle 2*pi*s ds, hence pi*r² before weighting. */
static double velvet(double s2, double r)
{
    double peak = 0;
    if (s2 > 0.001)
        peak = exp((s2 - 1) / (s2 * r * r)) / square(s2);
    return (1 + 4 * peak) / (pi * (1 + 4 * r * r));
}

double zvelvet_ashikhmin(double s, double r)
{
    if (!unit(s) || !width(r)) return 0;
    return velvet(square(s), r);
}

static double tangent(double mu)
{
    return sqrt((1 - mu) * (1 + mu));
}

/* Bound the squared tangent length of the sum over a rectangle of radii.
   The quadratic is convex in each radius, so a corner attains its maximum. */
static double radius2(double a, double b, double c)
{
    return square(a - b) + 2 * a * b * (1 + c);
}

static double cell(double lo, double hi, double u, double v, double c,
                   zvelvet_lobe lobe, double r)
{
    double a = tangent(lo), b = tangent(hi), d = tangent(u), e = tangent(v);
    double t = fmax(fmax(radius2(a, d, c), radius2(a, e, c)),
                    fmax(radius2(b, d, c), radius2(b, e, c)));
    double s2 = t / (t + square(lo + u));
    if (lobe == ZVELVET_CHARLIE)
        return zvelvet_charlie(sqrt(s2), r);
    /* The inverted Gaussian peaks at sin² = 1/(2r²). */
    return velvet(fmin(s2, 0.5 / (r * r)), r) * v / (lo + v - lo * v);
}

static double envelope(double lo, double hi, zvelvet_lobe lobe, double r)
{
    enum { n = 48 };
    double sum = 0;
    for (int j = 0; j < n; ++j) {
        double c = cos(pi * j / n);
        for (int k = 0; k < n; ++k)
            sum += cell(lo, hi, (double)k / n, (k + 1.0) / n, c, lobe, r);
    }
    return sum * (pi / (2 * n * n)) * (1 + 1e-10);
}

static bool valid(zvelvet_lobe lobe, double r)
{
    return (lobe == ZVELVET_CHARLIE || lobe == ZVELVET_ASHIKHMIN) && width(r);
}

bool zvelvet_prepare(zvelvet_layer *layer, zvelvet_lobe lobe, double r)
{
    if (!layer || !valid(lobe, r)) return false;
    layer->lobe = lobe;
    layer->roughness = r;
    const double step = 1.0 / ZVELVET_STEPS;
    for (int i = 0; i <= ZVELVET_STEPS; ++i) {
        double mu = i * step;
        layer->integral[i] = envelope(fmax(0, mu - step), fmin(1, mu + step), lobe, r);
    }
    return true;
}

typedef struct { double lambda, energy, scale; } response;

static response lookup(const zvelvet_layer *layer, double mu)
{
    double p = mu * ZVELVET_STEPS;
    int i = (int)fmin(p, ZVELVET_STEPS - 1);
    double a = layer->integral[i], b = layer->integral[i + 1];
    if (!(a > 0 && a < 100 && b > 0 && b < 100)) return (response){0};
    double bound = a + (p - i) * (b - a);
    double lambda = 0, projected = 1;
    if (layer->lobe == ZVELVET_CHARLIE) {
        /* Continue projected masking through the extreme grazing limit. */
        double x = fmax(mu, 0.01);
        lambda = zvelvet_lambda(x, layer->roughness) * (x / mu);
        /* After outgoing cosine cancellation the denominator is at least
           mu*(1+lambda). Reserve against the smaller of this and one. */
        projected = fmin(1, mu * (1 + lambda));
    }
    double norm = fmax(projected, bound);
    return (response){lambda, bound / norm, projected / norm};
}

double zvelvet_albedo_bound(const zvelvet_layer *layer, double mu)
{
    if (!layer || !valid(layer->lobe, layer->roughness) || !unit(mu)) return 0;
    return lookup(layer, fmax(mu, 1e-12)).energy;
}

static bool direction(zvelvet_vec v)
{
    if (!unit(fabs(v.x)) || !unit(fabs(v.y)) || !unit(v.z) || v.z == 0)
        return false;
    return fabs(square(v.x) + square(v.y) + square(v.z) - 1) < 1e-12;
}

static bool color(zvelvet_vec v)
{
    return unit(v.x) && unit(v.y) && unit(v.z);
}

static bool fabric(const zvelvet_cloth *m)
{
    return m && color(m->diffuse) && color(m->warp) && color(m->weft)
        && color(m->sheen) && width(m->alpha_u) && width(m->alpha_v)
        && unit(m->warp_fraction) && unit(m->yarn_fraction);
}

static double stretch(zvelvet_vec v, double u, double w)
{
    return sqrt(square(u * v.x) + square(w * v.y) + square(v.z));
}

static double yarn(zvelvet_vec i, zvelvet_vec o, zvelvet_vec h, double u, double w)
{
    double q = square(h.x / u) + square(h.y / w) + square(h.z);
    double d = 1 / (pi * u * w * square(q));
    return d / (2 * (i.z * stretch(o, u, w) + o.z * stretch(i, u, w)));
}

static zvelvet_vec combine(zvelvet_vec a, double x, zvelvet_vec b, double y)
{
    return (zvelvet_vec){a.x*x + b.x*y, a.y*x + b.y*y, a.z*x + b.z*y};
}

static zvelvet_vec base(const zvelvet_cloth *m, zvelvet_vec i,
                        zvelvet_vec o, zvelvet_vec h)
{
    double u = m->alpha_u, v = m->alpha_v, w = m->warp_fraction;
    double warp = w * yarn(i, o, h, u, v);
    double weft = (1 - w) * yarn(i, o, h, v, u);
    zvelvet_vec weave = combine(m->warp, warp, m->weft, weft);
    return combine(weave, m->yarn_fraction, m->diffuse, (1 - m->yarn_fraction) / pi);
}

static double sheen(const zvelvet_layer *l, double s2, double x, double y,
                    response a, response b)
{
    double scale = fmin(a.scale, b.scale);
    if (l->lobe == ZVELVET_ASHIKHMIN)
        return scale * velvet(s2, l->roughness) / (4 * (x + y - x * y));
    double d = zvelvet_charlie(sqrt(s2), l->roughness);
    return scale * d / (4 * x * y * (1 + (a.lambda + b.lambda)));
}

bool zvelvet_eval(const zvelvet_layer *l, const zvelvet_cloth *m,
                  const zvelvet_vec *wi, const zvelvet_vec *wo, zvelvet_vec *rgb)
{
    if (!l || !valid(l->lobe, l->roughness) || !fabric(m) || !wi || !wo || !rgb)
        return false;
    zvelvet_vec i = *wi, o = *wo;
    if (!direction(i) || !direction(o)) return false;
    /* Use the same finite grazing limit as the directional budget. */
    i.z = fmax(i.z, 1e-12);
    o.z = fmax(o.z, 1e-12);
    response a = lookup(l, i.z), b = lookup(l, o.z);
    if (!a.scale || !b.scale) return false;
    zvelvet_vec sum = combine(i, 1, o, 1);
    double t = square(sum.x) + square(sum.y);
    double len2 = t + square(sum.z);
    double inv = 1 / sqrt(len2);
    zvelvet_vec h = {sum.x * inv, sum.y * inv, sum.z * inv};
    double f = sheen(l, t / len2, i.z, o.z, a, b);
    zvelvet_vec c = m->sheen;
    double weight = 1 - fmax(c.x, fmax(c.y, c.z)) * fmax(a.energy, b.energy);
    *rgb = combine(base(m, i, o, h), weight, c, f);
    return true;
}
