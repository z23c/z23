/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztonemap/ztonemap.h"
#include <float.h>
#include <math.h>

static double unit(double x)
{
    return fmin(1, fmax(0, x));
}

static ztm_rgb transform(const double m[3][3], ztm_rgb x)
{
    double y[3];
    double peak = fmax(fabs(x.r), fmax(fabs(x.g), fabs(x.b)));
    if (!isfinite(x.r) || !isfinite(x.g) || !isfinite(x.b) || peak > DBL_MAX / 4)
        return (ztm_rgb){0};
    for (int i = 0; i < 3; ++i)
        y[i] = m[i][0]*x.r + m[i][1]*x.g + m[i][2]*x.b;
    return (ztm_rgb){y[0], y[1], y[2]};
}

ztm_rgb ztm_to_rec2020(ztm_rgb x)
{
    static const double m[3][3] = {
        {0.627403895934699, 0.329283038377884, 0.0433130656874172},
        {0.0690972893582321, 0.919540395075459, 0.0113623155663092},
        {0.0163914388751503, 0.0880133078772258, 0.895595253247624}
    };
    return transform(m, x);
}

ztm_rgb ztm_to_srgb(ztm_rgb x)
{
    static const double m[3][3] = {
        {1.660491002108435, -0.58764113878855, -0.072849863319885},
        {-0.124550474521591, 1.13289989712596, -0.008349422604369},
        {-0.018150763354905, -0.100578898008007, 1.118729661362912}
    };
    return transform(m, x);
}

static const double m1 = 2610.0/16384, m2 = 2523.0/32;
static const double c1 = 3424.0/4096, c2 = 2413.0/128, c3 = 2392.0/128;

/* Evaluate the distance from peak directly to retain precision near one. */
double ztm_pq_oetf(double nits)
{
    double p = pow(unit(nits/10000), m1);
    double delta = (1-c1)*(p-1)/(1+c3*p);
    return exp(m2*log1p(delta));
}

double ztm_pq_eotf(double code)
{
    code = unit(code);
    if (code == 0) return 0;
    double d = expm1(log(code)/m2);
    return 10000*pow(unit((1-c1+d)/(c2-c3-c3*d)), 1/m1);
}

static double contrast(double t)
{
    return (((((15.5*t-40.14)*t+31.96)*t-6.868)*t+0.4298)*t+0.1191)*t-0.00232;
}

static double sigmoid(double x, bool smooth)
{
    if (x <= 0) return smooth ? 0 : contrast(0);
    const double span = 4.026069+12.47393;
    double t = (log2(x)+12.47393)/span;
    if (!smooth) return contrast(unit(t));
    /* Power tails match the polynomial value and first derivative. */
    if (t < 0.1)
        return 0.0098301*exp((t-0.1)*0.10772/0.0098301);
    if (t > 0.9)
        return 1-0.0497411*exp((0.9-t)*0.63516/0.0497411);
    return contrast(t);
}

static double film(double x, bool smooth)
{
    if (x <= 1 || (!smooth && x < 8))
        return unit(x*(2.51*x+0.03)/(x*(2.43*x+0.59)+0.14));
    if (!smooth) return 1;
    const double gap = 1-2.54/3.16;
    const double slope = (5.05*3.16-2.54*5.45)/(3.16*3.16);
    return 1-gap*pow(x, -slope/gap);
}

static double scene(double x)
{
    return fmin(DBL_MAX/8, fmax(0, x));
}

static ztm_rgb map(ztm_rgb x, bool agx, bool smooth)
{
    static const double inset[3][3] = {
        {0.842479062253094, 0.0784335999999992, 0.0792237451477643},
        {0.0423282422610123, 0.878468636469772, 0.0791661274605434},
        {0.0423756549057051, 0.0784336, 0.879142973793104}
    };
    static const double outset[3][3] = {
        {1.19687900512017, -0.0980208811401368, -0.0990297440797205},
        {-0.0528968517574562, 1.15190312990417, -0.0989611768448433},
        {-0.0529716355144438, -0.0980434501171241, 1.15107367264116}
    };
    x = (ztm_rgb){scene(x.r), scene(x.g), scene(x.b)};
    double peak = fmax(x.r, fmax(x.g, x.b));
    ztm_rgb y;
    if (agx) {
        ztm_rgb v = transform(inset, x);
        y = transform(outset, (ztm_rgb){sigmoid(v.r, smooth), sigmoid(v.g, smooth),
                                      sigmoid(v.b, smooth)});
    } else {
        y = (ztm_rgb){film(x.r, smooth), film(x.g, smooth), film(x.b, smooth)};
    }
    if (smooth && peak > 1) {
        double k = fmin(1e100, (peak-1)/4);
        double weight = 1/(1+k*k);
        double white = agx ? sigmoid(peak, true) : film(peak, true);
        y.r = white + weight*(y.r-white);
        y.g = white + weight*(y.g-white);
        y.b = white + weight*(y.b-white);
    }
    return (ztm_rgb){unit(y.r), unit(y.g), unit(y.b)};
}

ztm_rgb ztm_agx(ztm_rgb x) { return map(x, true, true); }
ztm_rgb ztm_aces(ztm_rgb x) { return map(x, false, true); }
ztm_rgb ztm_agx_reference(ztm_rgb x) { return map(x, true, false); }
ztm_rgb ztm_aces_reference(ztm_rgb x) { return map(x, false, false); }

static double fitted(double x)
{
    if (x < 1)
        return (x*(x+0.0245786)-0.000090537)/(x*(0.983729*x+0.432951)+0.238081);
    double u = 1/x;
    return (1+u*(0.0245786-0.000090537*u))/(0.983729+u*(0.432951+0.238081*u));
}

ztm_rgb ztm_aces_hill(ztm_rgb x)
{
    static const double in[3][3] = {
        {0.59719, 0.35458, 0.04823},
        {0.07600, 0.90834, 0.01566},
        {0.02840, 0.13383, 0.83777}
    };
    static const double out[3][3] = {
        {1.60475, -0.53108, -0.07367},
        {-0.10208, 1.10813, -0.00605},
        {-0.00327, -0.07276, 1.07602}
    };
    x = transform(in, (ztm_rgb){scene(x.r), scene(x.g), scene(x.b)});
    ztm_rgb y = transform(out, (ztm_rgb){fitted(x.r), fitted(x.g), fitted(x.b)});
    return (ztm_rgb){unit(y.r), unit(y.g), unit(y.b)};
}
