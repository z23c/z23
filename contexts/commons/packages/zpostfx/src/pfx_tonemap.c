// SPDX-License-Identifier: Apache-2.0
#include "zpfx_internal.h"
#include <float.h>

static const double m1 = 2610.0 / 16384, m2 = 2523.0 / 32;
static const double c1 = 3424.0 / 4096, c2 = 2413.0 / 128, c3 = 2392.0 / 128;

double zpfx_pq(double nits)
{
    double p = pow(nits / 10000, m1);
    return pow((c1 + c2 * p) / (1 + c3 * p), m2);
}

bool zpfx_pq_encode(double nits, double *out)
{
    if (!out || !isfinite(nits) || nits < 0 || nits > 10000)
        return false;
    *out = zpfx_pq(nits);
    return true;
}

bool zpfx_pq_decode(double code, double *out)
{
    if (!out || !zpfx_unit(code))
        return false;
    double p = pow(code, 1 / m2);
    *out = 10000 * pow(fmax(p - c1, 0) / (c2 - c3 * p), 1 / m1);
    return true;
}

/* Unit slope at the join, with a smooth asymptote instead of clipping. */
static double shoulder(double x, double knee)
{
    if (x <= knee)
        return x;
    double room = 1 - knee;
    return 1 - room * room / (room + (x - knee));
}

/* Filmic base contrast fit in a 16.5-stop log space. Extend the central
 * polynomial with value- and slope-matched tails, then undo display gamma. */
static double filmic(double x)
{
    if (x == 0)
        return 0;
    const long double toe = 0.0098301L, shoulder_y = 0.9502589L;
    long double t = (log2l(x) + 12.47393L) / 16.5L;
    long double y;
    if (t < 0.1L)
        y = toe * expl((t - 0.1L) * (0.10772L / toe));
    else if (t > 0.9L) {
        long double room = 1 - shoulder_y;
        y = 1 - room * expl((0.9L - t) * (0.63516L / room));
    } else if (t <= 0.5L) {
        /* Expand the same sextic about the nearer join. The correction
         * vanishes there, avoiding cancellation between large terms. */
        long double d = t - 0.1L;
        long double p = ((15.5L * d - 30.84L) * d + 14.215L) * d + 2.212L;
        y = toe + d * (0.10772L + d * (-0.09115L + d * p));
    } else {
        long double d = t - 0.9L;
        long double p = ((15.5L * d + 43.56L) * d + 39.655L) * d + 9.044L;
        y = shoulder_y + d * (0.63516L + d * (-2.86555L + d * p));
    }
    /* Reserve exact black for zero radiance, even below binary64 range. */
    return (double)fmaxl(DBL_TRUE_MIN, powl(y, 2.2L));
}

static bool radiance(double v)
{
    return isfinite(v) && v >= 0;
}

static double curve(double x, double white, zpfx_tone tone)
{
    switch (tone) {
    case ZPFX_TONE_FILMIC:
        return filmic(x);
    case ZPFX_TONE_NEUTRAL:
        return shoulder(x, 0.76);
    case ZPFX_TONE_REINHARD: {
        /* x(1+x/W²)/(1+x), with a soft display shoulder above 90%. */
        double base = x <= 1 ? x / (1 + x) : 1 - 1 / (1 + x);
        return shoulder(base + (base / white) * (x / white), 0.9);
    }
    }
    return NAN;
}

bool zpfx_tonemap(zpfx_rgb in, double exposure, double white,
                  zpfx_tone tone, zpfx_rgb *out)
{
    if (!out || !isfinite(exposure) || exposure < 0 || !isfinite(white) || white <= 0)
        return false;
    if (!radiance(in.r) || !radiance(in.g) || !radiance(in.b))
        return false;
    double peak = fmax(in.r, fmax(in.g, in.b));
    double x = exposure > 1 && peak > DBL_MAX / exposure ? DBL_MAX : peak * exposure;
    double mapped = curve(x, white, tone);
    if (!zpfx_unit(mapped))
        return false;
    double scale = peak > 0 ? peak : 1;
    *out = (zpfx_rgb){in.r / scale * mapped, in.g / scale * mapped, in.b / scale * mapped};
    return true;
}
