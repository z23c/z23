/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "optics.h"
#include <math.h>

/* Fourier transform of a Gaussian in reciprocal micrometres.
   Widths store sigma squared divided by two.
   Weights include the Gaussian area and normalize each channel at zero. */
static double sensitivity(double phase, double complex coefficient,
                          double center, double half_variance)
{
    double x = phase*center;
    return exp(-half_variance*phase*phase)
           * (creal(coefficient)*cos(x) - cimag(coefficient)*sin(x));
}

static void harmonic(double xyz[3], double phase, double complex coefficient)
{
    double red = 5.4856*sqrt(0.0043278);
    double blue = 0.9747*sqrt(0.0045282);
    xyz[0] += (red*sensitivity(phase, coefficient, 1.681, 0.0043278)
             + blue*sensitivity(phase, coefficient, 2.2399, 0.0045282))/(red+blue);
    xyz[1] += sensitivity(phase, coefficient, 1.7953, 0.0093046);
    xyz[2] += sensitivity(phase, coefficient, 2.2084, 0.0066121);
}

static void accumulate(ztf_channel ch, double phase, double xyz[3])
{
    double b = sqrt(ch.b2);
    double front = (ch.a-b)/(ch.a+b);
    double complex back = (b-ch.c)/(b+ch.c);
    double r = creal(back*conj(back));
    double loss = (1-front*front)*(1-r)/(1-front*front*r);
    for (int i = 0; i < 3; ++i) xyz[i] += 0.5*(1-loss);
    double complex ratio = -front*back, coefficient = -loss;
    for (int m = 1; m <= 4; ++m) {
        coefficient *= ratio;
        harmonic(xyz, m*phase, coefficient);
    }
}

bool zthinfilm_fast(const zthinfilm_stack *s, double mu, zthinfilm_rgb *out)
{
    ztf_ray ray;
    if (!ztf_prepare(s, mu, out, sizeof *out, &ray)) return false;
    if (ray.s.b2 <= 0 || mu == 0 || ray.phase_nm == 0)
        return zthinfilm_reference(s, mu, out);
    double phase = 0.002*ray.phase_nm*sqrt(ray.s.b2);
    double xyz[3] = {0};
    accumulate(ray.s, phase, xyz);
    accumulate(ray.p, phase, xyz);
    if (!isfinite(xyz[0]+xyz[1]+xyz[2])) return zthinfilm_reference(s, mu, out);
    *out = ztf_convert(xyz[0], xyz[1], xyz[2]);
    return true;
}
