/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "optics.h"
#include <math.h>
#include <stdint.h>

static const double pi = 3.14159265358979323846;

static bool index_ok(double n)
{
    return n >= 1e-6 && n <= 1e6;
}

static bool unit(double u)
{
    return u >= 0 && u <= 1;
}

static double longitudinal2(double n, double ambient, double mu)
{
    double q = ambient * mu;
    return (n - ambient) * (n + ambient) + q * q;
}

static double complex longitudinal(double n, double k, double ambient, double mu)
{
    return csqrt((longitudinal2(n, ambient, mu) - k*k) + I*(2*n*k));
}

bool zthinfilm_fresnel(double incident, double transmitted, double extinction,
                       double cosine, zthinfilm_amplitudes *out)
{
    if (!out || !index_ok(incident) || !index_ok(transmitted) || !unit(cosine)
        || !(extinction >= 0 && extinction <= 1e6)) return false;
    /* Keep the decaying square-root branch for either sign of zero. */
    extinction = extinction + 0.0;
    if (incident == transmitted && extinction == 0) {
        *out = (zthinfilm_amplitudes){0, 0, 1, 1};
        return true;
    }
    if (cosine == 0) {
        *out = (zthinfilm_amplitudes){-1, -1, 0, 0};
        return true;
    }
    double complex n = transmitted + I*extinction;
    double complex q = longitudinal(transmitted, extinction, incident, cosine);
    double a = incident*cosine;
    double complex b = n*n*cosine;
    if (a+q == 0 || b+incident*q == 0) return false;
    zthinfilm_amplitudes result = {
        (a-q)/(a+q), (b-incident*q)/(b+incident*q),
        2*a/(a+q), 2*a*n/(b+incident*q)
    };
    if (!isfinite(cabs(result.rs)+cabs(result.rp)+cabs(result.ts)+cabs(result.tp)))
        return false;
    *out = result;
    return true;
}

static bool distinct(const zthinfilm_stack *s, const void *out, size_t size)
{
    uintptr_t x = (uintptr_t)s, y = (uintptr_t)out;
    return x <= y ? y-x >= sizeof *s : x-y >= size;
}

bool ztf_prepare(const zthinfilm_stack *s, double mu, const void *out,
                 size_t size, ztf_ray *ray)
{
    if (!s || !out || !distinct(s, out, size) || !unit(mu)) return false;
    if (!index_ok(s->ambient) || !index_ok(s->film) || !index_ok(s->base)
        || !(s->extinction >= 0 && s->extinction <= 1e6)
        || !(s->thickness_nm >= 0 && s->thickness_nm <= 1e9)) return false;
    double a = s->ambient * mu, f2 = s->film*s->film;
    double b2 = longitudinal2(s->film, s->ambient, mu);
    double extinction = s->extinction + 0.0;
    double complex c = longitudinal(s->base, extinction, s->ambient, mu);
    double complex n = s->base + I*extinction;
    ray->s = (ztf_channel){a, b2, 1, c};
    ray->p = (ztf_channel){mu/s->ambient, b2/(f2*f2), f2, c/(n*n)};
    ray->phase_nm = 2*pi*s->thickness_nm;
    return true;
}

static double power(double complex r)
{
    double v = creal(r)*creal(r) + cimag(r)*cimag(r);
    return v > 1 ? 1 : v;
}

/* Divide both Airy polynomials by twice the film admittance before
   evaluating. The sine quotient has a finite critical-angle limit. */
static double channel(ztf_channel ch, double co, double sinc)
{
    double a = ch.a;
    double complex c = ch.c, t = I*(sinc*ch.scale);
    double complex top = (a-c)*co - t*(a*c-ch.b2);
    double complex bottom = (a+c)*co - t*(a*c+ch.b2);
    if (bottom == 0) return 0;
    return power(top/bottom);
}

double ztf_sample(const ztf_ray *ray, double wavelength)
{
    double phase = ray->phase_nm/wavelength;
    double q = sqrt(fabs(ray->s.b2));
    double x = phase*q;
    double co = 1, sinc = phase;
    if (ray->s.b2 < 0 && q > 0) {
        /* Divide out the common hyperbolic cosine for evanescent waves. */
        sinc = tanh(x)/q;
    } else if (q > 0) {
        co = cos(x);
        sinc = sin(x)/q;
    }
    return 0.5*(channel(ray->s, co, sinc) + channel(ray->p, co, sinc));
}

bool zthinfilm_airy(const zthinfilm_stack *s, double wavelength, double mu, double *out)
{
    ztf_ray ray;
    if (!(wavelength >= 1e-6 && wavelength <= 1e9)
        || !ztf_prepare(s, mu, out, sizeof *out, &ray)) return false;
    double value = ztf_sample(&ray, wavelength);
    if (!isfinite(value)) return false;
    *out = value;
    return true;
}

bool zthinfilm_ggx(const zthinfilm_stack *s, double wavelength, double alpha,
                   double nv, double nl, double nh, double vh, double *out)
{
    if (!unit(alpha) || alpha < 1e-6 || !unit(nv) || !unit(nl) || !unit(nh)
        || nv == 0 || nl == 0 || !out || !s || !distinct(s, out, sizeof *out))
        return false;
    double f;
    if (!zthinfilm_airy(s, wavelength, vh, &f)) return false;
    double a2 = alpha*alpha;
    double d = (1-nh)*(1+nh) + a2*nh*nh;
    double gv = sqrt(a2 + (1-a2)*nv*nv);
    double gl = sqrt(a2 + (1-a2)*nl*nl);
    double denom = 2*pi*d*d*(nl*gv + nv*gl);
    if (denom == 0 || !isfinite(f*a2/denom)) return false;
    *out = f*a2/denom;
    return true;
}
