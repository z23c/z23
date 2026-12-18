/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdiffract/zdiffract.h"
#include <complex.h>
#include <float.h>
#include <math.h>
#include <stdint.h>

static const double pi = 3.14159265358979323846;
typedef double complex wave;

static bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x >= n : x - y >= m;
}

static bool save(zd_field *out, wave z)
{
    if (!out || !isfinite(creal(z)) || !isfinite(cimag(z))) return false;
    *out = (zd_field){creal(z), cimag(z)};
    return true;
}

static double power(wave z)
{
    return creal(z)*creal(z) + cimag(z)*cimag(z);
}

/* Integrate the exponential series term by term. */
static wave series(double x)
{
    wave term = x, sum = x;
    double phase = (pi/2)*x*x;
    for (int j = 1; j <= 40; ++j) {
        term *= I*(phase/j);
        sum += term/(2*j+1);
    }
    return sum;
}

/* Backward fraction for sqrt(z) exp(z) Gamma(1/2, z), z = i X.
   Its real and imaginary parts give the scaled Fresnel auxiliaries. */
static wave fraction(double x)
{
    if (x > 1e8) return 1 + I*(0.5/x);
    wave z = I*x, d = z + 192.5;
    for (int j = 96; j > 0; --j)
        d = z + (2*j-1.5) - j*(j-0.5)/d;
    return z/d;
}

static wave phase_at(double a)
{
    if (fabs(a) >= 0x1p53) return 1;
    double square = a*a;
    double reduced = remainder(square, 4) + fma(a, a, -square);
    double phase = (pi/2)*remainder(reduced, 4);
    return cos(phase) + I*sin(phase);
}

static wave tail(double a)
{
    if (a < 1.5) return 0.5 + 0.5*I - series(a);
    if (a >= 0x1p53) return I*((1/pi)/a);
    double square = a*a;
    wave fg = I*conj(fraction((pi/2)*square))/(pi*a);
    return fg*phase_at(a);
}

static wave spiral(double x)
{
    if (fabs(x) < 1.5) return series(x);
    wave value = 0.5 + 0.5*I - tail(fabs(x));
    return x < 0 ? -value : value;
}

bool zd_fresnel(double x, double *c, double *s)
{
    if (!c || !s || !separate(c, sizeof *c, s, sizeof *s) || !isfinite(x)) return false;
    wave z = spiral(x);
    *c = creal(z);
    *s = cimag(z);
    return true;
}

bool zd_knife(double v, zd_field *field, double *intensity)
{
    if (!field || !intensity || !isfinite(v) ||
        !separate(field, sizeof *field, intensity, sizeof *intensity)) return false;
    wave z = (0.5-0.5*I)*tail(fabs(v));
    if (v < 0) z = 1-z;
    if (!save(field, z)) return false;
    *intensity = power(z);
    return true;
}

static wave transition(double x)
{
    if (x >= 3.5) return fraction(x);
    wave tail = 0.5+0.5*I - series(sqrt(x*(2/pi)));
    return I*sqrt(2*pi*x)*(cos(x)+I*sin(x))*conj(tail);
}

bool zd_transition(double x, zd_field *field)
{
    return isfinite(x) && x >= 0 && save(field, transition(x));
}

/* Reduce to the nearest image. At the jump take the two-sided mean. */
static wave image(double angle, double exterior, double kl)
{
    double r = remainder(angle, 2*exterior);
    if (r == 0) return 0;
    double s = sin(r/2);
    return transition(kl*(2*s*s))/tan((pi/2)*(r/exterior));
}

bool zd_wedge(double exterior, double incident, double observer,
              double k, double distance, zd_face face, zd_field *coefficient)
{
    if (!(exterior >= pi && exterior <= 2*pi &&
          incident >= 0 && incident <= exterior &&
          observer >= 0 && observer <= exterior)) return false;
    if (!(k > 0 && distance > 0 && k*distance <= DBL_MAX/2) ||
        (face != ZD_RIGID && face != ZD_SOFT)) return false;
    double kl = k*distance, delta = observer-incident, sum = observer+incident;
    wave direct = image(pi+delta, exterior, kl) + image(pi-delta, exterior, kl);
    wave reflected = image(pi+sum, exterior, kl) + image(pi-sum, exterior, kl);
    wave scale = -(1-I)*(pi/exterior)/(4*sqrt(pi)*sqrt(k));
    return save(coefficient, scale*(direct + (face == ZD_RIGID ? reflected : -reflected)));
}

static double fresnel_number(double delta, double frequency, double speed)
{
    int a, b, c;
    double d = frexp(delta, &a), f = frexp(frequency, &b), v = frexp(speed, &c);
    return scalbn(d*f/v, a+b-c+1);
}

static double band_loss(double n, zd_model model)
{
    if (model == ZD_MAEKAWA) return 10*log10(3+20*n);
    double x = sqrt(2*pi*n);
    return x == 0 ? 5 : 5+20*log10(x/tanh(x));
}

static bool buffers(const double *detours, size_t edges, const double *hz,
                    size_t bands, double *db)
{
    if (!hz || !db || !bands || (edges && !detours)) return false;
    if (bands > SIZE_MAX/sizeof *db || edges > SIZE_MAX/sizeof *detours) return false;
    size_t bytes = bands*sizeof *db;
    return separate(db, bytes, hz, bytes) &&
        (!edges || separate(db, bytes, detours, edges*sizeof *detours));
}

static bool valid_bands(double delta, const double *hz, size_t bands, double speed)
{
    double highest = 0;
    for (size_t i = 0; i < bands; ++i) {
        if (!isfinite(hz[i]) || hz[i] <= 0) return false;
        highest = fmax(highest, hz[i]);
    }
    return fresnel_number(delta, highest, speed) <= DBL_MAX/32;
}

bool zd_barrier(const double *detours, size_t edges, double speed,
                const double *hz, size_t bands, zd_model model, double *db)
{
    if (!buffers(detours, edges, hz, bands, db) || !isfinite(speed) || speed <= 0) return false;
    if (model != ZD_MAEKAWA && model != ZD_KURZE_ANDERSON) return false;
    double delta = 0;
    for (size_t i = 0; i < edges; ++i) {
        if (!(detours[i] >= 0 && detours[i] <= DBL_MAX-delta)) return false;
        delta += detours[i];
    }
    if (!valid_bands(delta, hz, bands, speed)) return false;
    for (size_t i = 0; i < bands; ++i)
        db[i] = edges ? band_loss(fresnel_number(delta, hz[i], speed), model) : 0;
    return true;
}

static bool aperture(double width, double spacing, double wavelength)
{
    return width > 0 && isfinite(width) && wavelength > 0 && isfinite(wavelength)
        && isfinite(spacing) && (spacing == 0 || spacing >= width);
}

static wave slit(double center, double half)
{
    center = fabs(center);
    if (half*(center+half) < 1e-7) return 2*half*phase_at(center);
    if (center-half >= 1.5) return tail(center-half) - tail(center+half);
    return spiral(center+half) - spiral(center-half);
}

bool zd_slits(double offset, double width, double spacing, double wavelength,
              double distance, double *intensity)
{
    if (!intensity || !aperture(width, spacing, wavelength) ||
        !(distance > 0 && isfinite(distance))) return false;
    double scale = sqrt(2.0)/sqrt(wavelength)/sqrt(distance);
    double center = offset*scale, half = width*scale/2, shift = spacing*scale/2;
    if (!(fabs(center)+half+shift <= DBL_MAX)) return false;
    wave z = slit(center-shift, half);
    if (spacing > 0) z += slit(center+shift, half);
    *intensity = power(z)/2;
    return true;
}

bool zd_far_slits(double sine, double width, double spacing, double wavelength,
                  double *intensity)
{
    if (!intensity || !aperture(width, spacing, wavelength) || !(fabs(sine) <= 1))
        return false;
    double a = pi*(sine*width/wavelength), b = pi*(sine*spacing/wavelength);
    if (!isfinite(a) || !isfinite(b)) return false;
    double amplitude = (a == 0 ? 1 : sin(a)/a)*cos(b);
    *intensity = amplitude*amplitude;
    return true;
}
