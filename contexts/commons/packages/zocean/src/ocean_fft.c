/* SPDX-License-Identifier: Apache-2.0 */
#include "zocean/zocean.h"
#include <math.h>

static const double tau = 6.28318530717958647693;

double zoc_dispersion(double k)
{
    return isfinite(k) && k >= 0 ? sqrt(9.81) * sqrt(k) : NAN;
}

static double uniform(uint32_t *state)
{
    *state += 0x9e3779b9u;
    uint32_t x = *state;
    x = (x ^ (x >> 16)) * 0x7feb352du;
    x = (x ^ (x >> 15)) * 0x846ca68bu;
    return ((x ^ (x >> 16)) + 0.5) / 4294967296.0;
}

static double frequency(size_t i, size_t n, double step)
{
    return step * (i < n / 2 ? (double)i : -(double)(n - i));
}

static double spectrum(const zoc_ocean *o, double x, double z)
{
    double speed = hypot(o->wind_x, o->wind_z);
    if (speed == 0)
        return 0;
    double k = hypot(x, z), length = speed * speed / 9.81;
    double dot = (x * o->wind_x + z * o->wind_z) / (k * speed);
    double kl = k * length, damp = k * o->damping;
    return o->amplitude * dot * dot * exp(-1 / (kl * kl) - damp * damp)
           / (k * k * k * k);
}

/* Store h0(k) exp(i omega t). Drop self-aliased axes for real odd derivatives. */
static void evolve(const zoc_ocean *o, size_t n, double t, zoc_complex *h)
{
    uint32_t seed = o->seed;
    double step = tau / o->length;
    for (size_t i = 0; i < n * n; ++i) {
        size_t u = i % n, v = i / n;
        if (i == 0 || u == n / 2 || v == n / 2) {
            h[i] = (zoc_complex){0};
            continue;
        }
        double x = frequency(u, n, step), z = frequency(v, n, step);
        double radius = sqrt(-log(uniform(&seed)) * spectrum(o, x, z));
        double phase = tau * uniform(&seed) + t * zoc_dispersion(hypot(x, z));
        /* Frequency cell area is step^2. Undo the inverse transform scale. */
        radius *= step * n * n;
        h[i] = (zoc_complex){radius * cos(phase), radius * sin(phase)};
    }
}

enum field { HEIGHT, DX, DZ, HX, HZ, XX, XZ, ZZ };

static zoc_complex mode(enum field f, zoc_complex h, double x, double z, double lambda)
{
    double k = hypot(x, z);
    if (k == 0 || f == HEIGHT)
        return h;
    double a = (f == DX || f == HX || f == XX || f == XZ) ? x : z;
    if (f >= XX) {
        double factor = lambda * a * (f == XX ? x : z) / k;
        return (zoc_complex){factor * h.re, factor * h.im};
    }
    if (f == DX || f == DZ)
        a *= -lambda / k;
    return (zoc_complex){-a * h.im, a * h.re};
}

static void store(zoc_surface *s, enum field f, double value)
{
    switch (f) {
    case HEIGHT: s->height = value; break;
    case DX: s->dx = value; break;
    case DZ: s->dz = value; break;
    case HX: s->normal.x = value; break;
    case HZ: s->normal.z = value; break;
    case XX: s->jacobian = 1 + value; break;
    case XZ: s->normal.y = value; break;
    case ZZ: s->foam = 1 + value; break;
    }
}

static bool normalize(zoc_vec3 *v)
{
    double length = hypot(hypot(v->x, v->y), v->z);
    if (!(length > 0 && isfinite(length)))
        return false;
    *v = (zoc_vec3){v->x / length, v->y / length, v->z / length};
    return true;
}

/* Cross the displaced z and x tangents. The vertical component is the determinant. */
static bool finish(zoc_surface *s)
{
    double xx = s->jacobian, xz = s->normal.y, zz = s->foam;
    double hx = s->normal.x, hz = s->normal.z;
    s->jacobian = xx * zz - xz * xz;
    s->foam = fmin(1, fmax(0, -s->jacobian));
    s->normal = (zoc_vec3){xz * hz - zz * hx, s->jacobian, xz * hx - xx * hz};
    return normalize(&s->normal);
}

static bool valid_grid(size_t n, double length)
{
    return n >= 4 && n <= 16384 && !(n & (n - 1)) &&
           n <= SIZE_MAX / sizeof(zoc_surface) / n && length >= 0.001 && length <= 1e9;
}

static bool valid_ocean(const zoc_ocean *o, size_t n, double seconds)
{
    return o && valid_grid(n, o->length) && fabs(seconds) <= 1e12 &&
           hypot(o->wind_x, o->wind_z) <= 1e4 &&
           o->amplitude >= 0 && o->amplitude <= 1e6 && o->damping >= 0 &&
           o->damping <= 1e9 && fabs(o->lambda) <= 1e4;
}

bool zoc_ocean_build(const zoc_ocean *o, size_t n, double seconds,
                     zoc_surface *grid, zoc_complex *scratch)
{
    if (!grid || !scratch || !valid_ocean(o, n, seconds))
        return false;
    size_t count = n * n;
    zoc_complex *work = scratch + count;
    double step = tau / o->length;
    evolve(o, n, seconds, scratch);
    for (enum field f = HEIGHT; f <= ZZ; ++f) {
        for (size_t i = 0; i < count; ++i) {
            size_t u = i % n, v = i / n;
            zoc_complex a = scratch[i], b = scratch[((n - v) % n) * n + (n - u) % n];
            zoc_complex h = {a.re + b.re, a.im - b.im};
            work[i] = mode(f, h, frequency(u, n, step), frequency(v, n, step), o->lambda);
        }
        if (!zoc_fft2d(work, n, true))
            return false;
        for (size_t i = 0; i < count; ++i)
            store(grid + i, f, work[i].re);
    }
    for (size_t i = 0; i < count; ++i)
        if (!finish(grid + i))
            return false;
    return true;
}

static double wrap(double x, double length, size_t n)
{
    double u = fmod(x, length) / length;
    return fmod((u < 0 ? u + 1 : u) * n, n);
}

bool zoc_ocean_sample(const zoc_surface *grid, size_t n, double length,
                      double x, double z, zoc_surface *out)
{
    if (!grid || !out || !valid_grid(n, length) || !isfinite(x) || !isfinite(z))
        return false;
    double u = wrap(x, length, n), v = wrap(z, length, n);
    size_t i = (size_t)u, j = (size_t)v;
    u -= i;
    v -= j;
    zoc_surface s = {0};
    for (size_t b = 0; b < 2; ++b) {
        for (size_t a = 0; a < 2; ++a) {
            const zoc_surface *p = grid + ((j + b) % n) * n + (i + a) % n;
            double w = (a ? u : 1 - u) * (b ? v : 1 - v);
            s.height += w * p->height;
            s.dx += w * p->dx;
            s.dz += w * p->dz;
            s.normal.x += w * p->normal.x;
            s.normal.y += w * p->normal.y;
            s.normal.z += w * p->normal.z;
            s.jacobian += w * p->jacobian;
            s.foam += w * p->foam;
        }
    }
    if (!normalize(&s.normal))
        return false;
    *out = s;
    return true;
}
