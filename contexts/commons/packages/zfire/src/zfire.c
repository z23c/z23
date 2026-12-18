/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfire/zfire.h"
#include <math.h>
#include <stdint.h>

static const double sigma = 5.67037441918443e-8;

static bool within(double x, double low, double high)
{
    return x >= low && x <= high;
}

static double fourth(double x)
{
    return (x * x) * (x * x);
}

double zfire_exitance(double t)
{
    return within(t, 1, 1e6) ? sigma * fourth(t) : NAN;
}

double zfire_peak_nm(double t)
{
    return within(t, 1, 1e6) ? 2897771.95518517 / t : NAN;
}

double zfire_planck(double t, double nm)
{
    if (!within(t, 1, 1e6) || !within(nm, 0.01, 1e12))
        return NAN;
    const double h = 6.62607015e-34, c = 299792458, k = 1.380649e-23;
    double m = nm * 1e-9;
    double x = h * c / (m * k * t);
    double scale = 2 * h * c * c / (fourth(m) * m);
    return x > 700 ? exp(log(scale) - x) : scale / expm1(x);
}

/* Wyman, Sloan and Shirley (2013), Eq. 4. Widths are inverse nm. */
static double lobe(double nm, double center, double left, double right)
{
    double u = (nm - center) * (nm < center ? left : right);
    return exp(-0.5 * u * u);
}

bool zfire_emission(double t, double depth, zfire_rgb *out)
{
    if (!out || !within(t, 1, 1e6) || !isfinite(depth) || depth < 0)
        return false;
    double x = 0, y = 0, z = 0;
    for (int nm = 360; nm <= 830; ++nm) {
        double b = zfire_planck(t, nm) * 1e-9;
        if (nm == 360 || nm == 830)
            b *= 0.5;
        x += b * (0.362 * lobe(nm, 442.0, 0.0624, 0.0374)
                + 1.056 * lobe(nm, 599.8, 0.0264, 0.0323)
                - 0.065 * lobe(nm, 501.1, 0.0490, 0.0382));
        y += b * (0.821 * lobe(nm, 568.8, 0.0213, 0.0247)
                + 0.286 * lobe(nm, 530.9, 0.0613, 0.0322));
        z += b * (1.217 * lobe(nm, 437.0, 0.0845, 0.0278)
                + 0.681 * lobe(nm, 459.0, 0.0385, 0.0725));
    }
    /* Preserve Y and normalize X/Y and Z/Y to Illuminant A at 2856 K.
     * Each gain is the reference ratio divided by the fitted ratio. */
    x *= 1.00597147;
    z *= 1.00203256;
    double a = -expm1(-depth);
    *out = (zfire_rgb){
        a * (3.2404542*x - 1.5371385*y - 0.4985314*z),
        a * (-0.9692660*x + 1.8760108*y + 0.0415560*z),
        a * (0.0556434*x - 0.2040259*y + 1.0572252*z)
    };
    return true;
}

zfire_grid zfire_defaults(size_t nx, size_t ny, size_t nz)
{
    return (zfire_grid){
        .nx = nx, .ny = ny, .nz = nz, .spacing = 0.05,
        .ambient = 300, .ignition = 750, .prefactor = 5e5, .activation = 80000,
        .oxygen_ratio = 3, .heat = 4e7, .cp = 1100, .soot_yield = 0.03,
        .gravity = 9.81, .expansion = 2, .confinement = 1, .cooling = 0.002
    };
}

static bool physical(zfire_grid g)
{
    return within(g.spacing, 1e-9, 1e9) && within(g.ambient, 1, 1e6)
        && within(g.ignition, 1, 1e6) && within(g.prefactor, 0, 1e30)
        && within(g.activation, 0, 1e12) && within(g.oxygen_ratio, 1e-9, 1e9)
        && within(g.heat, 0, 1e12) && within(g.cp, 1e-9, 1e9)
        && within(g.soot_yield, 0, 1) && within(g.gravity, 0, 1e9)
        && within(g.expansion, 0, 1e9) && within(g.confinement, 0, 1e9)
        && within(g.cooling, 0, 1e9);
}

static bool valid(zfire_cell c)
{
    return within(c.fuel, 0, 1) && within(c.oxygen, 0, 1)
        && within(c.temperature, 1, 1e6) && within(c.soot, 0, 1e9)
        && within(c.velocity[0], -1e9, 1e9) && within(c.velocity[1], -1e9, 1e9)
        && within(c.velocity[2], -1e9, 1e9);
}

static void react(zfire_grid g, double dt, zfire_cell *c)
{
    double t = c->temperature;
    if (t >= g.ignition && c->fuel > 0 && c->oxygen > 0) {
        double rate = g.prefactor * c->fuel * c->oxygen
                    * exp(-g.activation / (8.31446261815324 * t));
        double limit = c->oxygen / g.oxygen_ratio;
        double burned = fmin(rate * dt, fmin(c->fuel, limit));
        if (burned > 0) {
            c->fuel -= burned;
            c->oxygen = burned >= limit ? 0 : fmax(0, c->oxygen - burned * g.oxygen_ratio);
            c->soot += burned * g.soot_yield;
            t += burned * g.heat / g.cp;
        }
    }
    double loss = dt * g.cooling * sigma * (fourth(t) - fourth(g.ambient));
    c->temperature = t > g.ambient ? fmax(g.ambient, t - loss) : t;
}

typedef struct {
    size_t size[3], stride[3];
    double dx;
    const zfire_cell *cells;
} field;

static size_t neighbor(field f, size_t i, int a, int direction)
{
    size_t s = f.stride[a], x = i / s % f.size[a];
    if (direction < 0)
        return x ? i - s : i;
    return x + 1 < f.size[a] ? i + s : i;
}

static zfire_cell mix(zfire_cell a, zfire_cell b, double w)
{
    a.fuel += w * (b.fuel - a.fuel);
    a.oxygen += w * (b.oxygen - a.oxygen);
    a.temperature += w * (b.temperature - a.temperature);
    a.soot += w * (b.soot - a.soot);
    for (int k = 0; k < 3; ++k)
        a.velocity[k] += w * (b.velocity[k] - a.velocity[k]);
    return a;
}

static zfire_cell advect(field f, size_t i, double dt)
{
    size_t base = 0, step[3];
    double w[3];
    for (int a = 0; a < 3; ++a) {
        size_t s = f.stride[a], n = f.size[a];
        double x = i / s % n - dt * f.cells[i].velocity[a] / f.dx;
        x = fmin(n - 1, fmax(0, x));
        size_t j = (size_t)x;
        base += j * s;
        step[a] = j + 1 < n ? s : 0;
        w[a] = x - j;
    }
    zfire_cell row[4];
    for (int k = 0; k < 4; ++k) {
        size_t j = base + (k % 2) * step[1] + (k / 2) * step[2];
        row[k] = mix(f.cells[j], f.cells[j + step[0]], w[0]);
    }
    return mix(mix(row[0], row[1], w[1]), mix(row[2], row[3], w[1]), w[2]);
}

static double norm(const double v[3])
{
    return sqrt(v[0]*v[0] + v[1]*v[1] + v[2]*v[2]);
}

static double curl(field f, size_t i, double spin[3])
{
    for (int a = 0; a < 3; ++a) {
        int b = (a + 1) % 3, c = (a + 2) % 3;
        const double *hi = f.cells[neighbor(f, i, a, 1)].velocity;
        const double *lo = f.cells[neighbor(f, i, a, -1)].velocity;
        spin[c] += (hi[b] - lo[b]) / (2 * f.dx);
        spin[b] -= (hi[c] - lo[c]) / (2 * f.dx);
    }
    return norm(spin);
}

static void forces(field f, size_t i, zfire_grid g, double dt, zfire_cell *c)
{
    double spin[3] = {0}, grad[3];
    curl(f, i, spin);
    for (int a = 0; a < 3; ++a) {
        size_t hi = neighbor(f, i, a, 1), lo = neighbor(f, i, a, -1);
        grad[a] = curl(f, hi, (double[3]){0}) - curl(f, lo, (double[3]){0});
        double delta = f.cells[hi].temperature - f.cells[lo].temperature;
        c->velocity[a] -= dt * g.expansion * delta / (2 * f.dx * g.ambient);
    }
    double length = norm(grad);
    if (length > 0) {
        for (int a = 0; a < 3; ++a) {
            int b = (a + 1) % 3, d = (a + 2) % 3;
            double cross = (grad[b] / length) * spin[d] - (grad[d] / length) * spin[b];
            c->velocity[a] += dt * g.confinement * f.dx * cross;
        }
    }
    c->velocity[1] += dt * g.gravity * (c->temperature - g.ambient) / g.ambient;
}

static bool buffers(const zfire_cell *src, zfire_cell *dst, size_t n)
{
    if (!src || !dst || n > SIZE_MAX / sizeof *src)
        return false;
    uintptr_t a = (uintptr_t)src, b = (uintptr_t)dst;
    size_t bytes = n * sizeof *src;
    return bytes <= UINTPTR_MAX - a && bytes <= UINTPTR_MAX - b
        && (a > b ? a - b : b - a) >= bytes;
}

static bool shape(zfire_grid g)
{
    return g.nx && g.ny && g.nz && g.nx <= SIZE_MAX / g.ny
        && g.nx * g.ny <= SIZE_MAX / g.nz;
}

bool zfire_step(zfire_grid g, double dt, const zfire_cell *src, size_t ns,
                zfire_cell *dst, size_t nd)
{
    if (!physical(g) || !within(dt, 0, 1e6) || !shape(g))
        return false;
    size_t n = g.nx * g.ny * g.nz;
    if (n > ns || n > nd || !buffers(src, dst, n))
        return false;
    field f = {{g.nx, g.ny, g.nz}, {1, g.nx, g.nx * g.ny}, g.spacing, src};
    for (size_t i = 0; i < n; ++i)
        if (!valid(src[i]))
            return false;
    for (size_t i = 0; i < n; ++i) {
        zfire_cell c = src[i];
        if (dt > 0) {
            c = advect(f, i, dt);
            react(g, dt, &c);
            forces(f, i, g, dt, &c);
            if (!valid(c))
                return false;
        }
        dst[i] = c;
    }
    return true;
}
