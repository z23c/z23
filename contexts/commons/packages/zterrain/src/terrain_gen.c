// SPDX-License-Identifier: Apache-2.0
#include <zterrain/zterrain.h>
#include <math.h>
static uint32_t mix(uint32_t x)
{
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    return x ^ (x >> 16);
}

static double fade(double x) { return x * x * x * (10 + x * (6 * x - 15)); }

static double noise(double x, double z, uint32_t seed)
{
    unsigned ix = (unsigned)x, iz = (unsigned)z;
    double u = x - ix, v = z - iz, a = fade(u), b = fade(v), sum = 0;
    for (unsigned j = 0; j < 2; ++j) {
        for (unsigned i = 0; i < 2; ++i) {
            uint32_t h = mix(seed ^ mix(ix + i) ^ ((iz + j) * 0x9e3779b9u));
            double dx = (h & 1) ? u - i : i - u;
            double dz = (h & 2) ? v - j : j - v;
            double value = (h >> 8) / 8388608.0 - 1;
            sum += (i ? a : 1 - a) * (j ? b : 1 - b) * (0.55 * value + 0.45 * (dx + dz));
        }
    }
    return sum;
}

bool ztr_generate(ztr_grid g, uint32_t seed, unsigned octaves, double relief)
{
    if (!ztr_valid(g) || !octaves || octaves > 16 || !(relief > 0 && relief <= 1e8))
        return false;
    for (size_t i = 0; i < g.n * g.n; ++i) {
        double frequency = 2.5 / (g.n - 1), weight = 0.5, sum = 0;
        for (unsigned k = 0; k < octaves; ++k) {
            double n = noise((i % g.n) * frequency, (i / g.n) * frequency, seed + k);
            double ridge = 1 - fabs(n);
            sum += weight * (ridge * ridge + 0.35 * n - 0.48);
            frequency *= 2;
            weight *= 0.52;
        }
        g.height[i] = relief * sum;
    }
    return true;
}

typedef struct {
    double *p, u, v, h, dx, dz;
} brush;

static brush sample(ztr_grid g, double x, double z)
{
    size_t i = (size_t)x, j = (size_t)z;
    double *p = g.height + j * g.n + i, u = x - i, v = z - j;
    double a = p[0], b = p[1], c = p[g.n], d = p[g.n + 1];
    return (brush){p,
                   u,
                   v,
                   (1 - v) * ((1 - u) * a + u * b) + v * ((1 - u) * c + u * d),
                   (1 - v) * (b - a) + v * (d - c),
                   (1 - u) * (c - a) + u * (d - b)};
}

static void spread(brush s, size_t n, double amount)
{
    s.p[0] += amount * (1 - s.u) * (1 - s.v);
    s.p[1] += amount * s.u * (1 - s.v);
    s.p[n] += amount * (1 - s.u) * s.v;
    s.p[n + 1] += amount * s.u * s.v;
}

static void drop(ztr_grid g, double x, double z)
{
    double dx = 0, dz = 0, speed = 1, water = 1, load = 0;
    for (unsigned age = 0; age < 80 && water > 0.01; ++age) {
        brush s = sample(g, x, z);
        dx = 0.3 * dx - 0.7 * s.dx / g.cell;
        dz = 0.3 * dz - 0.7 * s.dz / g.cell;
        double len = hypot(dx, dz);
        if (len < 1e-12)
            break;
        dx /= len;
        dz /= len;
        double nx = x + dx, nz = z + dz;
        if (nx < 0 || nz < 0 || nx >= g.n - 1 || nz >= g.n - 1)
            break;
        double diff = sample(g, nx, nz).h - s.h;
        double capacity = fmax(-diff, 0.001 * g.cell) * speed * water * 4;
        double deposit = diff >= 0 ? fmin(diff, load) : fmax(diff, 0.25 * (load - capacity));
        spread(s, g.n, deposit);
        load -= deposit;
        speed = sqrt(fmax(0, speed * speed - 2 * 9.81 * diff));
        water *= 0.94;
        x = nx;
        z = nz;
    }
    spread(sample(g, x, z), g.n, load);
}

bool ztr_erode(ztr_grid g, uint32_t seed, size_t droplets)
{
    if (!ztr_finite(g))
        return false;
    double scale = (g.n - 1) * 0x1p-32;
    for (size_t i = 0; i < droplets; ++i) {
        double x = mix(seed++) * scale;
        double z = mix(seed++) * scale;
        drop(g, x, z);
    }
    return ztr_finite(g);
}
