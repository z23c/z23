/* SPDX-License-Identifier: Apache-2.0 */
#include "zocean/zocean.h"
#include <math.h>

static double clamp(double x)
{
    return fmax(0, fmin(1, x));
}

static double smooth(double x)
{
    x = clamp(x);
    return x * x * (3 - 2 * x);
}

static uint32_t mix(uint32_t x)
{
    x = (x ^ (x >> 16)) * 0x7feb352du;
    x = (x ^ (x >> 15)) * 0x846ca68bu;
    return x ^ (x >> 16);
}

static uint32_t cell(int x, int y, int z, int n, uint32_t seed)
{
    unsigned mask = (unsigned)n - 1;
    return mix(seed ^ ((unsigned)x & mask) ^ (((unsigned)y & mask) << 8)
               ^ (((unsigned)z & mask) << 16));
}

static double fade(double t)
{
    return t * t * t * (t * (6 * t - 15) + 10);
}

static double gradient(uint32_t h, double x, double y, double z)
{
    h &= 15;
    double a = h < 8 ? x : y;
    double b = h < 4 ? y : (h == 12 || h == 14 ? x : z);
    return (h & 1 ? -a : a) + (h & 2 ? -b : b);
}

static double jitter(uint32_t bits)
{
    return 0.3 + 0.4 * (bits & 1023u) / 1023;
}

/* All features lie within the central 40% of each cell, so the nearest
   feature must be within the 3x3x3 neighborhood. */
static double noise(zoc_vec3 p, int n, uint32_t seed)
{
    int i = (int)floor(p.x), j = (int)floor(p.y), k = (int)floor(p.z);
    double x = p.x - i, y = p.y - j, z = p.z - k;
    double u = fade(x), v = fade(y), w = fade(z);
    double sum = 0, nearest = 4;
    for (int a = -1; a <= 1; ++a) {
        for (int b = -1; b <= 1; ++b) {
            for (int c = -1; c <= 1; ++c) {
                uint32_t h = cell(i + a, j + b, k + c, n, seed);
                double dx = x - a - jitter(h), dy = y - b - jitter(h >> 10);
                double dz = z - c - jitter(h >> 20);
                nearest = fmin(nearest, dx * dx + dy * dy + dz * dz);
                if (a >= 0 && b >= 0 && c >= 0) {
                    double weight = (a ? u : 1-u) * (b ? v : 1-v) * (c ? w : 1-w);
                    sum += weight * gradient(mix(h), x-a, y-b, z-c);
                }
            }
        }
    }
    return 0.5 + 0.68 * sum + 0.32 * (0.5 - sqrt(nearest));
}

static double density(const zoc_cloud *c, zoc_vec3 p)
{
    double h = (p.y - c->base) / (c->top - c->base);
    if (h <= 0 || h >= 1 || c->coverage == 0)
        return 0;
    double layer = smooth(h / 0.12) * smooth((1-h) / 0.15);
    double tower = smooth(h / 0.18) * smooth((1-h) / 0.65);
    double profile = layer + c->cumulus * (tower - layer);
    double fbm = 0;
    for (int n = 4; n <= 32; n *= 2) {
        zoc_vec3 q = {fmod(p.x, c->period) / c->period * n,
                      fmod(p.y, c->period) / c->period * n,
                      fmod(p.z, c->period) / c->period * n};
        fbm += (4.0 / n) * noise(q, n, c->seed + (unsigned)n);
    }
    return profile * clamp((fbm / 1.875 + c->coverage - 1) * 3);
}

static bool valid_vector(zoc_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool valid(const zoc_cloud *c)
{
    return c && fabs(c->base) <= 1e9 && c->top > c->base && c->top <= 1e9 &&
           c->period >= 0.001 && c->period <= 1e9 &&
           c->coverage >= 0 && c->coverage <= 1 && c->cumulus >= 0 && c->cumulus <= 1 &&
           c->extinction >= 0 && c->extinction <= 1e6 && c->haze >= 0 && c->haze <= 1e6;
}

double zoc_cloud_density(const zoc_cloud *c, zoc_vec3 p)
{
    return valid(c) && valid_vector(p) ? density(c, p) : NAN;
}

static double lobe(double g, double mu)
{
    double a = 1 + g*g - 2*g*mu;
    return (1 - g*g) / (12.56637061435917295385 * a * sqrt(a));
}

double zoc_phase(double cosine)
{
    if (!(fabs(cosine) <= 1))
        return NAN;
    return 0.8 * lobe(0.78, cosine) + 0.2 * lobe(-0.3, cosine);
}

static bool unit(zoc_vec3 *v)
{
    double len = hypot(hypot(v->x, v->y), v->z);
    if (!(len > 0 && isfinite(len)))
        return false;
    *v = (zoc_vec3){v->x / len, v->y / len, v->z / len};
    return true;
}

static zoc_vec3 advance(zoc_vec3 p, zoc_vec3 d, double s)
{
    return (zoc_vec3){p.x + d.x*s, p.y + d.y*s, p.z + d.z*s};
}

/* Integrate toward the slab boundary, with a finite horizon for grazing rays. */
static double illumination(const zoc_cloud *c, zoc_vec3 p, zoc_vec3 sun, double mu)
{
    double range = 8 * (c->top - c->base);
    if (sun.y != 0) {
        double edge = sun.y > 0 ? c->top : c->base;
        range = fmin(range, (edge - p.y) / sun.y);
    }
    double ds = range / 12, depth = 0;
    for (int i = 0; i < 12; ++i)
        depth += density(c, advance(p, sun, (i + 0.5)*ds)) * ds * c->extinction;

    double light = exp(-depth) * zoc_phase(mu);
    for (double weight = 0.5; weight >= 0.125; weight *= 0.5) {
        double tau = depth * weight;
        double powder = exp(-tau) * -expm1(-2*tau);
        light += weight * powder * zoc_phase(mu * weight);
    }
    return light;
}

bool zoc_cloud_march(const zoc_cloud *c, zoc_vec3 origin, zoc_vec3 direction,
                     double distance, size_t steps, zoc_light *out)
{
    if (!valid(c) || !out || !valid_vector(origin) || !unit(&direction) ||
        !(distance >= 0 && distance <= 1e9) || !steps || steps > 1048576)
        return false;
    zoc_vec3 sun = c->sun;
    if (!unit(&sun))
        return false;
    double mu = direction.x*sun.x + direction.y*sun.y + direction.z*sun.z;
    mu = fmax(-1, fmin(1, mu));
    zoc_light result = {0, 1};
    double ds = distance / steps;
    for (size_t i = 0; i < steps; ++i) {
        zoc_vec3 p = advance(origin, direction, (i + 0.5)*ds);
        double sigma = density(c, p) * c->extinction;
        double tau = (sigma + c->haze) * ds;
        if (sigma > 0) {
            double scatter = -expm1(-tau) * (sigma / (sigma + c->haze));
            result.radiance += result.transmittance * scatter * illumination(c, p, sun, mu);
        }
        result.transmittance *= exp(-tau);
    }
    *out = result;
    return true;
}
