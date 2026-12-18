/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclouds/zclouds.h"
#include <math.h>

static double saturate(double x)
{
    return fmin(1, fmax(0, x));
}

static uint32_t mix(uint32_t h)
{
    h ^= h >> 16;
    h *= 0x7feb352du;
    h ^= h >> 15;
    h *= 0x846ca68bu;
    return h ^ (h >> 16);
}

/* All lattice periods are powers of two. */
static uint32_t cell(int x, int y, int z, unsigned n, uint32_t seed)
{
    unsigned mask = n - 1;
    return mix(seed ^ (x & mask) ^ ((y & mask) << 8) ^ ((z & mask) << 16));
}

static double fade(double t)
{
    return t*t*t*(t*(6*t - 15) + 10);
}

static double gradient(unsigned h, double x, double y, double z)
{
    double u = h < 8 ? x : y;
    double v = h < 4 ? y : (h == 12 || h == 14 ? x : z);
    return (h & 1 ? -u : u) + (h & 2 ? -v : v);
}

static double perlin(zclouds_vec p, unsigned n, uint32_t seed)
{
    int x = (int)(p.x*n), y = (int)(p.y*n), z = (int)(p.z*n);
    double a = p.x*n-x, b = p.y*n-y, c = p.z*n-z;
    double u = fade(a), v = fade(b), w = fade(c), sum = 0;
    for (int k = 0; k < 2; ++k)
        for (int j = 0; j < 2; ++j)
            for (int i = 0; i < 2; ++i) {
                unsigned h = cell(x+i, y+j, z+k, n, seed);
                double weight = (i ? u : 1-u)*(j ? v : 1-v)*(k ? w : 1-w);
                sum += weight*gradient(h & 15, a-i, b-j, c-k);
            }
    return sum;
}

/* Cap the distance at one so the adjacent cells suffice. */
static double worley(zclouds_vec p, unsigned n, uint32_t seed)
{
    int x = (int)(p.x*n), y = (int)(p.y*n), z = (int)(p.z*n);
    double best = 1;
    for (int k = z-1; k <= z+1; ++k)
        for (int j = y-1; j <= y+1; ++j)
            for (int i = x-1; i <= x+1; ++i) {
                uint32_t h = cell(i, j, k, n, seed);
                double dx = p.x*n-i-(h & 1023)/1024.0;
                double dy = p.y*n-j-((h >> 10) & 1023)/1024.0;
                double dz = p.z*n-k-((h >> 20) & 1023)/1024.0;
                best = fmin(best, dx*dx + dy*dy + dz*dz);
            }
    return 1-sqrt(best);
}

static double envelope(double h, zclouds_type type)
{
    static const double profile[][3] = {
        {0.12, 0.55, 1}, {0.06, 0.22, 0.38}, {0.18, 0.92, 1}
    };
    const double *r = profile[type];
    double e = fade(saturate(h/r[0]))*fade(saturate((r[2]-h)/(r[2]-r[1])));
    if (type == ZC_ANVIL)
        e *= 0.45 + 0.55*fade(saturate((h-0.5)/0.3));
    return e;
}

double zclouds_density(zclouds_vec tiles, double height, zclouds_type type,
                       double coverage, double erosion, uint32_t seed)
{
    if (!isfinite(tiles.x) || !isfinite(tiles.y) || !isfinite(tiles.z) ||
        !isfinite(height) || (unsigned)type > ZC_ANVIL ||
        !(coverage >= 0 && coverage <= 1 && erosion >= 0 && erosion <= 1))
        return NAN;
    if (height <= 0 || height >= 1 || coverage == 0) return 0;
    zclouds_vec p = {tiles.x-floor(tiles.x), tiles.y-floor(tiles.y),
                     tiles.z-floor(tiles.z)};
    double shape = 0, weight = 4.0/7;
    for (unsigned n = 4; n <= 16; n *= 2) {
        shape += weight*(0.5 + perlin(p,n,seed) + 0.4*(worley(p,n,seed)-0.5));
        weight *= 0.5;
    }
    double base = saturate(2*(shape + coverage - 1))*envelope(height,type);
    if (base == 0) return 0;
    double detail = (2*worley(p,32,seed) + worley(p,64,seed))/3;
    return saturate(base - erosion*(1-base)*(1-detail));
}
