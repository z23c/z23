/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"
#include <math.h>

uint64_t zcp_hash(uint64_t key)
{
    key += UINT64_C(0x9e3779b97f4a7c15);
    key = (key ^ (key >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    key = (key ^ (key >> 27)) * UINT64_C(0x94d049bb133111eb);
    return key ^ (key >> 31);
}

zcarpaint_vec zcp_slope_normal(double x, double y)
{
    double z = 1/sqrt(1+x*x+y*y);
    return (zcarpaint_vec){x*z, y*z, z};
}

static double unit_bits(uint64_t bits)
{
    return (uint32_t)bits * 0x1p-32;
}

static uint64_t cell_bits(int32_t x, int32_t y, uint64_t seed)
{
    uint64_t ix = (uint32_t)x & UINT32_C(65535);
    uint64_t iy = (uint32_t)y & UINT32_C(65535);
    return zcp_hash(seed ^ (ix << 16 | iy));
}

static uint64_t nearest_cell(double x, double y, uint64_t seed, double *distance)
{
    int32_t ix = (int32_t)floor(x), iy = (int32_t)floor(y);
    uint64_t winner = 0;
    *distance = 4;
    /* Centers lie in the middle half of each cell. The nearest center
       must lie inside this neighborhood, even at a corner. */
    for (int32_t j = iy - 1; j <= iy + 1; ++j) {
        for (int32_t i = ix - 1; i <= ix + 1; ++i) {
            uint64_t bits = cell_bits(i,j,seed);
            double dx = i + 0.25 + 0.5*unit_bits(bits) - x;
            double dy = j + 0.25 + 0.5*unit_bits(bits >> 32) - y;
            double d = dx*dx + dy*dy;
            if (d < *distance) {
                *distance = d;
                winner = bits;
            }
        }
    }
    return winner;
}

static double attenuation(double radius, double scale)
{
    if (radius <= 1/scale) {
        double cells = radius*scale;
        return 1/(1+cells*cells);
    }
    double inverse = (1/scale)/radius;
    double squared = inverse*inverse;
    return squared/(1+squared);
}

bool zcp_sample_flake(const zcp_material *p, double u, double v,
                      double footprint, zcp_flake *out)
{
    if (!p || !out || !isfinite(u) || !isfinite(v) ||
        !(footprint >= 0 && isfinite(footprint)) ||
        !(p->flake_scale >= 1 && p->flake_scale <= 65536) ||
        !zcp_unit(p->flake_spread))
        return false;
    double scale = p->flake_scale, period = 65536/scale;
    double distance;
    uint64_t bits = nearest_cell(fmod(u,period)*scale, fmod(v,period)*scale,
                                 p->seed, &distance);
    bits = zcp_hash(bits);
    double angle = 6.28318530717958647692*unit_bits(bits >> 32);
    double radius = p->flake_spread*sqrt(unit_bits(bits));
    double coverage = fmax(0, 1-16*distance);
    *out = (zcp_flake){zcp_slope_normal(radius*cos(angle),radius*sin(angle)),
                       coverage*coverage, attenuation(footprint,scale)};
    return true;
}
