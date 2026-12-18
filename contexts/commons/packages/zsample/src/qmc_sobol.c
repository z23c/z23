// SPDX-License-Identifier: Apache-2.0
#include "zsmp_internal.h"

static uint32_t reverse(uint32_t x)
{
    x = (x >> 1 & 0x55555555u) | ((x & 0x55555555u) << 1);
    x = (x >> 2 & 0x33333333u) | ((x & 0x33333333u) << 2);
    x = (x >> 4 & 0x0f0f0f0fu) | ((x & 0x0f0f0f0fu) << 4);
    x = (x >> 8 & 0x00ff00ffu) | ((x & 0x00ff00ffu) << 8);
    return (x >> 16) | (x << 16);
}

// Binary index order. The last two polynomials are x^s + x + 1.
static uint32_t digital(uint32_t index, unsigned dim)
{
    if (!dim) return reverse(index);
    uint32_t d[32] = {0x80000000u, 0xc0000000u, 0x20000000u};
    uint32_t x = 0;
    for (unsigned i = 0; index; i++, index >>= 1) {
        if (i >= dim) {
            uint32_t prev = d[i - dim];
            d[i] = prev ^ (prev >> dim);
            if (dim > 1) d[i] ^= d[i - dim + 1];
        }
        if (index & 1u) x ^= d[i];
    }
    return x;
}

// In reversed order, each output bit permutes its input conditional on
// lower bits only. Even multipliers in the xor steps preserve this property.
double zsmp_sobol_owen(uint32_t index, unsigned dim, uint32_t seed)
{
    if (dim >= 4) return NAN;
    seed += dim * 0x9e3779b9u;
    seed ^= seed >> 16;
    seed *= 0x7feb352du;
    seed ^= seed >> 15;
    seed *= 0x846ca68bu;
    seed ^= seed >> 16;
    uint32_t x = reverse(digital(index, dim));
    x ^= x * 0x3d20adeau;
    x += seed;
    x *= (seed >> 16) | 1u;
    x ^= x * 0x05526c56u;
    x ^= x * 0x53a22864u;
    return reverse(x) * 0x1p-32;
}

double zsmp_halton(uint32_t index, unsigned dim)
{
    static const unsigned bases[] = {2, 3, 5, 7};
    if (dim >= 4) return NAN;
    unsigned base = bases[dim];
    double x = 0, place = 1;
    while (index) {
        place /= base;
        x += (index % base) * place;
        index /= base;
    }
    return x;
}

// Rounded Q0.64 reciprocals of the plastic constant and its square.
// Modular arithmetic retains the fractional part before conversion.
static double coordinate(uint32_t i, uint64_t step)
{
    return ((i * step + (UINT64_C(1) << 63)) >> 11) * 0x1p-53;
}

zsmp_vec2 zsmp_r2(uint32_t index)
{
    return (zsmp_vec2){coordinate(index, UINT64_C(0xc13fa9a902a6328f)),
                       coordinate(index, UINT64_C(0x91e10da5c79e7b1d))};
}
