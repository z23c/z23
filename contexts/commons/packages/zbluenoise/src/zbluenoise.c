/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbluenoise/zbluenoise.h"

static uint32_t reverse(uint32_t x)
{
    x = ((x & 0x55555555u) << 1) | ((x >> 1) & 0x55555555u);
    x = ((x & 0x33333333u) << 2) | ((x >> 2) & 0x33333333u);
    x = ((x & 0x0f0f0f0fu) << 4) | ((x >> 4) & 0x0f0f0f0fu);
    x = ((x & 0x00ff00ffu) << 8) | ((x >> 8) & 0x00ff00ffu);
    return (x << 16) | (x >> 16);
}

bool zbn_sobol(uint32_t index, unsigned dimension, uint32_t *word)
{
    static const unsigned degree[] = {0,1,2,3,3,4,4,5};
    static const unsigned coeff[] = {0,0,1,1,2,1,4,2};
    static const unsigned start[8][5] = {
        {0}, {1}, {1,3}, {1,3,1}, {1,1,1}, {1,1,3,3}, {1,3,5,13}, {1,1,5,5,17}
    };
    if (!word || dimension >= 8) return false;
    uint32_t gray = index ^ (index >> 1);
    if (!dimension) {
        *word = reverse(gray);
        return true;
    }
    unsigned s = degree[dimension];
    uint32_t v[32], result = 0;
    for (unsigned i = 0; gray; ++i, gray >>= 1) {
        if (i < s) {
            v[i] = (uint32_t)start[dimension][i] << (31 - i);
        } else {
            v[i] = v[i-s] ^ (v[i-s] >> s);
            for (unsigned j = 1; j < s; ++j)
                if ((coeff[dimension] >> (s-1-j)) & 1u) v[i] ^= v[i-j];
        }
        if (gray & 1u) result ^= v[i];
    }
    *word = result;
    return true;
}

uint32_t zbn_owen(uint32_t word, uint32_t key)
{
    /* Even factors make each bit flip depend only on earlier prefix bits. */
    uint32_t x = reverse(word) + key;
    x ^= x * 0x6c50b47cu;
    x ^= x * 0xb82f1e52u;
    x ^= x * 0xc7afe638u;
    x ^= x * 0x8d22f6e6u;
    return reverse(x);
}

bool zbn_sample(uint32_t index, unsigned dimension, uint32_t seed, double *value)
{
    uint32_t word;
    if (!value || !zbn_sobol(index, dimension, &word)) return false;
    uint32_t k = seed + (dimension + 1u) * 0x9e3779b9u;
    k = (k ^ (k >> 16)) * 0x7feb352du;
    k = (k ^ (k >> 15)) * 0x846ca68bu;
    *value = zbn_owen(word, k ^ (k >> 16)) * 0x1p-32;
    return true;
}

static double phase(uint64_t i, uint64_t step)
{
    uint64_t bits = (UINT64_C(1) << 63) + i * step;
    return (bits >> 11) * 0x1p-53;
}

zbn_point zbn_r2(uint64_t index)
{
    return (zbn_point){phase(index, UINT64_C(0xc13fa9a902a6328f)),
                       phase(index, UINT64_C(0x91e10da5c79e7b1c))};
}

static double wrap(double a, double b)
{
    double s = a + b;
    return s >= 1 ? s - 1 : s;
}

static bool unit(zbn_point p)
{
    return p.x >= 0 && p.x < 1 && p.y >= 0 && p.y < 1;
}

bool zbn_shift(zbn_point point, zbn_point shift, zbn_point *out)
{
    if (!out || !unit(point) || !unit(shift)) return false;
    *out = (zbn_point){wrap(point.x, shift.x), wrap(point.y, shift.y)};
    return true;
}
