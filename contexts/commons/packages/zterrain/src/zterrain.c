// SPDX-License-Identifier: Apache-2.0
#include <zterrain/zterrain.h>
#include <math.h>
#include <string.h>

bool ztr_valid(ztr_grid g)
{
    return g.height && g.n >= 3 && g.n <= 4097 && !((g.n - 1) & (g.n - 2)) &&
           g.count >= g.n * g.n && g.cell >= 1e-6 && g.cell <= 1e6;
}

bool ztr_finite(ztr_grid g)
{
    if (!ztr_valid(g))
        return false;
    for (size_t i = 0; i < g.n * g.n; ++i)
        if (!(fabs(g.height[i]) <= 1e12))
            return false;
    return true;
}

// Non-cryptographic regression checksum over binary64 bit patterns.
uint64_t ztr_digest(ztr_grid g)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    if (!ztr_finite(g))
        return 0;
    uint64_t bits;
    memcpy(&bits, &g.cell, sizeof bits);
    uint64_t result = bits ^ g.n;
    for (size_t i = 0; i < g.n * g.n; ++i) {
        memcpy(&bits, &g.height[i], sizeof bits);
        result = (result ^ bits) * UINT64_C(0x9e3779b97f4a7c15);
        result ^= result >> 32;
    }
    return result;
}
