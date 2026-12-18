// SPDX-License-Identifier: Apache-2.0
#include <zsample/zsample.h>

// Deterministic regression checksum over exact integer coordinates.
// No dependence on floating-point object layout or transcendental functions.
uint64_t zsmp_digest(void)
{
    uint64_t hash = UINT64_C(0xcbf29ce484222325);
    for (uint32_t i = 0; i < 1024; i++) {
        for (unsigned d = 0; d < 4; d++) {
            double x = zsmp_sobol_owen(i, d, 42);
            hash ^= (uint32_t)(x * 0x1p32);
            hash *= UINT64_C(0x100000001b3);
        }
    }
    return hash;
}
