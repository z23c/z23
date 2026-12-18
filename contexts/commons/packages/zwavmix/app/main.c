/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwavmix/zwavmix.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double k_pi = 3.14159265358979323846;

static uint64_t mix_bytes(uint64_t h, const double *x, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        long long q = llround(x[i] * 1000000.0);
        int b;
        uint64_t v = (uint64_t)q;
        for (b = 0; b < 8; b++) {
            h ^= (uint64_t)((v >> (8 * b)) & 0xffu);
            h *= UINT64_C(1099511628211);
        }
    }
    return h;
}

int main(void)
{
    struct zwavmix_biquad bq;
    struct zwavmix_comp comp;
    struct zwavmix_doppler dop;
    double src[64];
    double shifted[32];
    double shaped[64];
    double bus[2];
    double left = 0.0;
    double right = 0.0;
    double db = 0.0;
    size_t i;
    size_t wrote = 0;
    uint64_t digest = UINT64_C(14695981039346656037);
    if (zwavmix_equal_power(0.0, &left, &right) != 1)
        return 1;
    if (zwavmix_bus_clear(bus, 2) != 1)
        return 1;
    if (zwavmix_bus_add_spatial(bus, 2, 0.5, 0.0, 2.0, 1.0, 1.0) != 1)
        return 1;
    if (zwavmix_biquad_design(&bq, ZWAVMIX_BQ_LPF, 48000.0, 1000.0,
                              0.7071067811865476, 0.0) != 1)
        return 1;
    if (zwavmix_biquad_response_db(&bq, 1000.0, 48000.0, &db) != 1)
        return 1;
    if (zwavmix_comp_init(&comp, -12.0, 4.0, 6.0, 1.0, 0.05, 0.0) != 1)
        return 1;
    for (i = 0; i < 64; i++)
        src[i] = 0.8 * sin(2.0 * k_pi * (double)i / 64.0);
    if (zwavmix_comp_process(&comp, src, shaped, 64) != 1)
        return 1;
    if (zwavmix_biquad_process(&bq, shaped, shaped, 64) != 1)
        return 1;
    if (zwavmix_doppler_init(&dop, 2.0, 0.25) != 1)
        return 1;
    if (zwavmix_doppler_set_ratio(&dop, 1.25) != 1)
        return 1;
    if (zwavmix_doppler_process(&dop, src, 64, shifted, 32, &wrote) != 1)
        return 1;
    digest = mix_bytes(digest, bus, 2);
    digest = mix_bytes(digest, shaped, 64);
    digest = mix_bytes(digest, shifted, wrote);
    digest = mix_bytes(digest, &db, 1);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
