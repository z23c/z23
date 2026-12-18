/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspataudio/zspataudio.h"

#include <string.h>

bool zspa_digest(const float *samples, size_t count, uint64_t *out)
{
    uint64_t h = UINT64_C(14695981039346656037);
    size_t i;
    if (!samples || !out || count == 0) return false;
    for (i = 0; i < count; ++i) {
        uint32_t bits;
        unsigned b;
        float s = samples[i];
        if (s != s) return false;
        if (s > 1e30f || s < -1e30f) return false;
        memcpy(&bits, &s, sizeof bits);
        for (b = 0; b < 4; ++b) {
            h ^= (uint64_t)(bits & 255u);
            h *= UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    *out = h;
    return true;
}
