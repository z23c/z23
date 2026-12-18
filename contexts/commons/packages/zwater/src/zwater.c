// SPDX-License-Identifier: Apache-2.0
#include "zwtr_internal.h"
#include <string.h>

uint64_t zwtr_digest(const zwtr_sample *sample)
{
    if (!sample || !zwtr_nonnegative(sample->intensity) ||
        !zwtr_nonnegative(sample->foam) || sample->foam > 1)
        return 0;
    double values[] = {sample->normal.x, sample->normal.y, sample->normal.z,
                       sample->intensity, sample->foam};
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        if (!isfinite(values[i]))
            return 0;
        uint64_t bits;
        static_assert(sizeof bits == sizeof values[i]);
        memcpy(&bits, &values[i], sizeof bits);
        for (int j = 0; j < 8; ++j) {
            h ^= bits & 255;
            h *= UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return h;
}
