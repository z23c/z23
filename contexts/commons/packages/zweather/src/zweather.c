// SPDX-License-Identifier: Apache-2.0
#include "zwx_internal.h"
#include <string.h>

// Non-cryptographic replay check. Consume low bytes first, never struct padding.
static uint64_t fold(uint64_t h, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        h ^= value & 255;
        h *= UINT64_C(1099511628211);
        value >>= 8;
    }
    return h;
}

uint64_t zwx_digest(const zwx_weather *w)
{
    if (!w)
        return 0;
    static_assert(sizeof(double) == sizeof(uint64_t));
    const double values[] = {
        w->from.cloud_cover, w->from.rain_rate_mm_h, w->from.snow_rate_mm_h,
        w->from.fog_density, w->from.barometric_hpa,
        w->current.cloud_cover, w->current.rain_rate_mm_h, w->current.snow_rate_mm_h,
        w->current.fog_density, w->current.barometric_hpa,
        w->elapsed_s, w->duration_s, w->clock_s, w->next_flash_s,
        w->pending_thunder_s, w->distance_m, w->flash_s, w->thunder_s
    };
    uint64_t h = fold(UINT64_C(14695981039346656037), w->target);
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        uint64_t bits;
        memcpy(&bits, &values[i], sizeof bits);
        h = fold(h, bits);
    }
    return fold(fold(fold(h, w->seed), w->flashes), w->thunders);
}
