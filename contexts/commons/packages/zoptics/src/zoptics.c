// SPDX-License-Identifier: Apache-2.0
#include "zopt_internal.h"
#include <string.h>

static_assert(sizeof(float) == sizeof(uint32_t) && FLT_RADIX == 2
              && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);

bool zopt_digest(const zopt_rgb *pixels, size_t count, uint64_t *out)
{
    if (!pixels || !count || !out || count > SIZE_MAX / sizeof(*pixels))
        return false;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        for (unsigned c = 0; c < 3; ++c) {
            if (!isfinite(pixels[i].v[c]))
                return false;
            uint32_t bits;
            memcpy(&bits, &pixels[i].v[c], sizeof(bits));
            for (unsigned shift = 0; shift < 32; shift += 8) {
                hash ^= (bits >> shift) & 255u;
                hash *= UINT64_C(1099511628211);
            }
        }
    }
    *out = hash;
    return true;
}

bool zopt_reference(uint64_t *digest)
{
    const zopt_rgb frame[4] = {{{1,1,1}}, {{1,1,1}}, {{1,1,1}}, {{1,1,1}}};
    zopt_rgb scratch[1], result[6], cube[8] = {};
    cube[7] = (zopt_rgb){{1, 2, 3}};
    zopt_meter meter;
    double ev, coc;
    if (!zopt_ev100(16, 1.0f/128, 100, &ev)
        || !zopt_adapt(frame, 4, (zopt_settings){0,100,1,1}, 3, 1, &meter)
        || !zopt_coc(50, 2, 1, 2, 36, 1920, &coc)
        || !zopt_bloom(frame, 2, 2, 1, scratch, 1, result)
        || !zopt_grade(cube, 8, 2, (zopt_rgb){{0.75f,0.25f,0.5f}}, &result[4]))
        return false;
    result[5] = (zopt_rgb){{(float)ev, (float)meter.multiplier, (float)coc}};
    return zopt_digest(result, 6, digest);
}
