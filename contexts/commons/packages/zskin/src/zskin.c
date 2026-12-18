// SPDX-License-Identifier: Apache-2.0
#include "zskn_internal.h"

uint64_t zskn_digest(void)
{
    zskn_rgb taps[3];
    zskn_lobes h;
    zskn_vec bent, up = {0, 1, 0};
    double back;
    if (!zskn_kernel((zskn_rgb){2, 1, 0.5}, 1, 1, taps) ||
        !zskn_hair((zskn_fiber){0.08, 0.2, {0.3, 0.6, 1}},
                   (zskn_direction){0, 0}, (zskn_direction){0, ZSKN_PI}, &h) ||
        !zskn_leaf(0.4, 0.5, up, (zskn_vec){0, -1, 0}, up, &back) ||
        !zskn_bend(up, 1, 1, 1, 0, &bent))
        return 0;
    double samples[] = {taps[1].r, taps[1].b, zskn_profile(1, 1, 1),
                        zskn_specular(1, 1), h.tt.r / 5, h.tt.b / 5, back, -bent.x};
    uint64_t value = 0;
    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); ++i) {
        if (!zskn_unit(samples[i]))
            return 0;
        value = (value << 8) | (uint64_t)lround(255 * samples[i]);
    }
    return value;
}
