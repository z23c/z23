/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zslice3d/zslice3d.h"
#include <inttypes.h>
#include <stdio.h>

static zsl_mesh melon, half_a, half_b;

static uint64_t mix(uint64_t digest, int32_t value)
{
    for (int i = 0; i < 4; ++i)
        digest = (digest ^ (uint8_t)((uint32_t)value >> (8 * i))) *
                 UINT64_C(1099511628211);
    return digest;
}

int main(void)
{
    const float center[3] = { 0.0f, 1.0f, 0.0f };
    const float normal[3] = { 1.0f, 0.5f, 0.0f };
    const float swing[3] = { 0.0f, -1.0f, 2.0f };
    const float flesh[4] = { 0.80f, 0.05f, 0.15f, 1.0f };
    zsl_halves halves;
    if (zsl_make_watermelon(center, 0.5f, 0.8f, &melon) ||
        zsl_slice_mesh(&melon, center, normal, flesh, &half_a, &half_b) ||
        zsl_halves_launch(&half_a, &half_b, normal, swing, 1.5f, 3.0f, &halves))
        return 1;
    uint64_t digest = UINT64_C(14695981039346656037);
    digest = mix(digest, (int32_t)half_a.tri_count);
    digest = mix(digest, (int32_t)half_b.tri_count);
    for (int tick = 0; tick < 60; ++tick) {
        if (zsl_halves_step(&halves, &half_a, &half_b, 1.0f / 60.0f)) return 1;
        for (int k = 0; k < 3; ++k) {
            digest = mix(digest, (int32_t)(halves.pos.center[k] * 1024.0f));
            digest = mix(digest, (int32_t)(halves.neg.center[k] * 1024.0f));
        }
    }
    if (printf("%016" PRIx64 "\n", digest) < 0) return 1;
    return 0;
}
