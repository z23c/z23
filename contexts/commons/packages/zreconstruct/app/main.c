// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zreconstruct/zreconstruct.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest(uint64_t hash, float value)
{
    uint32_t bits;
    static_assert(sizeof bits == sizeof value);
    memcpy(&bits, &value, sizeof bits);
    for (unsigned i = 0; i < 4; ++i) {
        hash ^= bits & 255u;
        hash *= UINT64_C(1099511628211);
        bits >>= 8;
    }
    return hash;
}

int main(void)
{
    enum { side = 8, count = side * side };
    zrec_rgb rgb[count], history[count] = {0}, resolved[count];
    float depth[count], previous[count] = {0};
    zrec_normal normals[count];
    zrec_vec2 motion[count];
    zrec_frame frame = {side, side, rgb, depth};
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned t = 0; t < 16; ++t) {
        zrec_vec2 jitter;
        if (!zrec_halton_jitter(t, &jitter)) return 1;
        hash = digest(digest(hash, jitter.x), jitter.y);
        for (unsigned i = 0; i < count; ++i) {
            float v = ((i * 13 + t * 7) % 31) / 32.0f;
            rgb[i] = (zrec_rgb){v, 1 - v, v * v};
            depth[i] = i % side < 4 && t >= 8 ? 2 : 10;
            normals[i] = (zrec_normal){0, 0, 1};
            motion[i] = jitter;
        }
        if (!zrec_taa_resolve(frame, motion, history, previous, 0.1f, 0.5f,
                              (zrec_output){resolved, count})) return 1;
        frame.rgb = resolved;
        if (!zrec_atrous_denoise(frame, normals, 1u << (t % 3), 0.2f, 0.1f, 1,
                                 (zrec_output){history, count})) return 1;
        frame.rgb = rgb;
        memcpy(previous, depth, sizeof depth);
        for (unsigned i = 0; i < count; ++i) {
            hash = digest(hash, history[i].r);
            hash = digest(hash, history[i].g);
            hash = digest(hash, history[i].b);
        }
    }
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
