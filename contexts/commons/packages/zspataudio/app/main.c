/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspataudio/zspataudio.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    enum { N = 32 };
    zspa_scene scene;
    zspa_source src;
    zspa_voice voice;
    float mono[N];
    float out[N * 2];
    uint64_t digest = 0;
    memset(&scene, 0, sizeof scene);
    memset(&src, 0, sizeof src);
    memset(&voice, 0, sizeof voice);
    memset(mono, 0, sizeof mono);
    scene.rate = 48000;
    scene.sound_mps = 343;
    scene.head_m = 0.0875;
    scene.ear.forward.z = 1;
    scene.ear.up.y = 1;
    src.active = 1;
    src.pos.x = 1;
    src.gain = 1;
    src.bandwidth_hz = 1000;
    src.spread.model = ZSPA_INVERSE;
    src.spread.ref_m = 1;
    src.spread.max_m = 50;
    src.spread.rolloff = 1;
    mono[0] = 1.f;
    if (!zspa_mix(&scene, &src, &voice, 1, mono, N, out, N, &digest)) return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
