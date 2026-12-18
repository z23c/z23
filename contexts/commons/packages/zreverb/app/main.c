/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zreverb/zreverb.h"
#include <stdio.h>

int main(void)
{
    static zreverb room;
    static double impulse[48000] = {1}, stereo[96000];
    if (!zreverb_init(&room, 48000, 1.2, 0.45, ZREVERB_HADAMARD, 0.25) ||
        !zreverb_process(&room, impulse, 48000, stereo, 96000)) return 1;
    double energy[2] = {0};
    for (unsigned i = 0; i < 96000; ++i)
        energy[i % 2] += stereo[i] * stereo[i];
    printf("One second of wet energy L %.9f R %.9f\n", energy[0], energy[1]);
    return 0;
}
