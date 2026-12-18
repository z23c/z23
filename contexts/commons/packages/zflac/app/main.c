/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac/zflac.h"

#include <inttypes.h>
#include <stdio.h>

/* One constant frame: 16-bit mono, 44100 Hz, sixteen samples of 7. */
static const uint8_t k_frame[] = {
    102, 76, 97, 67, 128, 0, 0, 34, 0, 16, 0, 16,
    0, 0, 0, 0, 0, 0, 10, 196, 64, 240, 0, 0,
    0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 255, 248, 96, 8, 0, 15,
    150, 0, 0, 7, 46, 148
};

int main(void)
{
    int32_t pcm[16];
    zflac_info info;
    uint32_t frames = 0;
    uint64_t samples = 0;
    int st = zflac_decode(k_frame, sizeof k_frame, pcm, 16, &info, &frames,
                          &samples);

    if (st != ZFLAC_OK)
        return 1;
    printf("%s %" PRIu32 " %" PRIu32 " %" PRIu32 " %" PRIu64 " %" PRId32 "\n",
           zflac_status_name(st), info.sample_rate, info.channels,
           info.bits_per_sample, samples, pcm[0]);
    if (pcm[0] != 7 || samples != 16u || frames != 1u)
        return 1;
    return 0;
}
