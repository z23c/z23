/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfoley/zfoley.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zfl_synth synth;
    float pcm[1024];
    uint64_t digest = 0;
    if (zfl_synth_init(&synth, ZFL_SAMPLE_RATE_DEFAULT, 1u) != ZFL_OK)
        return 1;
    if (zfl_trigger_impact(&synth, ZFL_MAT_BOWLING_PIN, 180.0f, 0.5f, 3u) != ZFL_OK)
        return 1;
    if (zfl_set_roll(&synth, 4.0f, 0.5f, 0.2f) != ZFL_OK)
        return 1;
    if (zfl_render_mono(&synth, pcm, 1024u) != ZFL_OK)
        return 1;
    if (zfl_pcm_digest(pcm, 1024u, &digest) != ZFL_OK)
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
