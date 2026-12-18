// SPDX-License-Identifier: Apache-2.0
#include "zsynth/zsynth.h"

#include <stdio.h>

// Render one second of a chord as interleaved text samples.
int main(void)
{
    zsynth_engine e;
    zsynth_patch p = zsynth_default_patch();
    p.wave = ZSYNTH_SAW;
    p.filter = ZSYNTH_LOWPASS;
    p.cutoff = 1600;
    p.fm_depth = 0.1;
    if (!zsynth_init(&e, 48000)) return 1;
    const int notes[] = {60, 64, 67};
    for (int i = 0; i < 3; ++i) {
        p.pan = (i - 1) * 0.6;
        if (!zsynth_note_on(&e, notes[i], 0.3, &p)) return 1;
    }
    for (int block = 0; block < 100; ++block) {
        float samples[960];
        if (block == 80) {
            for (int i = 0; i < 3; ++i)
                if (!zsynth_note_off(&e, notes[i])) return 1;
        }
        if (!zsynth_render_block(&e, samples, 480)) return 1;
        for (int i = 0; i < 960; i += 2)
            if (printf("%.9g %.9g\n", samples[i], samples[i + 1]) < 0) return 1;
    }
    return fflush(stdout) == EOF;
}
