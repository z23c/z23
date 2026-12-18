/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztaa/ztaa.h"
#include <stdio.h>

int main(void)
{
    ztaa_config p = {4, 4, 4, false, {0, 0}, 1.5f, .01f, .25f, .9f};
    ztaa_pixel frame[16] = {0}, history[2][64];
    for (unsigned t = 0; t < 32; ++t) {
        p.jitter = ztaa_jitter(t);
        for (int i = 0; i < 16; ++i)
            frame[i].rgb[0] = i%4 + p.jitter.x > i/4 + p.jitter.y;
        if (!ztaa_resolve(p, frame, 16, t ? history[1-t%2] : NULL, history[t%2], 64))
            return 1;
    }
    for (int i = 0; i < 64; ++i)
        printf("%.3f%c", history[1][i].rgb[0], i%8 == 7 ? '\n' : ' ');
    return 0;
}
