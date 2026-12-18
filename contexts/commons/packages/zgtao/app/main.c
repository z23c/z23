/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "cedar.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <math.h>

int main(int argc, char **argv)
{
    if (argc == 2 && (!strcmp(argv[1], "comp") || !strcmp(argv[1], "frag"))) {
        const char *src = !strcmp(argv[1], "comp") ? zgtao_compute_450 : zgtao_fragment_330;
        return fputs(src, stdout) == EOF || fflush(stdout) != 0;
    }
    if (argc != 1) {
        fprintf(stderr, "usage: zgtao [comp|frag]\n");
        return 1;
    }
    static float depth[COUNT];
    static zgtao_pixel raw[COUNT], smooth[COUNT];
    zgtao_view v = cedar(depth);
    enum { frames = 20 };
    clock_t start = clock();
    for (int i = 0; i < frames; i++) {
        if (!zgtao_render(&v, raw) || !zgtao_denoise(&v, raw, .04f, smooth)) {
            fprintf(stderr, "Cedar Street render failed\n");
            return 1;
        }
    }
    clock_t end = clock();
    if (start == (clock_t)-1 || end == (clock_t)-1 || end <= start)
        return 1;
    fprintf(stderr, "Cedar Street %dx%d, %d frames, %.3f ms/frame (CPU, AO + filter)\n", WIDTH,
            HEIGHT, frames, 1000.0 * (end - start) / CLOCKS_PER_SEC / frames);
    printf("P2\n%d %d\n255\n", WIDTH, HEIGHT);
    for (int i = 0; i < COUNT; i++)
        if (printf("%ld\n", lroundf(255 * smooth[i].visibility)) < 0)
            return 1;
    return fflush(stdout) != 0;
}
