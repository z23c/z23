/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "cedar.h"
#include <stdio.h>
#include <time.h>
static zrestir_light table[2][PIXELS][LIGHTS];
static zrestir_reservoir history[2][PIXELS], fresh[PIXELS];
int main(void)
{
    uint32_t rng = 42;
    double estimate = 0, reference = 0;
    clock_t start = clock();
    for (int f = 0; f < FRAMES; f++) {
        int a = f % 2, b = 1 - a;
        for (int p = 0; p < PIXELS; p++) {
            zrestir_light *l = table[a][p];
            cedar(l, p, f);
            for (int i = 0; i < LIGHTS; i++)
                reference += l[i].r * l[i].visibility;
            if (!zrestir_generate(fresh + p, l, LIGHTS, 4, &rng))
                return 1;
        }
        for (int p = 0; p < PIXELS; p++) {
            zrestir_source s[4] = {{fresh[p], table[a][p]}};
            size_t n = 1;
            if (f)
                s[n++] = (zrestir_source){history[b][p], table[b][p]};
            if (p)
                s[n++] = (zrestir_source){fresh[p - 1], table[a][p - 1]};
            if (p + 1 < PIXELS)
                s[n++] = (zrestir_source){fresh[p + 1], table[a][p + 1]};
            if (!zrestir_reuse(&history[a][p], s, n, LIGHTS, &rng))
                return 1;
            estimate += zrestir_resolve(history[a][p], table[a][p], LIGHTS).r;
        }
    }
    printf("Cedar Street 64 lights, %d receivers x %d frames, %.3f ms CPU, red %.5f vs %.5f\n",
           PIXELS, FRAMES, 1000. * (clock() - start) / CLOCKS_PER_SEC,
           estimate / (PIXELS * FRAMES), reference / (PIXELS * FRAMES));
    return !(fabs(estimate / reference - 1) < .05);
}
