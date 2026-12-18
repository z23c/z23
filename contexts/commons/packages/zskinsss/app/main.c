/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinsss/zskinsss.h"
#include <stdio.h>

int main(void)
{
    zskinsss_rgb d = {{1.2, 0.5, 0.2}}, light, w[7];
    zskinsss_surface skin = {0.09, 0.38, 0.3, 0.028};
    zskinsss_brdf b;
    if (!zskinsss_lookup(0, 0.12, d, &light) ||
        !zskinsss_kernel(d, 0.5, 7, w, 7) ||
        !zskinsss_shade(skin, 0.8, 0.6, -1, 0.7, &b)) return 1;
    printf("Terminator RGB %.6f %.6f %.6f\n", light.c[0], light.c[1], light.c[2]);
    printf("Center tap RGB %.6f %.6f %.6f\n", w[3].c[0], w[3].c[1], w[3].c[2]);
    printf("Specular %.6f  diffuse %.6f\n", b.specular, b.diffuse);
    return 0;
}
