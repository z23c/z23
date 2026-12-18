/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsss/zsss.h"
#include <stdio.h>

int main(void)
{
    double a = 0.65, d = 1 / zsss_scale(a), r = zsss_sample(0.5, d);
    zsss_rgb weights[5], skin = {{2, 0.8, 0.35}};
    if (!zsss_kernel(weights, 5, 4, skin)) return 1;
    printf("Median radius %.6f, reflectance %.6f, transmission %.6f\n",
           r, zsss_profile(a, r, d), zsss_transmission(0.4, 0.8));
    for (int i = 0; i < 5; ++i)
        printf("Offset %d  %.6f %.6f %.6f\n", i, weights[i].c[0],
               weights[i].c[1], weights[i].c[2]);
    return 0;
}
