/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zthinfilm/zthinfilm.h"
#include <stdio.h>

int main(void)
{
    const zthinfilm_stack film = {1, 1.45, 0.25, 3.1, 320};
    for (int i = 1; i <= 5; ++i) {
        double mu = i/5.0, brdf;
        zthinfilm_rgb a, b;
        if (!zthinfilm_fast(&film, mu, &a) || !zthinfilm_reference(&film, mu, &b)
            || !zthinfilm_ggx(&film, 550, 0.4, mu, mu, 1, mu, &brdf)) return 1;
        printf("cos %.2f  fast %.4f %.4f %.4f  reference %.4f %.4f %.4f  BRDF %.5f\n",
               mu, a.r, a.g, a.b, b.r, b.g, b.b, brdf);
    }
    return 0;
}
