/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskylut/zskylut.h"
#include <stdio.h>

int main(void)
{
    static zsky_trans t;
    static zsky_multi m;
    zsky_view view = {0, 1, 8, 5};
    zsky_pixel sky[40], fog[120];
    if (!zsky_transmittance(&t) || !zsky_scattering(&t, &m) ||
        !zsky_panorama(&t, &m, view, sky, 40) ||
        !zsky_aerial(&t, &m, view, 20, 3, fog, 120)) return 1;
    for (int c = 0; c < 3; ++c)
        printf("%c noon zenith %.6f, horizon transmission at 20 km %.6f\n",
               "RGB"[c], sky[32].light.rgb[c], fog[96].trans.rgb[c]);
    view.sun_cos = 0.01;
    if (!zsky_panorama(&t, &m, view, sky, 40)) return 1;
    printf("Sunset horizon %.6f %.6f %.6f\n", sky[16].light.rgb[0],
           sky[16].light.rgb[1], sky[16].light.rgb[2]);
    return 0;
}
