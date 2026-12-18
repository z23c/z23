/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionblur/zmotionblur.h"
#include <stdio.h>

int main(void)
{
    zmb_settings s = {9, 1, 4, 16, 4, 180, 0.1};
    zmb_pixel scene[9] = {0};
    zmb_vec work[15];
    zmb_rgb image[9];
    for (size_t i = 0; i < 9; ++i) scene[i].depth = 10;
    scene[4] = (zmb_pixel){{8, 2, 1}, 1, {0, 0}, {16, 0}};
    if (!zmb_render(s, scene, 9, work, 15, image, 9)) return 1;
    for (size_t i = 0; i < 9; ++i)
        printf("%zu  %.5f %.5f %.5f\n", i, image[i].r, image[i].g, image[i].b);
    return 0;
}
