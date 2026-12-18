/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlensoptics/zlensoptics.h"
#include <stdio.h>

int main(void)
{
    const zl_surface elements[] = {
        {50, 5, 12, {1.5, 60}}, {-50, 0, 12, {1, 0}}
    };
    zl_lens lens = {elements, 2, 2, {1, 0}};
    zl_system s;
    zl_colour colour;
    zl_focus f;
    zl_ray ray = {6, 0, -1, 0, 0, 1};
    if (zl_analyse(lens, 587.56, &s) != ZL_OK ||
        zl_trace(lens, 587.56, ray, &ray) != ZL_OK ||
        zl_rgb(lens, 2000, 100, &colour) != ZL_OK ||
        zl_pull(s, 2000, s.bfd, 0.03, &f) != ZL_OK) {
        fputs("Lens calculation failed\n", stderr);
        return 1;
    }
    printf("EFL %.4f mm  f/%.2f  ray intercept %.4f mm from rear vertex\n",
           s.efl, s.f_number, ray.z - 5 - ray.x*ray.dz/ray.dx);
    printf("2 m focus %.4f mm  blur at infinity setting %.4f mm  hyperfocal %.1f mm\n",
           f.sensor, f.coc, f.hyperfocal);
    printf("Blue minus red focus %.4f mm  image height shift %.4f mm\n",
           colour.longitudinal, colour.lateral);
    return 0;
}
