/* SPDX-License-Identifier: Apache-2.0 */
#include "zacoustics/zacoustics.h"
#include <stdio.h>

int main(void)
{
    zaco_room home = {.size = {5, 4, 3}, .air_per_m = {{.0001, .0003, .001, .01}}};
    zaco_room hall = {.size = {40, 20, 10}, .air_per_m = home.air_per_m};
    for (unsigned i = 0; i < ZACO_FACES; ++i) {
        zaco_material m = i == 4 ? ZACO_CARPET : (i == 5 ? ZACO_DRYWALL : ZACO_WOOD_PANEL);
        if (!zaco_preset(m, &home.face[i]) ||
            !zaco_preset(ZACO_CERAMIC_TILE, &hall.face[i])) return 1;
    }
    zaco_spectrum h, pool;
    zaco_response response;
    zaco_path path;
    zaco_portal door = {-1, 1, 0, 2, 1, {{.08, .04, .02, .01}}};
    if (!zaco_rt60(&home, &h) || !zaco_rt60(&hall, &pool) ||
        !zaco_reflections(&home, (zaco_point){1, 2, 1}, (zaco_point){3, 2, 1}, 2, &response) ||
        !zaco_propagate(&door, (zaco_point){-2, 2, 1}, (zaco_point){2, 2, 1}, &path)) {
        fputs("Acoustic scene rejected\n", stderr);
        return 1;
    }
    printf("500 Hz RT60 in seconds     home %.4f    hall %.4f\n", h.band[1], pool.band[1]);
    printf("%zu taps    direct %.6f s    first reflection %.6f s\n",
           response.count, response.taps[0].delay_s, response.taps[1].delay_s);
    printf("Doorway %.4f m    gain at 125 Hz %.4f    at 8000 Hz %.4f\n",
           path.distance_m, path.gain.band[0], path.gain.band[3]);
    return 0;
}
