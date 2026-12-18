// SPDX-License-Identifier: Apache-2.0
#include "zweather/zweather.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

int main(void)
{
    zwx_sky sky;
    zwx_weather w;
    zwx_surface road = {0};
    zwx_vec3 wind;
    if (!zwx_ephemeris(40, 0, 80, 43200, &sky) ||
        !zwx_wind((zwx_vec3){0, 2, 0}, 600, (zwx_vec3){6, 0, 2}, 1, &wind) ||
        !zwx_init(&w, ZWX_THUNDERSTORM, 541) || !zwx_step(&w, 600) ||
        !zwx_integrate(&road, &w.current, 15, 0, hypot(wind.x, wind.z), 600)) {
        fputs("Weather simulation failed\n", stderr);
        return 1;
    }
    printf("Elevation %.2f deg, flashes %u, wetness %.4f, grip %.4f, digest %016"
           PRIx64 "\n", sky.elevation_deg, (unsigned)w.flashes,
           road.wetness, road.grip, zwx_digest(&w));
    return 0;
}
